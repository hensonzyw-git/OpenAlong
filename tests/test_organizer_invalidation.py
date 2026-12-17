"""Synthetic owner edits during the lifetime of a comparison request."""

import json

import pytest
from test_semantic_flow import FIRST, LAST, OWNER, Flow

from personal_open_platform.hub import admin, consolidation, memory, relations, semantic


def _drafts(flow, rows):
    batch = consolidation.stage(
        flow.hub,
        OWNER,
        json.dumps([{"topic": t, "value": v} for t, v in rows]),
        source="fixture",
    )
    with flow.hub.db() as db:
        drafts = consolidation.materials(db, OWNER, batch)
    return batch, ["d:" + row["id"] for row in drafts]


def _choose(group, choice="adopt"):
    return {"group": group["id"], "revision": group["revision"], "choice": choice}


@pytest.mark.parametrize("action", ["exclude", "edit"])
def test_trim_pending_request_and_reindex_without_widening(tmp_path, action):
    f = Flow(tmp_path)
    b, keys = _drafts(f, (FIRST, ("语言", "英文"), LAST))
    f.approve(batch=b, ids=keys)
    assert f.worker._enqueue(f.now)
    consolidation.edit(f.hub, OWNER, b, keys[1][2:], 1, action=action, value="中文")
    view = consolidation.preview(f.hub, OWNER, b)
    assert [g["status"] for g in view["groups"] if g["topic"] != "语言"] == [
        "analyzing",
        "analyzing",
    ]
    (task,) = f.tasks()
    assert list(json.loads(task["refs"])) == [keys[0], keys[2]]
    assert json.loads(task["pairs"]) == [[0, 0], [0, 1], [1, 1]]
    with f.hub.db() as db:
        assert db.execute("SELECT count(*) FROM model_coverage").fetchone()[0] == 3
    f.drain()
    (request,) = f.calls
    assert {x["topic"] for x in request["items"]} == {FIRST[0], LAST[0]}
    (advice,) = f.advice()
    assert advice["relation"] == "possible_alias"
    view = consolidation.preview(f.hub, OWNER, b)
    assert all(g["status"] == "blocked" for g in view["groups"] if g["topic"] != "语言")


def test_invalidated_in_flight_request_never_replays_or_unlocks_siblings(tmp_path):
    f = Flow(tmp_path)
    b, keys = _drafts(f, (FIRST, ("语言", "英文"), LAST))
    other, _ = _drafts(f, (FIRST,))
    f.approve(batch=b, ids=keys)
    f.in_flight = lambda: consolidation.edit(
        f.hub, OWNER, b, keys[1][2:], 1, action="exclude"
    )
    f.drain()
    f.drain(weeks=1)
    assert len(f.calls) == 1 and not f.advice()
    (task,) = f.tasks()
    assert task["state"] == "stale" and task["refs"] is None and task["cost"] == 1200
    with f.hub.db() as db:
        assert (
            keys[1]
            not in db.execute("SELECT selection FROM model_scopes").fetchone()[0]
        )
    view = consolidation.preview(f.hub, OWNER, b)
    groups = view["groups"]
    assert [g["status"] for g in groups] == ["unreviewed", "unreviewed"]
    page = admin.env.get_template("transfer.html").render(
        preview=view, fields=lambda op: ""
    )
    assert "分析未完成" in page and "采用已解决的" not in page
    assert consolidation.preview(f.hub, OWNER, other)["groups"][0]["status"] == "ready"
    (result,) = consolidation.commit(f.hub, OWNER, b, [_choose(groups[0])])
    assert result["status"] == "owner_confirmation_required"
    (result,) = consolidation.commit(f.hub, OWNER, b, [_choose(groups[0], keys[0][2:])])
    assert result["effective"]
    with f.hub.db() as db:
        assert (
            keys[0]
            not in db.execute("SELECT selection FROM model_scopes").fetchone()[0]
        )


def test_explicit_reauthorization_can_complete_a_never_sent_draft(tmp_path):
    f = Flow(tmp_path)
    b, keys = _drafts(f, (FIRST,))
    old = f.save(*LAST)
    f.approve(batch=b, ids=[*keys, old])
    assert f.worker._enqueue(f.now)
    memory.manage(f.hub, OWNER, operation="delete", mid=old[2:], version=1)
    f.drain()
    assert not f.calls
    group = consolidation.preview(f.hub, OWNER, b)["groups"][0]
    assert group["status"] == "unreviewed"
    f.approve(batch=b, ids=keys)
    f.drain()
    assert len(f.calls) == 1
    fresh = consolidation.preview(f.hub, OWNER, b)["groups"][0]
    assert fresh["status"] == "ready"
    assert (
        consolidation.commit(f.hub, OWNER, b, [_choose(group)])[0]["status"]
        == "stale_preview"
    )
    assert consolidation.commit(f.hub, OWNER, b, [_choose(fresh)])[0]["effective"]


def test_weekly_pending_edit_keeps_original_cutoff_and_next_increment(tmp_path):
    f = Flow(tmp_path)
    f.save(*FIRST)
    old = f.save("语言", "英文")
    f.save(*LAST)
    f.approve(collections=["个人"])
    f.now += semantic.WEEK
    assert f.worker._enqueue(f.now)
    memory.manage(f.hub, OWNER, operation="save", mid=old[2:], version=1, value="中文")
    f.drain()
    (wire,) = f.calls
    assert {x["topic"] for x in wire["items"]} == {FIRST[0], LAST[0]}
    assert len(wire["groups"]) == 3
    f.drain(weeks=1)
    assert len(f.calls) == 2
    wire = f.calls[-1]
    (new_id,) = (x["id"] for x in wire["items"] if x["value"] == "中文")
    assert len(wire["groups"]) == 3 and all(
        new_id in g["items"] for g in wire["groups"]
    )
    f.drain(weeks=1)
    assert len(f.calls) == 2


@pytest.mark.parametrize("weekly", [True, False])
def test_attempted_comparisons_are_not_clean_after_a_failed_request(tmp_path, weekly):
    f = Flow(tmp_path)
    if weekly:
        f.save(*FIRST)
        f.save(*LAST)
        selection = {"collections": ["个人"]}
    else:
        b, keys = _drafts(f, (FIRST, LAST))
        selection = {"batch": b, "ids": keys}
    f.approve(**selection)
    f.error = "duplicate_group"
    f.drain(weeks=int(weekly))
    assert f.tasks()[0]["state"] == "invalid_output"
    q = f.worker.preview(**selection, cap=1_000_000, monthly=1_000_000)
    assert q["unreviewed"] == 3 and q["requests"] == 0
    if not weekly:
        f.worker.approve(q["payload"], q["proof"])
    f.drain(weeks=int(weekly))
    assert len(f.calls) == 1
    with f.hub.db() as db:
        assert tuple(
            db.execute(
                "SELECT state,skipped FROM model_runs ORDER BY rowid DESC LIMIT 1"
            ).fetchone()
        ) == ("partial", 3)
        assert semantic._spent(db, OWNER, semantic._month(f.now)) == 1200
    if not weekly:
        groups = consolidation.preview(f.hub, OWNER, b)["groups"]
        assert [g["status"] for g in groups] == ["unreviewed", "unreviewed"]


def test_oversize_pair_does_not_look_reviewed_after_singletons(tmp_path, monkeypatch):
    f = Flow(tmp_path)
    b, keys = _drafts(f, (FIRST, LAST))
    prepare = semantic._prepare

    def size_limited(current, pairs):
        if len(current) > 1:
            raise ValueError("input_too_large")
        return prepare(current, pairs)

    monkeypatch.setattr(semantic, "_prepare", size_limited)
    q = f.worker.preview(batch=b, ids=keys, cap=1_000_000, monthly=1_000_000)
    assert q["oversize"] == 1 and q["requests"] == q["covered"] == 2
    f.worker.approve(q["payload"], q["proof"])
    f.drain()
    assert len(f.calls) == 2 and all(len(w["items"]) == 1 for w in f.calls)
    groups = consolidation.preview(f.hub, OWNER, b)["groups"]
    assert [g["status"] for g in groups] == ["unreviewed", "unreviewed"]


@pytest.mark.parametrize("keep_alias", [True, False])
def test_undo_restores_scene_index_without_explicit_aliases(tmp_path, keep_alias):
    f = Flow(tmp_path)
    a = f.save("讲义（入门）", "多用案例")[2:]
    b = f.save("教材（入门）", "多用例子")[2:]
    for mid, base in ((a, "讲义"), (b, "教材")):
        memory.configure(f.hub, OWNER, mid, 1, 0, scene="入门", base=base, aliases=[])
    with f.hub.db() as db:
        p = relations.merge_preview(db, OWNER, a, b)
    change = relations.merge(f.hub, OWNER, a, b, p["revision"], keep_alias=keep_alias)[
        "change"
    ]
    with f.hub.db() as db:
        undo = relations.undo_preview(db, OWNER, change)
    memory.undo(f.hub, OWNER, change, undo["revision"])
    with f.hub.db() as db:
        assert memory.find(db, OWNER, "个人", "教材", scene="入门")["id"] == b
        assert memory.find(db, OWNER, "个人", "讲义", scene="入门")["id"] == a
