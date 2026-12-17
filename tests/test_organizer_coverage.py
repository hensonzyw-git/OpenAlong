"""A paid comparison and a verified comparison have separate lifetimes."""

import json

import pytest
from test_organizer_invalidation import _choose, _drafts
from test_semantic_flow import FIRST, LAST, OWNER, Flow

from personal_open_platform.hub import consolidation, deepseek, memory, semantic


def groups(f, batch):
    return consolidation.preview(f.hub, OWNER, batch)["groups"]


def quote(f, **kwargs):
    return f.worker.preview(cap=1_000_000, monthly=1_000_000, **kwargs)


def test_unrelated_hosts_do_not_void_paid_or_inflight_evidence(tmp_path):
    f = Flow(tmp_path)
    old = f.save(*FIRST)
    b, drafts = _drafts(f, (LAST,))
    chosen = {"batch": b, "ids": [old, *drafts]}
    f.approve(**chosen)
    f.in_flight = lambda: f.hub.connect(OWNER, "unrelated")
    f.drain()
    (advice,) = f.advice()
    (group,) = groups(f, b)
    assert group["status"] == "blocked"
    with f.hub.db() as db:
        host = db.execute("SELECT id FROM hosts").fetchone()[0]
    f.hub.revoke(OWNER, host)
    assert f.advice() == [advice]
    assert quote(f, **chosen)["requests"] == 0
    assert groups(f, b)[0]["status"] == "blocked" and len(f.calls) == 1


@pytest.mark.parametrize("when", ["before_enqueue", "pending", "inflight", "done"])
def test_authority_change_never_makes_a_draft_ready_or_repeats_paid_work(
    tmp_path, when
):
    f = Flow(tmp_path)
    host, _ = f.hub.connect(OWNER, "reader")
    old = f.save(*FIRST)
    b, drafts = _drafts(f, (LAST,))
    chosen = {"batch": b, "ids": [old, *drafts]}
    f.approve(**chosen)

    def change():
        f.hub.grant(OWNER, host, "memory", old[2:], ["read"])

    if when == "pending":
        assert f.worker._enqueue(f.now)
    if when == "inflight":
        f.in_flight = change
    elif when == "done":
        f.drain()
        assert groups(f, b)[0]["status"] == "blocked"
    if when != "inflight":
        change()
    f.drain()
    assert not f.advice()
    assert len(f.calls) == int(when in ("done", "inflight"))
    (group,) = groups(f, b)
    assert group["status"] == "unreviewed"
    assert (
        consolidation.commit(f.hub, OWNER, b, [_choose(group)])[0]["status"]
        == "owner_confirmation_required"
    )
    assert consolidation.commit(f.hub, OWNER, b, [_choose(group, drafts[0][2:])])[0][
        "effective"
    ]


@pytest.mark.parametrize("action", ["edit", "exclude"])
def test_representative_removal_preserves_the_approved_copy_and_its_blocker(
    tmp_path, action
):
    f = Flow(tmp_path)
    old = f.save(*FIRST)
    b, keys = _drafts(f, (LAST, LAST))
    f.approve(batch=b, ids=[old, *keys])
    f.drain()
    (advice,) = f.advice()
    assert len(f.calls[0]["items"]) == 2
    consolidation.edit(
        f.hub, OWNER, b, keys[0][2:], 1, action=action, value="另写一份摘要"
    )
    (preserved,) = f.advice()
    assert preserved["id"] == advice["id"]
    assert {item["key"] for item in preserved["items"]} == {old, keys[1]}
    assert any(
        g["status"] == "blocked" and keys[1][2:] in {r["id"] for r in g["candidates"]}
        for g in groups(f, b)
    )
    assert quote(f, batch=b, ids=[old, keys[1]])["requests"] == 0
    assert len(f.calls) == 1


@pytest.mark.parametrize("action", ["edit", "split"])
def test_nonsemantic_edit_cannot_turn_a_failed_pair_into_a_clean_pair(tmp_path, action):
    f = Flow(tmp_path)
    old = f.save(*FIRST)
    b, keys = _drafts(f, (LAST,))
    chosen = {"batch": b, "ids": [old, *keys]}
    f.approve(**chosen)
    f.error = "fabricated_pair"
    f.drain()
    consolidation.edit(
        f.hub, OWNER, b, keys[0][2:], 1, action=action, source="new source"
    )
    assert groups(f, b)[0]["status"] == "unreviewed"
    p = quote(f, **chosen)
    assert p["unreviewed"] == 1 and p["requests"] == 0
    f.worker.approve(p["payload"], p["proof"])
    f.drain()
    assert len(f.calls) == 1 and groups(f, b)[0]["status"] == "unreviewed"


def test_explicit_retry_with_stale_failure_never_verifies_it(tmp_path):
    f = Flow(tmp_path)
    changed = f.save(*FIRST)
    f.save(*LAST)
    f.approve(collections=["个人"])
    f.now += semantic.WEEK
    tid, _, _ = f.worker._claim()
    f.worker._finish(
        tid,
        deepseek.Result(
            "partial",
            700,
            failed_groups={(0, 0): "reviewed_ids", (1, 1): "reviewed_ids"},
        ),
    )
    memory.configure(f.hub, OWNER, changed[2:], 1, 0, aliases=["报告开头"])
    f.worker.resume(f.tasks()[0]["run"], retry=tid)
    f.drain()
    assert len(f.calls) == 1 and len(f.calls[0]["items"]) == 1
    p = quote(f, collections=["个人"])
    assert p["requests"] == 0 and p["unreviewed"] >= 1
    f.drain(weeks=1)
    assert len(f.calls) == 1


def test_narrower_pending_request_counts_unattempted_units(tmp_path):
    f = Flow(tmp_path)
    changed = f.save("语言", "英文")
    b, keys = _drafts(f, (FIRST, LAST))
    f.approve(batch=b, ids=[changed, *keys])
    assert f.worker._enqueue(f.now)
    memory.configure(f.hub, OWNER, changed[2:], 1, 0, aliases=["主题一"])
    f.drain()
    assert len(f.calls) == 1 and len(f.calls[0]["groups"]) == 3
    with f.hub.db() as db:
        assert tuple(db.execute("SELECT state,skipped FROM model_runs").fetchone()) == (
            "partial",
            2,
        )


def test_pending_retry_cancellation_restores_previous_attempt(tmp_path):
    f = Flow(tmp_path)
    b, keys = _drafts(f, (FIRST, LAST))
    chosen = {"batch": b, "ids": keys}
    sid = f.approve(**chosen)
    f.error = "fabricated_pair"
    f.drain()
    semantic.revoke(f.hub, OWNER, sid)
    p = quote(f, **chosen, retry_unreviewed=True)
    assert p["retry_count"] == 1
    sid = f.worker.approve(p["payload"], p["proof"])
    assert f.worker._enqueue(f.now)
    semantic.revoke(f.hub, OWNER, sid)
    assert quote(f, **chosen)["requests"] == 0
    f.approve(**chosen)
    f.drain()
    assert len(f.calls) == 1
    f.error = None
    f.approve(**chosen, retry_unreviewed=True)
    f.drain()
    assert len(f.calls) == 2 and len(f.calls[-1]["groups"]) == 1
    assert len(f.advice()) == 1
    with f.hub.db() as db:
        assert semantic._spent(db, OWNER, semantic._month(f.now)) == 2400
        assert all(
            json.loads(row[0]).get("retry") is None
            for row in db.execute(
                "SELECT selection FROM model_scopes WHERE state='done'"
            )
        )


def test_closed_stale_partial_stays_unreviewed_until_new_consent(tmp_path):
    f = Flow(tmp_path)
    changed = f.save(*FIRST)
    b, keys = _drafts(f, (LAST,))
    selection = {"batch": b, "ids": [changed, *keys]}
    sid = f.approve(**selection)
    f.error = "fabricated_pair"
    f.drain()
    assert groups(f, b)[0]["status"] == "analyzing"
    memory.configure(f.hub, OWNER, changed[2:], 1, 0, aliases=["开头"])
    assert groups(f, b)[0]["status"] == "unreviewed"
    f.drain()
    with f.hub.db() as db:
        assert (
            db.execute("SELECT state FROM model_scopes WHERE id=?", (sid,)).fetchone()[
                0
            ]
            == "done"
        )
        assert not db.execute("SELECT 1 FROM model_failures").fetchone()
    p = quote(f, **selection)
    assert p["unreviewed"] == 1 and not p["requests"]
    f.approve(**selection)
    f.drain()
    assert len(f.calls) == 1 and groups(f, b)[0]["status"] == "unreviewed"
    f.error = None
    f.approve(**selection, retry_unreviewed=True)
    f.drain()
    assert len(f.calls) == 2 and len(f.calls[-1]["groups"]) == 1
    assert groups(f, b)[0]["status"] == "blocked"
    semantic.review_advice(f.hub, OWNER, f.advice()[0]["id"], "keep")
    assert groups(f, b)[0]["status"] == "ready"


def test_preexisting_billed_draft_key_is_not_automatically_resent(tmp_path):
    f = Flow(tmp_path)
    b, keys = _drafts(f, (FIRST,))
    selection = {"batch": b, "ids": keys}
    f.approve(**selection)
    f.drain()
    with f.hub.db(True) as db:
        item = semantic._catalog(db, OWNER, b)[keys[0]]
        previous = semantic.digest(
            semantic.encode([b, [[keys[0], item["semantic"]]] * 2])
        )
        db.execute("UPDATE model_coverage SET unit=?", (previous,))
        db.execute("DELETE FROM model_checks")
    p = quote(f, **selection)
    assert p["requests"] == 0 and p["unreviewed"] == 1
    f.approve(**selection)
    f.drain()
    assert len(f.calls) == 1 and groups(f, b)[0]["status"] == "unreviewed"


@pytest.mark.parametrize("has_advice", [True, False])
@pytest.mark.parametrize("separate", [True, False])
def test_reauthorization_keeps_stale_blockers_and_never_resends_valid_comparisons(
    tmp_path, has_advice, separate
):
    f = Flow(tmp_path)
    host, _ = f.hub.connect(OWNER, "reader")
    old = f.save(*FIRST)
    b, keys = _drafts(f, (LAST if has_advice else ("语言", "英文"),))
    selection = {"batch": b, "ids": [old, *keys]}
    f.approve(**selection)
    f.drain()
    assert bool(f.advice()) == has_advice
    kind, target = ("memory", old[2:]) if separate else ("collection", "个人")
    f.hub.grant(OWNER, host, kind, target, ["read"])
    assert not f.advice()
    p = quote(f, **selection)
    assert p["requests"] == 0
    assert p["unreviewed"] == int(has_advice)
    f.worker.approve(p["payload"], p["proof"])
    f.drain()
    assert len(f.calls) == 1
    (group,) = groups(f, b)
    assert group["status"] == ("unreviewed" if has_advice else "ready")
    if has_advice:
        assert (
            consolidation.commit(f.hub, OWNER, b, [_choose(group)])[0]["status"]
            == "owner_confirmation_required"
        )
        retry = quote(f, retry_unreviewed=True, **selection)
        assert retry["retry_count"] == retry["requests"] == int(not separate)
    else:
        assert quote(f, retry_unreviewed=True, **selection)["retry_count"] == 0


def test_different_bases_are_not_interchangeable_copies(tmp_path):
    f = Flow(tmp_path)
    old = f.save(*FIRST)
    data = [
        {"topic": LAST[0], "value": LAST[1], "scene": "初学者", "base": base}
        for base in ("讲义", "周报")
    ]
    b = consolidation.stage(f.hub, OWNER, json.dumps(data), source="fixture")
    with f.hub.db() as db:
        keys = ["d:" + r["id"] for r in consolidation.materials(db, OWNER, b)]
    assert len(keys) == 2
    p = quote(f, batch=b, ids=[old, *keys])
    assert p["duplicates"] == 0 and len(p["items"]) == 3
    assert "copies" not in p["payload"]["selection"]
    f.worker.approve(p["payload"], p["proof"])
    f.drain()
    assert len(f.calls) == 1 and len(f.calls[0]["groups"]) == 5
    assert len(f.advice()) == 2
    consolidation.edit(f.hub, OWNER, b, keys[0][2:], 1, action="exclude")
    (advice,) = f.advice()
    assert {item["key"] for item in advice["items"]} == {old, keys[1]}
    assert groups(f, b)[0]["status"] == "blocked"
    assert quote(f, batch=b, ids=[old, keys[1]])["requests"] == 0
