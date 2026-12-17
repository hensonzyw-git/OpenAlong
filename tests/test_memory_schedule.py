"""Synthetic Console billing, one-off adoption and offline scheduler checks."""

import sqlite3

import pytest
from test_continuous import Domain
from test_organizer_invalidation import _choose, _drafts
from test_semantic_flow import FIRST, LAST, OWNER, Flow

from personal_open_platform.hub import (
    accounts,
    consolidation,
    continuous,
    memory,
    semantic,
    weekly,
)
from personal_open_platform.hub.store import Fault

OTHER = ("语言", "英文")


def approve(f, q):
    return f.worker.approve(q["payload"], q["proof"])


def adopt(f, batch):
    groups = consolidation.preview(f.hub, OWNER, batch)["groups"]
    results = consolidation.commit(f.hub, OWNER, batch, [_choose(g) for g in groups])
    assert results and all(r["effective"] for r in results)
    return ["m:" + r["id"] for r in results]


@pytest.mark.parametrize("rows", [(FIRST, OTHER), (FIRST, LAST)])
def test_adoption_reuses_settled_checks_across_restart_and_charges_only_new_pairs(
    tmp_path, rows
):
    f = Flow(tmp_path)
    b, keys = _drafts(f, rows)
    f.approve(batch=b, ids=keys)
    f.drain()
    assert len(f.calls) == 1 and len(f.calls[0]["groups"]) == 3
    if LAST in rows:
        (suggestion,) = f.advice()
        semantic.review_advice(f.hub, OWNER, suggestion["id"], "keep")
    ids = adopt(f, b)
    f.worker = semantic.Organizer(
        f.hub, OWNER, "fixture-billing", f.worker.client, f.clock
    )
    f.hub.organizer = f.worker
    with f.hub.db() as db:
        assert not weekly.model(db, OWNER)
    q = f.worker.preview_console(collections=["个人"], future=True)
    assert q["requests"] == q["reserve"] == q["unreviewed"] == 0
    assert set(q["payload"]["selection"]["ids"]) == set(ids)
    approve(f, q)
    f.drain(weeks=1)
    assert len(f.calls) == 1
    f.save("示例", "需要示例")
    f.drain(weeks=1)
    assert len(f.calls) == 2
    wire = f.calls[-1]
    (new,) = [x["id"] for x in wire["items"] if x["topic"] == "示例"]
    assert len(wire["groups"]) == 3 and all(new in g["items"] for g in wire["groups"])


def test_prior_live_counterpart_keeps_only_verified_pairs(tmp_path):
    f = Flow(tmp_path)
    old = f.save(*OTHER)
    b, keys = _drafts(f, [FIRST])
    f.approve(batch=b, ids=[*keys, old])
    f.drain()
    assert len(f.calls[0]["groups"]) == 2
    (fresh,) = adopt(f, b)
    q = f.worker.preview_console(ids=[old, fresh])
    assert q["requests"] == 1 and not q["unreviewed"]
    approve(f, q)
    f.drain(weeks=1)
    assert [i["topic"] for i in f.calls[-1]["items"]] == [OTHER[0]]
    memory.manage(
        f.hub, OWNER, operation="save", mid=fresh[2:], version=1, value="先提供数据"
    )
    f.drain(weeks=1)
    assert len(f.calls) == 3 and len(f.calls[-1]["groups"]) == 2


def test_failed_paid_check_does_not_become_clean_or_replay_on_adoption(tmp_path):
    f = Flow(tmp_path)
    b, keys = _drafts(f, [FIRST])
    f.approve(batch=b, ids=keys)
    f.error = "duplicate_group"
    f.drain()
    (group,) = consolidation.preview(f.hub, OWNER, b)["groups"]
    (result,) = consolidation.commit(f.hub, OWNER, b, [_choose(group, keys[0][2:])])
    assert result["effective"]
    q = f.worker.preview_console(collections=["个人"])
    assert q["requests"] == 0 and q["unreviewed"] == 1
    approve(f, q)
    f.drain(weeks=1)
    assert len(f.calls) == 1
    f.error = None
    q = f.worker.preview_console(collections=["个人"], retry_unreviewed=True)
    assert q["requests"] == q["retry_count"] == 1
    approve(f, q)
    f.drain(weeks=1)
    assert len(f.calls) == 2 and f.tasks()[-1]["state"] == "ok"


def test_one_failed_pair_can_be_retried_without_discarding_successful_checks(tmp_path):
    f = Flow(tmp_path)
    b, keys = _drafts(f, [FIRST, OTHER])
    f.approve(batch=b, ids=keys)
    f.error = "fabricated_pair"
    f.drain()
    q = f.worker.preview_console(batch=b, ids=keys, retry_unreviewed=True)
    assert q["retry_count"] == 1
    approve(f, q)
    f.error = None
    f.drain()
    adopted = adopt(f, b)
    q = f.worker.preview_console(ids=adopted)
    assert q["requests"] == q["unreviewed"] == 0
    approve(f, q)
    f.drain(weeks=1)
    assert [len(wire["groups"]) for wire in f.calls] == [3, 1]


def test_budget_and_rule_to_model_switch_share_an_anchor(tmp_path):
    f = Flow(tmp_path)
    args = {"collections": ["个人"], "future": True}
    with pytest.raises(Fault, match="invalid_budget"):
        f.worker.preview_console(**args)
    q = f.worker.preview_console(**args, monthly=100_000)
    weekly.change(f.hub, OWNER, "", ["个人"], f.now)
    with pytest.raises(Fault, match="preview_required"):
        approve(f, q)
    anchor = f.now + semantic.WEEK
    f.now += 1200
    sid = approve(f, f.worker.preview_console(**args, monthly=100_000))
    with f.hub.db() as db:
        assert weekly.generation(db, OWNER) is None
        assert weekly.model(db, OWNER)["due"] == anchor
    q = f.worker.preview_console(**args)
    with pytest.raises(Fault, match="monthly_change_required"):
        f.worker.preview_console(**args, monthly=120_000)
    semantic.set_monthly(f.hub, OWNER, 100_000, 140_000)
    with pytest.raises(Fault, match="stale_budget"):
        semantic.set_monthly(f.hub, OWNER, 100_000, 120_000)
    with pytest.raises(Fault, match="preview_required"):
        approve(f, q)
    q = f.worker.preview_console(**args)
    assert q["remaining"] == 140_000 and q["cap"] == 100_000
    semantic.set_monthly(f.hub, OWNER, 140_000, 100_000)
    semantic.set_monthly(f.hub, OWNER, 100_000, 140_000)
    with pytest.raises(Fault, match="preview_required"):
        approve(f, q)
    f.save(*OTHER)
    f.drain(weeks=1)
    assert len(f.calls) == 1
    weekly.change(f.hub, OWNER, sid, ["个人"], f.now)
    with f.hub.db() as db:
        assert not weekly.model(db, OWNER)
        assert weekly.next_due(db, OWNER, f.now) == anchor + semantic.WEEK


def members(f):
    with f.hub.db(True) as db:
        db.executescript(accounts.SCHEMA)
        db.executemany(
            """INSERT INTO members(owner,issuer,subject,admin,enabled,created)
               VALUES(?,'issuer',?,?,1,0)""",
            [(OWNER, "owner", 0), ("operator", "operator", 1)],
        )


def enable(f, enabled):
    with f.hub.db(True) as db:
        accounts.set_enabled(db, "operator", OWNER, enabled)


@pytest.mark.parametrize("when", ["after_claim", "in_flight"])
def test_disable_before_handoff_releases_reserve_after_handoff_only_bills(
    tmp_path, monkeypatch, when
):
    f = Flow(tmp_path)
    members(f)
    f.save(*FIRST)
    f.save(*LAST)
    f.approve(collections=["个人"])
    old = f.worker.preview_console(collections=["个人"])
    if when == "in_flight":
        f.in_flight = lambda: enable(f, False)
    else:
        claim = f.worker._claim

        def interrupt():
            job = claim()
            if job:
                q = f.worker.preview_console(collections=["个人"])
                assert q["remaining"] == 30_000_000 - f.tasks()[0]["reserved"]
                enable(f, False)
            return job

        monkeypatch.setattr(f.worker, "_claim", interrupt)
    f.drain(weeks=1)
    (task,) = f.tasks()
    assert not f.advice() and task["refs"] is None
    if when == "after_claim":
        assert f.calls == [] and task["state"] == "cancelled" and task["cost"] == 0
    else:
        assert len(f.calls) == 1 and task["state"] == "stale" and task["cost"] == 1200
    with pytest.raises(Fault, match="account_unavailable"):
        f.worker.preview_console(collections=["个人"])
    enable(f, True)
    with pytest.raises(Fault, match="preview_required"):
        approve(f, old)
    f.drain(weeks=1)
    assert len(f.tasks()) == 1
    with f.hub.db() as db:
        assert not weekly.model(db, OWNER)


def test_due_plan_cannot_advance_over_a_new_approval_or_new_material(
    tmp_path, monkeypatch
):
    f = Flow(tmp_path)
    f.save(*FIRST)
    f.approve(collections=["个人"], future=True)
    f.now += semantic.WEEK
    original = semantic.plan

    def race(*args, **kw):
        yield from original(*args, **kw)
        f.save(*OTHER)

    with monkeypatch.context() as mp:
        mp.setattr(semantic, "plan", race)
        assert not f.worker._enqueue(f.now)
    assert not f.tasks()
    f.drain()
    assert len(f.calls) == 1 and len(f.calls[0]["groups"]) == 3


@pytest.mark.parametrize("change", ["revoke", "edit", "lower_budget"])
def test_claimed_retry_invalidated_before_transport_keeps_the_original_charge(
    tmp_path, change
):
    f = Flow(tmp_path)
    key = f.save(*FIRST)
    f.approve(ids=[key])
    f.error = "duplicate_group"
    f.drain(weeks=1)
    f.error = None
    quote = f.worker.preview_console(ids=[key], retry_unreviewed=True)
    assert quote["retry_count"] == 1
    sid = approve(f, quote)
    f.now += semantic.WEEK
    job = f.worker._claim()
    if change == "revoke":
        semantic.revoke(f.hub, OWNER, sid)
    elif change == "edit":
        memory.manage(
            f.hub, OWNER, operation="save", mid=key[2:], version=1, value="先提供数据"
        )
    else:
        semantic.set_monthly(f.hub, OWNER, 30_000_000, 1)
    assert not f.worker._dispatchable(job[0], job[2])
    first, cancelled = f.tasks()
    assert (
        first["cost"] == 1200
        and cancelled["cost"] == 0
        and cancelled["state"] == "cancelled"
    )
    with f.hub.db() as db:
        assert (
            db.execute("SELECT task FROM model_coverage").fetchone()[0] == first["id"]
        )
    assert len(f.calls) == 1


def test_scope_changes_keep_receipts_local_but_do_not_mark_them_valid(tmp_path):
    f = Flow(tmp_path)
    b, keys = _drafts(f, [FIRST, OTHER])
    f.approve(batch=b, ids=keys)
    f.drain()
    adopted = adopt(f, b)
    host, _ = f.hub.connect(OWNER, "fixture")
    f.hub.grant(OWNER, host, "collection", "个人", ["read"])
    quote = f.worker.preview_console(ids=adopted)
    assert quote["unreviewed"] == 3 and quote["requests"] == 0
    approve(f, quote)
    f.drain(weeks=1)
    assert len(f.calls) == 1
    other = f.save(*FIRST, owner="another")
    with pytest.raises(Fault, match="unknown_material"):
        f.worker.preview_console(ids=[other])
    with pytest.raises(Fault, match="model_unavailable"):
        semantic.set_monthly(f.hub, "another", 30_000_000, 1000)


def test_account_disable_and_snapshot_invalidation_discard_rule_authority(tmp_path):
    f = Flow(tmp_path)
    members(f)
    weekly.change(f.hub, OWNER, "", ["个人"], f.now)
    weekly.change(f.hub, "operator", "", ["个人"], f.now)
    enable(f, False)
    enable(f, True)
    with f.hub.db(True) as db:
        assert not weekly.generation(db, OWNER)
        assert weekly.generation(db, "operator")
        continuous.invalidate_snapshot(db)
        assert not weekly.generation(db, "operator")


def test_old_snapshot_cannot_restart_a_stopped_rule_plan(tmp_path):
    d = Domain(tmp_path)
    owner = d.sessions.owner
    initial = d.hub.checkpoint.read_text()
    weekly.change(d.hub, owner, "", ["个人"], 1)
    started = d.hub.checkpoint.read_text()
    assert initial != started
    with d.hub.db() as db, sqlite3.connect(tmp_path / "snapshot") as saved:
        rev = weekly.generation(db, owner)
        db.backup(saved)
    weekly.change(d.hub, owner, rev, [], 2)
    assert d.hub.checkpoint.read_text() != started
    with (
        sqlite3.connect(d.hub.path) as db,
        sqlite3.connect(tmp_path / "snapshot") as saved,
    ):
        saved.backup(db)
    d.restart()
    with d.hub.db() as db:
        assert not weekly.generation(db, owner)
