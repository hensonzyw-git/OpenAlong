"""One-off analysis must isolate failed comparisons from unrelated draft groups."""

import json

import httpx
import pytest
from test_semantic_flow import FIRST, LAST, OWNER, Flow

from personal_open_platform.hub import consolidation, deepseek, semantic
from personal_open_platform.hub.store import Fault

INDEPENDENT = ("语言", "英文")


def groups(flow, batch):
    view = consolidation.preview(flow.hub, OWNER, batch)
    return {g["topic"]: g for g in view["groups"]}


@pytest.fixture
def partial(tmp_path, monkeypatch):
    def offline(*args, **kwargs):
        pytest.fail("unexpected real transport")

    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", offline)
    flow = Flow(tmp_path)
    # The successful row is in the middle so pruning it requires index remapping.
    rows = [
        {"topic": topic, "value": value} for topic, value in (FIRST, INDEPENDENT, LAST)
    ]
    batch = consolidation.stage(flow.hub, OWNER, json.dumps(rows), source="合成来源")
    with flow.hub.db() as db:
        keys = {
            r["topic"]: "d:" + r["id"]
            for r in consolidation.materials(db, OWNER, batch)
        }
    scope = flow.approve(batch=batch, ids=list(keys.values()))
    tid, _, _ = flow.worker._claim()
    (task,) = flow.tasks()
    refs = list(json.loads(task["refs"]))
    assert len(refs) == 3 and len(json.loads(task["pairs"])) == 6
    pair = tuple(sorted(refs.index(keys[t]) for t in (FIRST[0], LAST[0])))
    flow.worker._finish(
        tid, deepseek.Result("partial", 1200, failed_groups={pair: "invalid_evidence"})
    )
    return flow, batch, scope, task, keys


def state(flow, scope):
    with flow.hub.db() as db:
        return db.execute(
            "SELECT state FROM model_scopes WHERE id=?", (scope,)
        ).fetchone()[0]


def assert_detached(flow, key):
    with flow.hub.db() as db:
        for query in (
            "SELECT selection FROM model_scopes",
            "SELECT refs FROM model_tasks",
            "SELECT refs FROM model_advice",
            "SELECT lhs FROM model_failures",
            "SELECT rhs FROM model_failures",
        ):
            assert all(key not in (row[0] or "") for row in db.execute(query))


def test_completed_draft_can_be_adopted_before_retrying_only_the_failed_pair(partial):
    flow, batch, scope, task, keys = partial
    before = groups(flow, batch)
    assert state(flow, scope) == "active"
    assert [
        g["topic"] for g in before.values() if g["status"] in ("ready", "duplicate")
    ] == [INDEPENDENT[0]]
    independent = before[INDEPENDENT[0]]
    request = {
        "group": independent["id"],
        "revision": independent["revision"],
        "choice": "adopt",
    }
    (saved,) = consolidation.commit(flow.hub, OWNER, batch, [request])
    assert saved["status"] == "saved" and saved["effective"]
    assert_detached(flow, keys[INDEPENDENT[0]])
    assert state(flow, scope) == "active"
    flow.drain()
    assert flow.calls == []
    with flow.hub.db() as db:
        (remaining,) = db.execute("SELECT lhs,rhs FROM model_failures")
        assert set(remaining) == {keys[FIRST[0]], keys[LAST[0]]}
    flow.worker.resume(task["run"], retry=task["id"])
    flow.drain()
    (wire,) = flow.calls
    assert {item["topic"] for item in wire["items"]} == {FIRST[0], LAST[0]}
    (retried,) = wire["groups"]
    assert set(retried["items"]) == {item["id"] for item in wire["items"]}
    assert [t["cost"] for t in flow.tasks()] == [1200, 1200]
    assert_detached(flow, keys[INDEPENDENT[0]])
    assert state(flow, scope) == "done"
    # A valid result from the retry is still an owner decision, even after deferral.
    (advice,) = flow.advice()
    assert advice["relation"] == "possible_alias"
    semantic.review_advice(flow.hub, OWNER, advice["id"], "defer")
    after = groups(flow, batch)
    assert set(after) == {FIRST[0], LAST[0]}
    assert all(g["status"] == "blocked" and "revision" not in g for g in after.values())
    with flow.hub.db() as db:
        assert db.execute("SELECT count(*) FROM memories").fetchone()[0] == 1
        assert not db.execute("SELECT 1 FROM model_failures").fetchone()


def test_removing_last_failed_pair_closes_one_off_without_resending(partial):
    flow, batch, scope, task, keys = partial
    (first,) = groups(flow, batch)[FIRST[0]]["candidates"]
    consolidation.edit(
        flow.hub, OWNER, batch, first["id"], first["revision"], action="exclude"
    )
    assert_detached(flow, keys[FIRST[0]])
    assert state(flow, scope) == "done"
    after = groups(flow, batch)
    assert set(after) == {INDEPENDENT[0], LAST[0]}
    assert all(g["status"] == "ready" for g in after.values())
    with pytest.raises(Fault):
        flow.worker.resume(task["run"], retry=task["id"])
    flow.drain(weeks=1)
    assert flow.calls == [] and len(flow.tasks()) == 1


def test_owner_cancellation_clears_failed_comparisons_without_retry(partial):
    flow, batch, scope, task, _ = partial
    semantic.revoke(flow.hub, OWNER, scope)
    assert state(flow, scope) == "revoked"
    with flow.hub.db() as db:
        assert not db.execute("SELECT 1 FROM model_failures").fetchone()
    assert all(g["status"] == "ready" for g in groups(flow, batch).values())
    with pytest.raises(Fault, match="inactive_run"):
        flow.worker.resume(task["run"], retry=task["id"])
    flow.drain(weeks=1)
    assert not flow.calls
