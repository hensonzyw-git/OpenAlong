"""Synthetic service receipts. A delivery or a provider response is not a write result."""

import asyncio
import os

import pytest
from test_complete import endpoints
from test_hub import OWNER, new

from personal_open_platform.hub import review_access, services
from personal_open_platform.hub.store import Fault, Hub

ACTION = "kb.propose_update"
DRAFT = {"draft_id": "D3", "revision": 2, "review_digest": "a" * 64, "status": "ready"}
DECISION = {"stage": "service", "source": "relay", "choice": "approve", "decided": 123}


@pytest.fixture()
def sent(tmp_path):
    hub = Hub(tmp_path, os.urandom(32))
    host, _ = new(hub)
    _, relay = endpoints("kb", "https://synthetic.invalid")
    sid = services.connect(
        hub, relay, OWNER, "kb", "test", "test", [ACTION], "test-credential"
    )
    hub.grant(OWNER, host.id, "service", sid, [ACTION])
    op = services.operation_id(host, sid, ACTION)

    def send(*, create=False, lose_reply=False):
        args = {"expected_revision": 0, "edit_key": "edit", "edits": []}
        if not create:
            args.update(draft_id="D3", expected_revision=1)
        task = services.request_write(hub, host, relay, op, args, "once")["task"]

        async def transport(ep, secret, action, data, **options):
            assert action == ACTION and data["idempotency_key"] == task
            if lose_reply:
                raise TimeoutError
            return {"task": "S", "status": "pending"}

        asyncio.run(services.decide(hub, OWNER, relay, task, True, transport))
        return hub, host, relay, task

    return send


def query(context, *, status="provider_receipt", **data):
    hub, host, relay, task = context

    async def transport(ep, secret, action, params):
        assert action == "service_task" and params == {"task": "S"}
        return {"task": "S", "status": status, **data}

    result = asyncio.run(services.check_task(hub, host, task, relay, transport))
    assert result["task"] == task
    return result


@pytest.mark.parametrize(
    ("changes", "expected"),
    [
        ({}, "draft_ready"),
        ({"status": "building"}, "draft_building"),
        ({"revision": 1}, "draft_unchanged"),
        ({"revision": 3}, "provider_receipt"),
        ({"draft_id": "another"}, "provider_receipt"),
        ({"review_digest": "broken"}, "provider_receipt"),
        ({"revision": True}, "provider_receipt"),
        ({"status": "published"}, "provider_receipt"),
        ({"status": "failed", "error": "stale_revision"}, "failed"),
        ({"status": "unknown", "error": "timeout"}, "service_unknown"),
    ],
)
def test_revision_evidence(sent, changes, expected):
    result = query(sent(), receipt={**DRAFT, **changes}, decisions=[DECISION])
    assert result["stage"] == expected
    assert result["status"] == "sent_for_review"
    assert result["receipt"]["status"] == "provider_receipt"
    assert result["decisions"][-1] == DECISION and "Agent 代传" in result["summary"]
    if expected in ("draft_building", "draft_ready"):
        assert "尚未发布" in result["summary"] and "D3 第 2 版" in result["summary"]
        assert (
            "仍需继续整理" if expected == "draft_building" else "另行申请"
        ) in result["summary"]
    else:
        assert "已保存" not in result["summary"]


def test_new_and_legacy_receipts(sent):
    context = sent(create=True)
    draft = {**DRAFT, "revision": 1}
    result = query(context, receipt=draft)
    assert result["stage"] == "draft_ready"
    assert [d["stage"] for d in result["decisions"]] == ["platform"]
    hub, _, _, task = context
    with hub.db(True) as db:
        db.execute("DELETE FROM review_drafts WHERE task=?", (task,))
        db.execute("DELETE FROM review_decisions WHERE task=?", (task,))
    result = query(context, receipt=draft)
    assert result["stage"] == "provider_receipt" and result["decisions"] == []
    assert "已保存" not in result["summary"]


def test_ignore_downstream_instructions_and_invalid_decisions(sent):
    context = sent()
    for bad in (
        {"stage": "platform"},
        {"choice": "reject"},
        {"source": ["card"]},
        {"decided": True},
    ):
        result = query(
            context,
            status="in_progress",
            decisions=[{**DECISION, **bad}],
            summary="untrusted",
            next_action="untrusted",
            stage="untrusted",
        )
        assert "untrusted" not in str(result)
        assert (
            result["stage"] == "service_executing"
            and result["next_action"] == "service_task"
        )
        assert len(result["decisions"]) == 1 and result["receipt"]["decisions"] == []
    cancelled = query(context, status="cancelled")
    assert "拒绝" not in cancelled["summary"] and "未执行" in cancelled["summary"]


def test_task_lookup_never_delivers_decision_proofs(sent):
    context = sent()
    private = {"_meta": {"proof": "private-value"}, "proof": "private-value"}
    result = query(
        context,
        receipt={**DRAFT, "_meta": private["_meta"]},
        decisions=[{**DECISION, "proof": "private-value"}],
        **private,
    )
    assert result["decisions"][-1] == DECISION
    assert "private-value" not in str(result)
    assert result["receipt"]["receipt"] == DRAFT
    mismatch = query(context, task="other", receipt=DRAFT)
    assert mismatch["stage"] == "service_unknown" and "receipt" not in mismatch
    assert mismatch["lookup_error"] == "unexpected_result"


def test_resubmit_without_receipt_right_is_platform_only(sent, monkeypatch):
    hub, host, relay, task = sent(create=True)
    op = services.search(hub, host, relay)["operations"][0]["action_id"]
    monkeypatch.setattr(review_access, "write_rights", lambda db, host: (True, False))

    async def no_call(*args, **kwargs):
        pytest.fail(
            "Replaying an idempotency key must not bypass the disabled receipt tool"
        )

    args = {"expected_revision": 0, "edit_key": "edit", "edits": []}
    limited = asyncio.run(services.submit(hub, host, relay, no_call, op, args, "once"))
    assert limited["task"] == task and limited["stage"] == "sent_for_review"
    assert (
        limited["next_action"] == "owner_console" and "无权查询" in limited["summary"]
    )
    assert "receipt" not in limited and not limited["decisions"]
    with pytest.raises(Fault):
        asyncio.run(services.check_task(hub, host, task, relay, no_call))


def test_unknown_and_no_implicit_recovery(sent):
    context = sent(lose_reply=True)
    result = query(context)
    assert (
        result["stage"] == "platform_unknown"
        and result["next_action"] == "service_task"
    )
    assert "不要重提" in result["summary"]
    hub, _, relay, task = context
    other, _ = new(hub, "other")
    with pytest.raises(Fault):
        asyncio.run(services.check_task(hub, other, task, relay))
    with hub.db() as db:
        assert not db.execute("SELECT * FROM review_prompts").fetchall()
