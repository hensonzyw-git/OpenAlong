"""Synthetic multi-user memory checks across MCP, browser approvals and local review."""

import json

import pytest
import test_web_console
from test_web_console import Browser, rpc

from personal_open_platform.hub import memory, semantic
from personal_open_platform.hub.store import Fault

domain = test_web_console.domain


def agent(d, *, auto):
    user = Browser(d).login("alice", d.admin.invite())
    hid, key = user.key()
    user.change(hid, tools=["save_memory", "recall_memory"])
    rights = ["read", "update"]
    if auto:
        rights.append("auto")
    user.change(hid, kind="collection", target="个人", rights=rights)
    return user, hid, key


def test_reviewed_correction_sealed_for_owner_and_original_task(domain):
    d = domain
    user, hid, key = agent(d, auto=False)
    other = Browser(d).login("bob", d.admin.invite())
    initial = {
        "operation": "save",
        "collection": "个人",
        "topic": "写作语言",
        "value": "英文",
    }
    with pytest.raises(Fault, match="forbidden"):
        memory.manage(d.hub, user.owner, web_token=other.token, **initial)
    mid = memory.manage(d.hub, user.owner, web_token=user.token, **initial)["id"]
    memory.configure(d.hub, user.owner, mid, 1, 0, aliases=["行文语言"])
    args = {"topic": "行文语言", "value": "法文", "memory_id": mid, "version": 1}
    result = rpc(d.http, key, "save_memory", args)
    assert result["status"] == "pending_confirmation"
    task = result["task"]
    with d.hub.db() as db:
        sealed = db.execute(
            "SELECT payload FROM confirmations WHERE id=?", (task,)
        ).fetchone()[0]
        assert json.loads(d.hub.open_secret(user.owner, task, sealed)) == dict(
            args, collection="个人"
        )
        for owner, ref in [(other.owner, task), (user.owner, "other-task")]:
            with pytest.raises(Fault, match="key_mismatch"):
                d.hub.open_secret(owner, ref, sealed)
        assert not memory.review(db, user.owner)["pending"]
    assert other.post("note", target=task, answer="yes").status_code == 403
    assert (
        rpc(d.http, key, "recall_memory", {"query": "行文语言"})["matches"][0]["value"]
        == "英文"
    )
    assert user.post("note", target=task, answer="yes").status_code == 303
    (item,) = rpc(d.http, key, "recall_memory", {"query": "行文语言"})["matches"]
    assert (item["id"], item["topic"], item["value"], item["version"]) == (
        mid,
        "写作语言",
        "法文",
        2,
    )
    with d.hub.db() as db:
        assert tuple(
            db.execute(
                "SELECT status,payload FROM confirmations WHERE id=?", (task,)
            ).fetchone()
        ) == ("saved", None)
        host = d.hub.requesting_host(db, hid, user.owner)
    with pytest.raises(Fault, match="version_conflict"):
        memory.save(d.hub, host, "个人", **dict(args, value="西班牙文"))
    with d.hub.db() as db:
        assert not memory.review(db, user.owner)["pending"]
        assert not db.execute(
            "SELECT 1 FROM confirmations WHERE status='pending'"
        ).fetchone()
    local = semantic.Organizer(d.hub, d.admin.owner, "synthetic", object())
    with pytest.raises(Fault, match="unknown_material"):
        local.preview(ids=["m:" + mid], cap=1, monthly=1)


def test_only_authorized_auto_writes_leave_owner_conflict_candidates(domain):
    d = domain
    user, hid, key = agent(d, auto=True)
    mid = rpc(d.http, key, "save_memory", {"topic": "写作语言", "value": "英文"})["id"]
    memory.configure(d.hub, user.owner, mid, 1, 0, aliases=["行文语言"])
    args = {"topic": "行文语言", "value": "法文", "memory_id": mid, "version": 1}
    assert rpc(d.http, key, "save_memory", args)["version"] == 2
    with d.hub.db() as db:
        host = d.hub.requesting_host(db, hid, user.owner)
    with pytest.raises(Fault, match="version_conflict"):
        memory.save(d.hub, host, "个人", **dict(args, value="德文"))
    with d.hub.db() as db:
        (question,) = memory.review(db, user.owner)["pending"]
        (proposal,) = question["options"]
        assert (question["value"], proposal["value"], proposal["kind"]) == (
            "法文",
            "德文",
            "version",
        )
        assert not memory.review(db, d.admin.owner)["pending"]
        assert not db.execute("SELECT 1 FROM confirmations").fetchone()
    user.change(hid, tools=["recall_memory"])
    with pytest.raises(Fault, match="forbidden"):
        memory.save(d.hub, host, "个人", **dict(args, value="俄文", version=2))
    assert memory.recall(d.hub, host, "写作语言")["matches"][0]["value"] == "法文"
    user.change(hid, tools=["save_memory"])
    with pytest.raises(Fault, match="forbidden"):
        memory.recall(d.hub, host, "行文语言")
    with pytest.raises(Fault, match="owner_confirmation_required"):
        memory.save(d.hub, host, "个人", **dict(args, value="俄文", version=2))
    assert memory.save(d.hub, host, "个人", "周报开头", "列出结论")["status"] == "saved"


def test_reviewed_write_cannot_be_replayed_after_permission_change(domain):
    d = domain
    user, hid, key = agent(d, auto=False)
    new = {"topic": "输出格式", "value": "Markdown"}
    task = rpc(d.http, key, "save_memory", new)["task"]
    user.change(hid, tools=["recall_memory"])
    user.change(hid, tools=["recall_memory", "save_memory"])
    with d.hub.db(True) as db:
        assert tuple(
            db.execute(
                "SELECT status,payload FROM confirmations WHERE id=?", (task,)
            ).fetchone()
        ) == ("cancelled", None)
        with pytest.raises(Fault, match="no_pending_task"):
            memory.confirm(db, d.hub, user.owner, task, True)
    assert not rpc(d.http, key, "recall_memory", {"query": "输出格式"})["matches"]


def test_new_note_cannot_overwrite_an_alias_created_while_waiting(domain):
    d = domain
    user, _, key = agent(d, auto=False)
    task = rpc(d.http, key, "save_memory", {"topic": "输出格式", "value": "Markdown"})[
        "task"
    ]
    mid = memory.manage(
        d.hub,
        user.owner,
        operation="save",
        collection="个人",
        topic="交付格式",
        value="PDF",
        web_token=user.token,
    )["id"]
    memory.configure(d.hub, user.owner, mid, 1, 0, aliases=["输出格式"])
    assert user.post("note", target=task, answer="yes").status_code == 409
    (item,) = rpc(d.http, key, "recall_memory", {"query": "输出格式"})["matches"]
    assert (item["id"], item["value"], item["version"]) == (mid, "PDF", 1)
    with d.hub.db() as db:
        assert not memory.review(db, user.owner)["pending"]
    assert user.post("note", target=task, answer="no").status_code == 303
