"""Web console, grants and confirmations follow the same live memory state."""

import pytest
from test_web_console import (
    Browser,
    domain,  # noqa: F401
    extract,
    listed,
    rpc,
)

from personal_open_platform.hub import memory, store


@pytest.fixture
def member(domain):  # noqa: F811
    user = Browser(domain).login("reader", domain.admin.invite())
    hid, key = user.key()
    user.change(hid, tools=["recall_memory", "save_memory"])
    return user, hid, key


def create(user, topic="笔记格式", value="默认使用表格", collection="个人"):
    return memory.manage(
        user.d.hub,
        user.owner,
        operation="save",
        collection=collection,
        topic=topic,
        value=value,
    )["id"]


def pending(user, key, mid, value="只用有序列表"):
    result = rpc(
        user.d.http,
        key,
        "save_memory",
        {"topic": "笔记格式", "value": value, "memory_id": mid, "version": 1},
    )
    assert result["status"] == "pending_confirmation"
    return result["task"]


def confirmation(user, task):
    with user.d.hub.db() as db:
        return tuple(
            db.execute(
                "SELECT status,payload FROM confirmations WHERE owner=? AND id=?",
                (user.owner, task),
            ).fetchone()
        )


@pytest.mark.parametrize("action", ["delete", "merge", "scene"])
def test_outdated_corrections_are_cleared_without_cancelling_new_notes(member, action):
    user, hid, key = member
    hub = user.d.hub
    mid = create(user)
    user.change(hid, kind="collection", target="个人", rights=["read", "update"])
    task = pending(user, key, mid)
    new = rpc(
        user.d.http, key, "save_memory", {"topic": "演讲语气", "value": "使用口语"}
    )
    assert "只用有序列表" in user.http.get("/console/memory").text
    if action == "delete":
        memory.manage(hub, user.owner, operation="delete", mid=mid, version=1)
    elif action == "merge":
        kept = create(user, "阅读排版", "用分点列表")
        with hub.db() as db:
            revision = memory.merge_revision(db, user.owner, kept, mid)
        memory.merge(hub, user.owner, kept, mid, revision)
    else:
        memory.configure(hub, user.owner, mid, 1, 0, aliases=[], scene="培训")
    assert confirmation(user, task) == ("cancelled", None)
    assert user.post("note", target=task, answer="yes").status_code == 403
    page = user.http.get("/console/memory")
    assert page.status_code == 200
    assert "只用有序列表" not in page.text
    if action != "scene":
        assert "默认使用表格" not in page.text and mid not in page.text
    if action == "merge":
        assert "用分点列表" in page.text
    assert "使用口语" in page.text
    assert user.post("note", target=new["task"], answer="yes").status_code == 303
    assert confirmation(user, new["task"]) == ("saved", None)


def test_confirming_one_correction_retires_competing_requests(member):
    user, hid, key = member
    mid = create(user)
    user.change(hid, kind="memory", target=mid, rights=["read", "update"])
    first = pending(user, key, mid)
    second = pending(user, key, mid, "只用段落")
    assert user.post("note", target=first, answer="yes").status_code == 303
    assert confirmation(user, first) == ("saved", None)
    assert confirmation(user, second) == ("cancelled", None)
    assert user.post("note", target=second, answer="yes").status_code == 403
    matches = rpc(user.d.http, key, "recall_memory", {"query": "笔记格式"})["matches"]
    assert [(r["value"], r["version"]) for r in matches] == [("只用有序列表", 2)]


def test_expired_grant_cannot_enable_tools_or_be_restored_by_old_preview(
    member, monkeypatch
):
    user, hid, key = member
    mid = create(user)
    deadline = store.now() + 10
    memory.configure(user.d.hub, user.owner, mid, 1, 0, aliases=[], expires=deadline)
    user.change(hid, kind="memory", target=mid, rights=["read", "update"])
    task = pending(user, key, mid)
    assert listed(user.d, key) == {"recall_memory", "save_memory"}
    change = {
        "tab": "memory",
        "host": hid,
        "kind": "memory",
        "target": mid,
        "signature": user.signature(hid),
    }
    preview = user.post("grant", **change, rights=["read", "update", "auto"])
    assert preview.status_code == 200
    monkeypatch.setattr(store.time, "time", lambda: deadline)
    assert user.post("apply", key=extract(preview, "key")).status_code == 409
    assert user.post("grant", **change, inherit="1").status_code == 409
    assert listed(user.d, key) == set()
    assert "保存记忆" not in user.http.get("/console/home").text
    page = user.http.get("/console/memory")
    assert page.status_code == 200
    assert "默认使用表格" not in page.text and "只用有序列表" not in page.text
    assert user.post("note", target=task, answer="yes").status_code in (403, 409)
    user.change(hid, kind="memory", target=mid, rights=[])
    assert confirmation(user, task) == ("cancelled", None)


def test_last_entry_deleted_still_allows_revoking_collection(member):
    user, hid, key = member
    mid = create(user, collection="课程")
    user.change(hid, kind="collection", target="课程", rights=["read"])
    memory.manage(user.d.hub, user.owner, operation="delete", mid=mid, version=1)
    assert "课程" in user.http.get("/console/agents").text
    user.change(hid, kind="collection", target="课程", rights=[])
    assert "课程" not in user.http.get("/console/agents").text
    assert listed(user.d, key) == set()


def test_sensitive_item_cannot_inherit_broad_collection_permission(member):
    user, hid, _ = member
    mid = create(user)
    with user.d.hub.db(True) as db:
        db.execute("UPDATE memories SET sensitive=1 WHERE id=?", (mid,))
    response = user.post(
        "grant",
        tab="memory",
        host=hid,
        kind="memory",
        target=mid,
        signature=user.signature(hid),
        inherit="1",
    )
    assert response.status_code == 409
