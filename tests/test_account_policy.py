"""Real Console, OAuth, Key and MCP handlers with synthetic users and providers."""

import re

import pytest
from test_continuous import SUB, mcp, rpc
from test_web_console import (
    Browser,
    agent,
    book,
    extract,
    listed,
    operation,
    web_domain,
)

from personal_open_platform.hub import account_policy as policy
from personal_open_platform.hub import accounts, memory
from personal_open_platform.hub.store import Fault


@pytest.fixture
def app(tmp_path, monkeypatch):
    yield from web_domain(tmp_path, monkeypatch)


def revision(u):
    with u.d.hub.db() as db:
        return policy.settings(db, u.owner)["revision"]


def set_rule(u, kind, target="", rights=(), **options):
    response = u.post(
        "account_rule",
        revision=revision(u),
        kind=kind,
        target=target,
        rights=list(rights),
        **options,
    )
    assert response.status_code == 303, response.text[:450]


def project(d, key):
    return rpc(
        d.http,
        key,
        "project_create",
        {"title": "展览目录", "idempotency_key": "test-create"},
    )["project_id"]


def selected(d, key, topic):
    return rpc(d.http, key, "recall_memory", {"query": topic})["matches"]


def test_fresh_account_one_consent_and_two_keys(app):
    d = app
    u = Browser(d).login("alice", d.admin.invite())
    other = Browser(d).login("bob", d.admin.invite())
    aid, a = u.key("A")
    assert {"project_create", "save_memory", "recall_memory"} <= listed(d, a)
    pid = project(d, a)
    bid, b = u.key("B")
    _, c = other.key("C")
    assert rpc(d.http, c, "project_list", {})["projects"] == []
    assert rpc(d.http, b, "project_list", {})["projects"][0]["id"] == pid
    page = u.http.get("/console/agents")
    assert "账号权限" in page.text
    assert "分配对象" not in page.text and 'value="configure"' not in page.text
    for tab in ("memory", "services", "projects"):
        assert u.http.get("/console/" + tab).status_code == 200
    # A restricted client must not regain write access by posting old capability names.
    assert agent(d, "alice", ["save"]).status_code == 409
    oauth = agent(d, "alice", [])().json()["access_token"]
    assert "project_list" in listed(d, oauth) and "project_append" not in listed(
        d, oauth
    )
    assert "save_memory" not in listed(d, oauth)
    for op in ("configure", "grant"):
        assert u.post(op, host=aid, signature=u.signature(aid)).status_code == 409
    with pytest.raises(Fault, match="policy_changed"):
        d.hub.grant(u.owner, aid, "project", pid, ["append"])
    before = revision(u)
    set_rule(u, "project", pid, accounts.READ_PROJECT)
    assert (
        u.post(
            "account_rule",
            revision=before,
            kind="project",
            target=pid,
            rights=["append"],
        ).status_code
        == 409
    )
    assert (
        other.post(
            "account_rule",
            revision=revision(other),
            kind="project",
            target=pid,
            rights=["append"],
        ).status_code
        == 403
    )
    for key in [a, b]:
        assert "project_append" not in listed(d, key)
        assert (
            rpc(d.http, key, "project_append", {"project_id": pid})["error"]
            == "read_only"
        )
    set_rule(u, "defaults", proactive="1", preset=["project.list"])
    assert "project_create" not in listed(d, a)
    assert not rpc(d.http, oauth, "project_list", {})["proactive"]
    assert u.post("revoke", target=bid, confirm="1").status_code == 303
    assert mcp(d.http, d.path, b).status_code == 401
    assert "project_list" in listed(d, a)
    set_rule(u, "project", pid, [])
    assert rpc(d.http, oauth, "project_list", {})["projects"] == []
    assert rpc(d.http, u.key("after")[1], "project_list", {})["projects"] == []


def test_shared_memory_and_explicit_override(app):
    d, u = app, app.admin
    _aid, a = u.key("A")
    topic = "阅读习惯"
    first = rpc(d.http, a, "save_memory", {"topic": topic, "value": "先列出取舍"})
    assert first["status"] == "pending_confirmation"
    assert u.post("note", target=first["task"], answer="yes").status_code == 303
    b = u.key("B")[1]
    row = selected(d, b, topic)[0]
    mid = row["id"]
    edit = {
        "memory_id": mid,
        "version": row["version"],
        "topic": topic,
        "value": "先写结论",
    }
    set_rule(u, "collection", "个人", ["read", "update", "auto"])
    assert rpc(d.http, b, "save_memory", edit)["status"] == "saved"
    assert selected(d, a, topic)[0]["value"] == "先写结论"
    assert (
        rpc(d.http, a, "save_memory", {**edit, "value": "先写时间"})["error"]
        == "version_conflict"
    )
    set_rule(u, "memory", mid, ["read"])
    assert rpc(
        d.http, a, "save_memory", {**edit, "version": 2, "value": "先写标题"}
    ).get("error")
    set_rule(u, "memory", mid, [])
    for key in (a, b, u.key("C")[1]):
        assert not selected(d, key, topic)
    # The browser sends the unsaved checkbox selection even for "恢复继承".
    set_rule(u, "memory", mid, ["auto"], inherit="1")
    set_rule(u, "collection", "个人", ["read", "update"])
    pending = rpc(d.http, b, "save_memory", {**edit, "version": 2, "value": "先写要点"})
    assert pending["status"] == "pending_confirmation"
    set_rule(u, "collection", "个人", ["read"])
    assert u.post("note", target=pending["task"], answer="yes").status_code == 403
    assert "save_memory" not in listed(d, a)
    memory.manage(d.hub, u.owner, operation="delete", mid=mid, version=2)
    assert not selected(d, b, topic)


def test_memory_policy_is_opt_in_scoped_and_checked_again_at_write(app):
    d, u = app, app.admin
    a, b = u.key("A")[1], u.key("B")[1]
    other = Browser(d).login("another", d.admin.invite()).key("C")[1]
    query = {"query": "阅读习惯"}
    disabled = {"can_save": True, "can_auto_save": False}
    enabled = {"can_save": True, "can_auto_save": True}
    blocked = {"can_save": False, "can_auto_save": False}

    def policy_for(key):
        return rpc(d.http, key, "recall_memory", {**query, "include_policy": True})

    def counts():
        with d.hub.db() as db:
            return tuple(
                db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
                for table in ("confirmations", "memory_candidates", "memories")
            )

    def save(key, **args):
        return rpc(
            d.http,
            key,
            "save_memory",
            {
                "topic": query["query"],
                "value": "先列出取舍",
                "mode": "automatic",
                **args,
            },
        )

    assert "default_policy" not in rpc(d.http, a, "recall_memory", query)
    before = counts()
    assert policy_for(a)["default_policy"] == disabled
    assert save(a)["error"] == "auto_save_disabled"
    for invalid in ("", "auto", "confirmed", None, 1, False):
        assert save(a, mode=invalid)["error"] == "invalid_arguments"
    assert counts() == before
    set_rule(u, "collection", "个人", ["read", "update", "auto"])
    assert policy_for(a)["default_policy"] == enabled
    saved = save(a)
    assert saved["status"] == "saved"
    hit = policy_for(b)["matches"][0]
    assert hit["policy"] == enabled and hit["id"] == saved["id"]
    assert "policy" not in selected(d, b, query["query"])[0]
    assert policy_for(other)["matches"] == []
    assert policy_for(other)["default_policy"] == disabled

    edit = {"memory_id": hit["id"], "version": hit["version"], "value": "先写结论"}
    assert save(b, **edit)["status"] == "saved"
    second = policy_for(a)["matches"][0]
    assert second["id"] == hit["id"] and second["version"] == hit["version"] + 1
    assert second["value"] == edit["value"]
    assert save(a, **{**edit, "value": "先写时间"})["error"] == "version_conflict"
    edit.update(version=second["version"], value="先写要点")
    set_rule(u, "memory", hit["id"], ["read", "update"])
    before = counts()
    assert policy_for(b)["default_policy"] == enabled
    assert policy_for(b)["matches"][0]["policy"] == disabled
    assert save(a, **edit)["error"] == "auto_save_disabled"
    assert counts() == before
    assert save(a, mode="requested", **edit)["status"] == "pending_confirmation"
    assert policy_for(b)["matches"][0]["value"] == "先写结论"
    set_rule(u, "memory", hit["id"], ["read"])
    assert policy_for(a)["matches"][0]["policy"] == blocked
    assert save(b, **edit).get("error")
    set_rule(u, "memory", hit["id"], [])
    assert policy_for(a)["matches"] == []
    set_rule(u, "collection", "个人", ["read"])
    assert policy_for(b)["default_policy"] == blocked


def test_read_token_and_positive_item_policy_override(app):
    d = app
    user = Browser(d).login("reader", d.admin.invite())
    key = user.key("writing client")[1]
    read_only = agent(d, "reader", [])().json()["access_token"]
    assert "save_memory" not in listed(d, read_only)
    args = {"topic": "图表样式", "value": "优先折线图"}
    query = {"query": args["topic"], "include_policy": True}
    # Legacy calls still respect the owner's confirmed policy in either state.
    pending = rpc(d.http, key, "save_memory", args)
    assert pending["status"] == "pending_confirmation"
    assert user.post("note", target=pending["task"], answer="no").status_code == 303
    grant = ["read", "update", "auto"]
    set_rule(user, "collection", "个人", grant)
    saved = rpc(d.http, key, "save_memory", args)
    assert saved["status"] == "saved"
    read = rpc(d.http, read_only, "recall_memory", query)
    assert (
        read["default_policy"]
        == read["matches"][0]["policy"]
        == {
            "can_save": False,
            "can_auto_save": False,
        }
    )
    set_rule(user, "collection", "个人", ["read", "update"])
    set_rule(user, "memory", saved["id"], grant)
    current = rpc(d.http, key, "recall_memory", query)
    assert not current["default_policy"]["can_auto_save"]
    row = current["matches"][0]
    assert row["policy"]["can_auto_save"]
    assert (
        rpc(
            d.http,
            key,
            "save_memory",
            {
                **args,
                "value": "优先柱状图",
                "mode": "automatic",
                "memory_id": row["id"],
                "version": row["version"],
            },
        )["status"]
        == "saved"
    )


def test_approved_remote_tool_and_narrowing(app):
    d, u = app, app.admin
    a = u.key("A")[1]
    sid = u.link(credential="from-service-only").headers["location"].split("#s-")[1]
    assert u.review(sid).status_code == 303
    b = u.key("B")[1]
    for key in (a, b):
        assert "execute_read_tool" in listed(d, key)
        assert "合成结果" in str(book(d, key, operation(d, key)))
    old = operation(d, a)
    d.wire.changed = True
    assert u.post("sync", sid=sid).status_code == 303
    assert book(d, a, old).get("error")
    for key in (a, b, u.key("after")[1]):
        assert "execute_read_tool" not in listed(d, key)
    assert u.review(sid).status_code == 303
    assert "execute_read_tool" in listed(d, a)
    assert (
        u.post("status", target=sid, state="removed", confirm="yes").status_code == 303
    )
    assert "execute_read_tool" not in listed(d, u.key("after2")[1])
    with d.hub.db() as db:
        assert ("service", sid) not in policy.rules(db, u.owner)


def test_explicit_transition_compare_and_swap(app):
    d, u = app, app.admin
    with d.hub.db(True) as db:
        db.execute("DELETE FROM account_policy WHERE owner=?", (u.owner,))
    aid, a = u.key("A")
    bid, b = u.key("B")
    for hid in (aid, bid):
        u.change(hid, tools=["recall_memory", "save_memory"])
        u.change(
            hid,
            kind="collection",
            target="个人",
            rights=["read", "update", "auto"] if hid == aid else ["read"],
        )
    assert "save_memory" in listed(d, a) and "save_memory" not in listed(d, b)
    page = u.http.get("/console/agents")
    stale = extract(page, "snapshot")
    old = u.post(
        "grant",
        kind="collection",
        target="个人",
        host=aid,
        rights=["read"],
        signature=u.signature(aid),
    )
    u.change(aid, kind="collection", target="个人", rights=["read", "update"])
    assert u.post("unify", snapshot=stale, confirm="yes").status_code == 409
    page = u.http.get("/console/agents")
    checked = dict(re.findall(r'name="(rule_\d+)" value="([^"]+)" checked', page.text))
    assert list(checked.values()) == ["read"]
    blocked = rpc(d.http, a, "save_memory", {"topic": "版式", "value": "单栏"})["task"]
    assert (
        u.post(
            "unify", snapshot=extract(page, "snapshot"), confirm="yes", **checked
        ).status_code
        == 303
    )
    assert u.post("apply", key=extract(old, "key")).status_code == 409
    assert u.post("note", target=blocked, answer="yes").status_code == 403
    for key in (a, b, u.key("next")[1]):
        assert listed(d, key) == {"recall_memory", "project_list"}
    with d.hub.db() as db:
        assert accounts.lookup(db, d.issuer, SUB)["generation"] == 2


def test_imported_owner_only_before_any_agent_stays_private(app):
    from test_console_transfer import batch, multipart, upload

    d, u = app, app.admin
    # No connection existed during import. Later connections must not inherit it.
    answer = upload(u, '[{"topic":"旅行","value":"留白"}]', source="合成副本")
    proofs = re.findall(r'name="reviewed" value="([^"]+)"', answer.text)
    proofs = list(dict.fromkeys(proofs))
    assert len(proofs) == 1
    assert multipart(u, "commit", batch=batch(u), reviewed=proofs).status_code == 200
    with d.hub.db() as db:
        row = memory.find(db, u.owner, "个人", "旅行")
        assert row and policy.rules(db, u.owner)["memory", row["id"]] == set()
    a = u.key("A")[1]
    assert not selected(d, a, "旅行")
    set_rule(u, "collection", "个人", ["read", "update", "auto"])
    assert not selected(d, u.key("B")[1], "旅行")
    set_rule(u, "memory", row["id"], inherit="1")
    assert selected(d, a, "旅行")[0]["value"] == "留白"


def test_unchanged_collection_keeps_existing_host_grant_revision(app):
    d, u = app, app.admin
    hid, _ = u.key("A")

    def grant_revision():
        with d.hub.db() as db:
            return db.execute(
                "SELECT rev FROM memory_grant_revisions WHERE host=? AND kind='collection' AND target='个人'",
                (hid,),
            ).fetchone()[0]

    before = grant_revision()
    set_rule(u, "collection", "个人", ["read", "update"])
    assert grant_revision() == before
    set_rule(u, "collection", "个人", ["read"])
    assert grant_revision() != before


def test_pending_service_request_dies_on_withdrawal(app):
    from personal_open_platform.hub import services

    d, u = app, app.admin
    a = u.key("A")[1]
    action = "finance.log_expense"
    sid = services.connect(
        d.hub,
        d.endpoints,
        u.owner,
        "finance",
        "测试账本",
        "synthetic",
        [action],
        "test-credential",
        web_token=u.token,
    )
    b = u.key("B")[1]
    for key in (a, b):
        assert "request_service_write" in listed(d, key)
    args = {
        "action_id": operation(d, a, action),
        "arguments": {"amount": 5},
        "idempotency_key": "once",
    }
    task = rpc(d.http, a, "request_service_write", args)["task"]
    set_rule(u, "service", sid, [])
    assert "request_service_write" not in listed(d, b)
    assert "request_service_write" not in listed(d, u.key("C")[1])
    set_rule(u, "service", sid, [action])
    assert u.post("decide", target=task, answer="yes", confirm=1).status_code == 409
    with d.hub.db() as db:
        assert tuple(
            db.execute(
                "SELECT state,payload FROM requests WHERE id=?", (task,)
            ).fetchone()
        ) == ("cancelled", None)


def test_stale_oauth_binding_cannot_change_grant_or_reactivate(app):
    d, u = app, app.admin
    issued = agent(d, SUB, [])().json()
    hid = issued["binding"]

    def begin():
        consent = d.sessions.begin("codex", ["platform.use"], hid)
        agreement, _ = accounts.consent_options(d.hub, consent, SUB)
        return accounts.pick(agreement, {})

    active = begin()
    with pytest.raises(Fault, match="invalid_grant"):
        d.sessions.issue(active, "invalid-installation")
    assert "recall_memory" in listed(d, issued["access_token"])
    set_rule(u, "collection", "个人", [])
    with pytest.raises(Fault, match="policy_changed"):
        d.sessions.issue(active, issued["installation"])
    assert "recall_memory" not in listed(d, issued["access_token"])
    new = d.sessions.issue(begin(), issued["installation"])
    assert new["binding"] == hid and new["restored"]
    assert "recall_memory" not in listed(d, new["access_token"])
    active = begin()
    assert u.post("revoke", target=hid, confirm="yes").status_code == 303
    with pytest.raises(Fault, match="invalid_grant"):
        d.sessions.issue(active, new["installation"])
    fresh = agent(d, SUB, [])().json()
    assert fresh["binding"] != hid and not fresh["restored"]
    assert "recall_memory" not in listed(d, fresh["access_token"])
    assert mcp(d.http, d.path, new["access_token"]).status_code == 401
