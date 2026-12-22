"""Cross-agent indexing and history through the real MCP and Console ASGI routes."""

import asyncio
import json
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from threading import Barrier
from unittest.mock import AsyncMock, patch

import pytest
from mcp.server.streamable_http import StreamableHTTPServerTransport
from test_agent_setup import commit, git
from test_hub import rpc
from test_personal_services import mcp
from test_web_console import Browser, listed, web_domain

from personal_open_platform.hub import (
    account_policy,
    accounts,
    agent_setup,
    diagnostics,
    project_index,
    projects,
)
from personal_open_platform.hub.agent_setup import event
from personal_open_platform.hub.entry import TOOLS
from personal_open_platform.hub.proposal_delivery import Proposal, ProposalCall, handoff
from personal_open_platform.hub.store import digest, now

REPO = "git:" + digest("example/catalog")
SECOND = "git:" + digest("example/query")
FORK = "git:" + digest("fork/catalog")
WORK = "workspace:" + digest("local folder")
SHA = "d" * 40


@pytest.fixture
def domain(tmp_path, monkeypatch):
    yield from web_domain(tmp_path, monkeypatch)


def connect(domain, user, name):
    return partial(rpc, domain.http, user.key(name)[1])


def register(c, repo, idem, **data):
    return c(
        "project_create",
        {"title": "展览目录", "repository_id": repo, "idempotency_key": idem, **data},
    )


def append(c, pid, idem, **data):
    return c(
        "project_append",
        {
            "mode": "requested",
            "kind": "observation",
            "text": "已核对",
            "project_id": pid,
            "idempotency_key": idem,
            **data,
        },
    )


def configure(user, **fields):
    with user.d.hub.db() as db:
        revision = account_policy.settings(db, user.owner)["revision"]
    result = user.post("account_rule", revision=revision, **fields)
    assert result.status_code == 303, result.text


def auto(user, enabled):
    configure(
        user,
        kind="defaults",
        create="1",
        proactive=str(int(enabled)),
        preset=sorted(accounts.READ_PROJECT | {"project.append"}),
    )


def test_import_is_atomic_idempotent_and_account_local(domain):
    d = domain
    me = Browser(d).login("owner_a", d.admin.invite())
    a = connect(d, me, "desktop")
    b = connect(d, me, "work")
    with ThreadPoolExecutor(2) as pool:
        replies = list(pool.map(lambda c: register(c, REPO, "a"), [a, b]))
    assert sorted(r.get("status", r.get("error")) for r in replies) == [
        "created",
        "repository_needs_review",
    ]
    winner = (a, b)[next(i for i, r in enumerate(replies) if "project_id" in r)]
    pid = register(winner, REPO, "a")["project_id"]
    assert register(winner, REPO, "a", title="变更")["error"] == "idempotency_conflict"
    assert register(b, SECOND, "b", project_id=pid, title="检索")["status"] == "linked"
    for repository in (FORK, WORK):
        assert register(a, repository, repository)["project_id"] != pid
    index = b("project_list", {})
    assert index["proactive"] is False
    assert len(index["projects"]) == 3
    hit = next(p for p in index["projects"] if p["id"] == pid)
    assert hit["can_append"]
    assert [r["alias"] for r in hit["bindings"]] == ["展览目录", "检索"]
    assert hit["last_activity"] is None
    assert b("project_context", {"project_id": pid})["recent_records"] == []
    other = connect(d, Browser(d).login("owner_b", d.admin.invite()), "elsewhere")
    assert register(other, REPO, "a")["project_id"] != pid
    assert (
        register(other, SECOND, "b", project_id=pid)["error"]
        == "repository_needs_review"
    )
    assert (
        register(a, "https://example.invalid/secret", "raw")["error"]
        == "invalid_arguments"
    )

    configure(me, kind="project", target=pid, rights=["project.list"])
    one = next(p for p in b("project_list", {})["projects"] if p["id"] == pid)
    assert not one["can_append"] and "last_activity" not in one
    assert (
        register(a, "git:" + digest("another"), "attach", project_id=pid)["error"]
        == "repository_needs_review"
    )
    configure(me, kind="project", target=pid, rights=[])
    assert pid not in str(b("project_list", {}))
    # Neither a previous receipt nor a conflicting new request can reveal the hidden target.
    for r in (
        register(winner, REPO, "a"),
        register(a, REPO, "stale"),
        register(a, WORK, "other", project_id=pid),
    ):
        assert r["error"] == "repository_needs_review"
        assert set(r) == {"error", "request_id"}


def test_imported_activity_has_no_claim_about_commit_contents(domain):
    user = Browser(domain).login("preview", domain.admin.invite())
    c = connect(domain, user, "agent")
    stamp = now() - 100
    pid = register(c, REPO, "first", last_commit_at=stamp)["project_id"]
    latest = c("project_list", {})["projects"][0]["last_activity"]
    assert latest["at"] == stamp and latest["source"] == "git_preview"
    assert c("project_context", {"project_id": pid})["recent_records"] == []
    assert (
        register(c, SECOND, "future", last_commit_at=now() + 600)["error"]
        == "invalid_activity"
    )
    append(c, pid, "recent", topic="新任务")
    assert c("project_list", {})["projects"][0]["last_activity"]["topic"] == "新任务"


def test_rebinding_checks_both_projects_and_preserves_history(domain, monkeypatch):
    d = domain
    me = Browser(d).login("bindings", d.admin.invite())
    a = connect(d, me, "A")
    b = connect(d, me, "B")
    instant = now() - 100
    monkeypatch.setattr(project_index, "now", lambda: instant)
    first = register(a, REPO, "first")["project_id"]
    second = register(a, SECOND, "second")["project_id"]
    before = instant - 10
    old = append(
        a,
        first,
        "old",
        mode="backfill",
        occurred_at=before,
        repository_id=REPO,
        commit=SHA,
    )
    assert (
        register(b, REPO, "move", project_id=second)["error"]
        == "repository_needs_review"
    )
    move = {"project_id": second, "previous_project_id": first}
    configure(me, kind="project", target=first, rights=sorted(accounts.READ_PROJECT))
    assert register(b, REPO, "move", **move)["error"] == "repository_needs_review"
    configure(
        me,
        kind="project",
        target=first,
        rights=sorted(accounts.READ_PROJECT | {"append"}),
    )
    instant += 20
    assert register(b, REPO, "move", **move)["status"] == "linked"
    assert register(b, REPO, "move", **move)["project_id"] == second
    assert register(a, REPO, "stale", **move)["error"] == "repository_needs_review"
    assert register(a, REPO, "first")["error"] == "repository_needs_review"
    assert (
        b("project_context", {"project_id": first})["recent_records"][0]["id"]
        == old["record_id"]
    )
    assert not b("project_context", {"project_id": second})["recent_records"]
    assert (
        projects.export_project(d.hub, me.owner, first)["binding_history"][0][
            "detached"
        ]
        == instant
    )
    uncertain = instant
    instant += 20
    for project, at in ((second, before), (second, uncertain), (first, instant)):
        result = append(
            a,
            project,
            "late",
            mode="backfill",
            occurred_at=at,
            repository_id=REPO,
            commit=SHA,
        )
        assert result["error"] == "repository_needs_review"
    assert (
        append(
            a,
            first,
            "late",
            mode="backfill",
            occurred_at=before,
            repository_id=REPO,
            commit=SHA,
        )["status"]
        == "recorded"
    )
    assert (
        append(a, second, "current", repository_id=REPO, commit=SHA)["error"]
        == "repository_needs_review"
    )
    assert (
        append(
            b, second, "current", repository_id=REPO, occurred_at=instant, commit=SHA
        )["status"]
        == "recorded"
    )


def test_hook_checks_console_and_matches_server_receipts(domain):
    d = domain
    me = Browser(d).login("events", d.admin.invite())
    a = connect(d, me, "build")
    pid = register(a, REPO, "create")["project_id"]
    b = connect(d, me, "review")
    other = register(b, FORK, "fork")["project_id"]
    data = event(REPO, SHA, now() - 30)
    key = data["event_id"]
    for mode in ("requested", "backfill", "automatic"):
        assert append(a, pid, key, mode=mode, **data)["error"] == "proactive_disabled"
    assert append(a, pid, key, **data)["error"] == "proactive_disabled"
    assert append(a, pid, "other", **data)["error"] == "proactive_disabled"
    assert append(a, pid, key)["error"] == "proactive_disabled"
    auto(me, True)
    assert b("project_list", {})["proactive"] is True
    assert (
        append(a, pid, "alias", mode="automatic", **data)["error"]
        == "invalid_hook_event"
    )
    assert (
        append(a, other, key, mode="automatic", **data)["error"]
        == "repository_needs_review"
    )
    assert (
        append(a, pid, key, mode="requested", **data)["error"] == "invalid_hook_event"
    )
    data.update(mode="automatic", topic="筛选", outcome="通过", next_step="验收")
    rid = append(a, pid, key, **data)["record_id"]
    assert append(a, pid, key, **data)["record_id"] == rid
    assert (
        append(a, pid, key, **data, text="不同摘要")["error"] == "idempotency_conflict"
    )
    lookup = b("project_search", {"project_id": pid, "query": SHA})
    assert [r["id"] for r in lookup["records"]] == [rid]
    report = append(b, pid, key, **{**data, "outcome": "失败", "text": "另一种观察"})[
        "record_id"
    ]
    view = a("project_context", {"project_id": pid, "topic": "筛选"})
    grouped = view["history"]["page"]
    assert len(grouped["commits"]) == 1
    assert set(grouped["commits"][0]["records"]) == {rid, report}
    assert grouped["different_outcomes"] == [[report, rid]]
    assert not view["current_decisions"]
    auto(me, False)
    assert append(a, pid, key, **data)["error"] == "proactive_disabled"
    assert append(b, pid, "explicit", mode="requested")["status"] == "recorded"
    auto(me, True)
    configure(me, kind="project", target=pid, rights=sorted(accounts.READ_PROJECT))
    assert not b("project_context", {"project_id": pid})["can_append"]
    assert not b("project_context", {"project_id": pid})["proactive"]
    assert append(a, pid, key, **data)["error"] == "forbidden"


def test_named_projects_keep_separate_permissions(domain):
    me = Browser(domain).login("names", domain.admin.invite())
    _, key = me.key("A")
    a = partial(rpc, domain.http, key)
    auto(me, True)
    title = "展览目录"
    target, other = (
        a("project_create", {"title": title, "idempotency_key": k})["project_id"]
        for k in ("one", "two")
    )
    configure(me, kind="project", target=target, rights=sorted(accounts.READ_PROJECT))
    assert "project_append" in listed(domain, key)
    index = a("project_list", {})
    assert index["proactive"]
    matches = [p for p in index["projects"] if p["title"] == title]
    assert all(not p["bindings"] for p in matches)
    assert {p["id"]: p["can_append"] for p in matches} == {target: False, other: True}
    view = a("project_context", {"project_id": target})
    assert not view["proactive"] and not view["can_append"]
    assert append(a, target, "blocked", mode="automatic")["error"] == "forbidden"
    for pid in (target, other):
        assert not a("project_context", {"project_id": pid})["recent_records"]


def test_project_tool_schema_and_stale_client(domain):
    """An old tool catalog can still read but cannot imply a write mode."""
    me = Browser(domain).login("catalog", domain.admin.invite())
    _, key = me.key("A")
    a = partial(rpc, domain.http, key)
    pid = register(a, REPO, "one")["project_id"]
    auto(me, True)
    b = connect(domain, me, "B")

    def tools_by_name():
        tools = mcp(domain.http, domain.path, key).json()["result"]["tools"]
        return {t["name"]: t for t in tools}

    catalog = tools_by_name()
    for tool in ("project.context", "project.append", "project.read"):
        alias = catalog[tool.replace(".", "_")]
        assert (
            alias["description"],
            alias["inputSchema"],
            alias["annotations"]["readOnlyHint"],
        ) == TOOLS[tool]
    for name in ("project_list", "project_context"):
        assert catalog[name]["annotations"]["readOnlyHint"] is True
    listing = catalog["project_list"]["description"]
    for term in (
        "完整 repository_id",
        "无仓库",
        "本人明确点名且唯一",
        "重名",
        "绑定冲突",
    ):
        assert term in listing
    context = catalog["project_context"]["description"]
    assert "已有提案、已确认决定和本端新建议" in context
    assert "检索失败不能当作没有记录" in context
    assert "按用户要求隐藏内部编号" in context
    reading = catalog["project_read"]["description"]
    assert "原连接、原项目和回执中的记录号" in reading
    assert "读取成功不能证明首答已采用" in reading
    for term in (
        "本人已允许",
        "提案不等于批准",
        "无提交也在交付前查重",
        "首答和可记录的摘要复用同一份条目",
        "跨项范围限制",
        "保留共同约束",
        "本次解读",
        "未见批准只说记录中未见",
        "不跨项补义",
        "不能凭 actor、连接名或来源标记认定作者",
        "作者未核实",
        "不自称写过",
        "拒记、只读或纯复述时不主动追加",
        "写工具可见不代表目标项目可写",
        "不授予权限或替代本人同意",
        "proactive",
        "can_append",
        "mode=automatic",
        "客户端审批",
    ):
        assert term in context
    for name in ("project_context", "project_search"):
        properties = catalog[name]["inputSchema"]["properties"]
        assert {"topic", "before_id"} <= properties.keys()
    assert catalog["project_append"]["annotations"]["readOnlyHint"] is False
    description = catalog["project_append"]["description"]
    for term in (
        "版本、主题、交付范围和提议状态",
        "暂不做什么",
        "里程碑和关键理由单列一次",
        "写全对象名称及限定词",
        "text 和首答复用同一份条目",
        "操作",
        "交付形式",
        "数量",
        "适用条件",
        "多了要求",
        "按号回读",
        "直接复用已核实的条目",
        "服务看不到最终答复",
        "哪版已保存、哪项有变化",
        "不静默补写或沿用旧许可",
        "同文记录只能作为候选",
        "不删减首答",
        "不传对话原文或敏感信息",
        "拒记时停止",
        "内部错误或回执不明时不重发",
        "查上下文或检索",
        "按号核对内容和状态",
        "查空或仍不明就告知待核对",
        "status=recorded 且 record_id 非空",
        "原连接、原键和原参数",
    ):
        assert term in description
    schema = catalog["project_append"]["inputSchema"]
    old = {
        "project_id": pid,
        "idempotency_key": "plan",
        "kind": "proposal",
        "text": "展览计划",
    }
    assert set(schema["required"]) == {*old, "mode"}
    assert {"topic", "occurred_at", "commit"} <= schema["properties"].keys()
    assert set(schema["properties"]["mode"]["enum"]) == {
        "automatic",
        "requested",
        "backfill",
    }
    scope = {"project_id": pid}
    assert a("project_context", scope)["can_append"]
    assert a("project_append", old)["error"] == "missing_project_append_mode"
    assert not b("project_context", scope)["recent_records"]

    current = {**old, "mode": "automatic"}
    auto(me, False)
    assert a("project_append", current)["error"] == "proactive_disabled"
    assert not b("project_context", scope)["recent_records"]
    saved = append(a, pid, "explicit", mode="requested", text="本人要求保存展览地址")
    auto(me, True)
    configure(me, kind="project", target=pid, rights=sorted(accounts.READ_PROJECT))
    assert "project_append" not in tools_by_name()
    assert (
        a("project_append", {**current, "idempotency_key": "later"})["error"]
        == "read_only"
    )
    [hit] = a("project_search", {**scope, "query": "展览"})["records"]
    assert hit["id"] == saved["record_id"] and hit["mode"] == "requested"


@pytest.mark.parametrize("tool", ["project_list", "project_search", "project_append"])
@pytest.mark.parametrize("fault", ["dispatch", "audit", "response"])
def test_project_internal_error_does_not_identify_write_outcome(domain, tool, fault):
    """Check actual state from another connection before any possible replay."""
    me = Browser(domain).login("reply", domain.admin.invite())
    key = me.key("writer")[1]
    writer = partial(rpc, domain.http, key)
    reader = connect(domain, me, "reader")
    pid = writer("project_create", {"title": "排版", "idempotency_key": "one"})[
        "project_id"
    ]
    auto(me, True)
    scope = {"project_id": pid}
    excerpt = "校样支持按装订边切换双页预览"
    query = {**scope, "query": excerpt}
    args = {
        "project_list": {},
        "project_search": query,
        "project_append": {
            **scope,
            "idempotency_key": "spread",
            "text": excerpt,
            "mode": "automatic",
            "kind": "proposal",
        },
    }[tool]
    # Audit and JSON encoding follow the project transaction. The response
    # injection uses MCP 1.30.0 internals. Keep this patch in one test process.
    target = {
        "dispatch": (projects, "project_call"),
        "audit": (domain.hub, "audit"),
        "response": (StreamableHTTPServerTransport, "_create_json_response"),
    }[fault]
    with patch.object(*target, side_effect=RuntimeError("private_marker")) as failure:
        reply = mcp(
            domain.http,
            domain.path,
            key,
            "tools/call",
            {"name": tool, "arguments": args},
        )
    failure.assert_called_once()
    assert "private_marker" not in reply.text
    message = reply.json()
    if fault == "response":
        assert reply.status_code == 500
        assert message["error"]["code"] == -32603 and "result" not in message
    else:
        assert reply.status_code == 200
        result = message["result"]
        assert result["isError"]
        error = result["structuredContent"]
        assert error["error"] == "internal_error" and error["request_id"]
        assert "record_id" not in error and "status" not in error

    recent = reader("project_context", scope)["recent_records"]
    if tool != "project_append" or fault == "dispatch":
        assert not recent
        return
    [one] = recent
    [hit] = writer("project_search", query)["records"]
    assert one["id"] == hit["id"]
    record = reader("project_read", {**scope, "record_id": hit["id"]})
    assert record["text"] == excerpt and record["kind"] == "proposal"
    assert record["mode"] == "automatic" and not record["approvals"]


def test_concurrent_project_handoff_after_refresh(domain):
    """Synthetic OAuth writer and independent reader over the MCP routes."""
    me = Browser(domain).login("synthetic", domain.admin.invite())
    reader = connect(domain, me, "reader")
    plans = ["展览目录初稿", "海岸步道初稿", "剧场排练初稿"]
    pids = [
        reader("project_create", {"title": plan, "idempotency_key": plan})["project_id"]
        for plan in plans
    ]
    auto(me, True)
    scopes = ["platform.use", "project.append"]
    domain.sessions.clients["codex"]["scopes"] = scopes
    session = domain.login(scopes=scopes)
    domain.refresh(session)
    writer = partial(domain.use, session)
    write_start, read_start = Barrier(3, timeout=10), Barrier(4, timeout=10)

    def propose(pid, plan):
        write_start.wait()
        reply = append(writer, pid, plan, mode="automatic", kind="proposal", text=plan)
        assert reply["status"] == "recorded" and reply["record_id"]
        return reply["record_id"]

    def search(pid, query):
        read_start.wait()
        return writer("project_search", {"project_id": pid, "query": query})["records"]

    with ThreadPoolExecutor(4) as pool:
        ids = list(pool.map(propose, pids, plans))
        assert len(set(ids)) == 3
        hits = list(pool.map(search, [*pids, pids[0]], ["初稿"] * 3 + [plans[1]]))
    assert hits.pop() == []
    for pid, plan, rid, matches in zip(pids, plans, ids, hits, strict=True):
        [hit] = matches
        [recent] = reader("project_context", {"project_id": pid})["recent_records"]
        record = reader("project_read", {"project_id": pid, "record_id": rid})
        assert hit["id"] == recent["id"] == record["id"] == rid
        assert hit["text"] == recent["text"] == record["text"] == plan
        assert record["kind"] == "proposal" and record["mode"] == "automatic"
        assert not record["approvals"]


@pytest.mark.parametrize("bound", [True, False])
def test_discussion_handoff_without_commits(domain, bound):
    """Two synthetic clients explicitly supply the plan and later changes."""
    me = Browser(domain).login("planning", domain.admin.invite())
    a, b = (connect(domain, me, name) for name in ("A", "B"))
    project = {"title": "展览目录", "idempotency_key": "one"}
    if bound:
        project["repository_id"] = REPO
    pid = a("project_create", project)["project_id"]
    auto(me, True)
    [target] = b("project_list", {})["projects"]
    assert target["id"] == pid and target["title"] == project["title"]
    assert [r["repository_id"] for r in target["bindings"]] == ([REPO] if bound else [])
    scope = {"project_id": pid, "topic": "展览计划"}
    record = partial(append, pid=pid, topic=scope["topic"], mode="automatic")
    plan = ["一 城市筛选", "二 日期筛选", "三 地图", "四 收藏", "五 订阅", "六 导出"]

    # Simulate a lost reply. Check the original event before replaying the same payload.
    first = {"idem": "start", "kind": "proposal", "text": plan[0]}
    original_receipt = record(a, **first)
    [found] = a("project_search", {**scope, "query": plan[0]})["records"]
    receipt = record(a, **first)
    assert original_receipt["status"] == receipt["status"] == "recorded"
    assert original_receipt["record_id"] == receipt["record_id"] == found["id"]
    requests = {original_receipt["request_id"], receipt["request_id"]}
    assert len(requests) == 2 and found["id"] not in requests
    rows = {r["request_id"]: r for r in diagnostics.personal(domain.hub, me.owner)}
    for request in requests:
        row = rows[request]
        assert row["operation"] == "project.append" and row["result"] == "ok"
        assert all(value not in str(row) for value in (pid, found["id"], plan[0]))
    read = b("project_read", {"project_id": pid, "record_id": receipt["record_id"]})
    assert read["id"] == found["id"] and read["text"] == plan[0]
    assert read["kind"] == "proposal" and read["mode"] == "automatic"
    assert not read["approvals"]
    conflict = record(a, **dict(first, text="另一份初稿"))
    assert conflict["error"] == "idempotency_conflict"
    record(a, idem="remaining", kind="proposal", text="\n".join(plan[1:]))
    initial = b("project_context", scope)
    rows = initial["recent_records"]
    assert all(r["kind"] == "proposal" and r["mode"] == "automatic" for r in rows)
    assert [line for r in reversed(rows) for line in r["text"].splitlines()] == plan
    assert not initial["history"]["page"]["commits"]
    assert not initial["current_decisions"]

    record(a, idem="merge", text="本人要求合并前两项，其余四项待定", reason="未知")
    merged = b("project_context", scope)["recent_records"]
    assert merged[1:] == rows and merged[0]["reason"] == "未知"
    assert merged[0]["text"] == "本人要求合并前两项，其余四项待定"
    record(b, idem="reject", text="本人否决订阅", reason="不发送提醒")
    [rejection] = a("project_search", {**scope, "query": "否决"})["records"]
    assert rejection["reason"] == "不发送提醒" and rejection["kind"] == "observation"
    correction = record(
        b,
        idem="clarify",
        kind="correction",
        corrects=rejection["id"],
        text="更正理由为维护人手不足，仍否决订阅",
    )
    original = a("project_read", {"project_id": pid, "record_id": rejection["id"]})
    assert original["reason"] == "不发送提醒"
    assert original["corrections"] == [correction["record_id"]]
    amended = a(
        "project_read", {"project_id": pid, "record_id": correction["record_id"]}
    )
    assert amended["text"] == "更正理由为维护人手不足，仍否决订阅"

    with ThreadPoolExecutor(2) as pool:
        alternatives = [
            pool.submit(record, client, idem="map", kind="proposal", text=text)
            for client, text in ((a, "地图优先"), (b, "地图延后"))
        ]
    view = a("project_context", scope)
    proposals = view["recent_records"][:2]
    assert {r["id"] for r in proposals} == {
        f.result()["record_id"] for f in alternatives
    }
    assert {r["text"] for r in proposals} == {"地图优先", "地图延后"}
    assert not view["current_decisions"]


def test_search_for_prior_proposal_beyond_first_page(domain):
    me = Browser(domain).login("paging", domain.admin.invite())
    a, b = (connect(domain, me, name) for name in ("A", "B"))
    pid = register(a, REPO, "one")["project_id"]
    auto(me, True)
    query = {"project_id": pid, "topic": "展览", "query": "初稿"}
    proposal = partial(append, a, pid, mode="automatic", topic="展览", kind="proposal")
    original = "初稿\n1.0 搜索\n2.0 列表\n3.0 详情\n4.0 日历\n5.0 收藏\n6.0 分享"
    ids = [proposal("plan", text=original)["record_id"]]
    ids.extend(proposal(str(i), text=f"初稿 备选 {i}")["record_id"] for i in range(55))
    first = b("project_search", query)
    assert len(first["records"]) == 50 and first["before_id"] == ids[6]
    last = b("project_search", {**query, "before_id": first["before_id"]})
    assert last["before_id"] is None
    assert [r["id"] for r in first["records"] + last["records"]] == list(reversed(ids))
    assert last["records"][-1]["text"] == original


def test_local_git_hook_to_mcp_to_other_client(domain, tmp_path, monkeypatch):
    """Real temporary Git and Hook, two independent keys. Client events are simulated."""
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(agent_setup, "URL", domain.resource)
    d = domain
    me = Browser(d).login("handoff", d.admin.invite())
    a = connect(d, me, "codex")
    auto(me, True)
    repo = tmp_path / "catalog"
    repo.mkdir()
    git(repo, "init", "-q")
    git(repo, "remote", "add", "origin", "https://example.invalid/catalog.git")
    original = commit(repo)
    [item] = agent_setup.discover("codex", [repo])["candidates"]
    assert a("project_list", {})["projects"] == []
    pid = register(a, item["repository_id"], "select", title=item["title"])[
        "project_id"
    ]
    b = connect(d, me, "claude")
    git(repo, "remote", "set-url", "origin", "git@example.invalid:catalog")
    [other] = agent_setup.discover("claude", [repo])["candidates"]
    [project] = b("project_list", {})["projects"]
    assert project["bindings"][0]["repository_id"] == other["repository_id"]
    assert project["id"] == pid
    assert b("project_context", {"project_id": pid})["recent_records"] == []
    [old] = agent_setup.history(repo, 10, None)["commits"]
    assert old["commit"] == original
    assert append(a, pid, "history", mode="backfill", **old)["status"] == "recorded"

    def hook(kind, **kwargs):
        return agent_setup.hook(
            "codex",
            {
                "cwd": str(repo),
                "session_id": "synthetic",
                "hook_event_name": kind,
                **kwargs,
            },
        )

    def listed():
        return hook(
            "PostToolUse",
            tool_name="mcp__openalong__project_list",
            tool_response={"structuredContent": a("project_list", {})},
        )

    hook("SessionStart")
    assert not listed()
    missed = commit(repo)
    trigger = hook("Stop")
    assert trigger["decision"] == "block"
    [evidence] = json.loads(trigger["reason"][trigger["reason"].index("[{") :])
    assert evidence["commit"] == missed
    assert not hook("Stop")
    assert not a("project_search", {"project_id": pid, "query": missed})["records"]
    data = {
        "project_id": pid,
        "kind": "artifact",
        "mode": "automatic",
        "text": "补记提交",
        "topic": "导出",
        **evidence,
    }
    assert "repository_id" not in evidence and "event_id" not in evidence
    assert (
        a("project_append", {**data, "commit": "f" * 40})["error"]
        == "invalid_hook_event"
    )
    assert (
        a("project_append", {**data, "mode": "requested"})["error"]
        == "invalid_hook_event"
    )
    result = a("project_append", data)
    assert result["status"] == "recorded"
    hook(
        "PostToolUse",
        tool_name="mcp__openalong__project_append",
        tool_response={"structuredContent": result},
        tool_input=data,
    )
    hook("SessionStart")
    assert not listed()
    assert not hook("Stop")
    [hit] = b("project_context", {"project_id": pid, "topic": "导出"})["recent_records"]
    assert hit["id"] == result["record_id"] and hit["commit"] == missed
    assert hit["repository_id"] == other["repository_id"]
    assert "private fixture body" not in str(hit)


def test_topic_cursor_late_backfill_and_decisions(domain):
    d = domain
    me = Browser(d).login("timeline", d.admin.invite())
    a = connect(d, me, "A")
    b = connect(d, me, "B")
    pid = register(a, REPO, "one")["project_id"]
    scope = {"project_id": pid, "topic": "筛选"}
    earlier = now() - 86400
    ids = [
        append(
            a,
            pid,
            str(i),
            topic="筛选",
            text="讨论 " + str(i),
            occurred_at=earlier,
            **({"repository_id": REPO, "commit": SHA} if i in (0, 13) else {}),
        )["record_id"]
        for i in range(14)
    ]
    latest = append(
        a, pid, "question", topic="筛选", kind="question", text="还要按品牌筛选吗"
    )["record_id"]
    append(
        b, pid, "other", topic="导出", text="生成目录", repository_id=REPO, commit=SHA
    )
    old = append(
        b,
        pid,
        "import",
        mode="backfill",
        topic="筛选",
        occurred_at=earlier - 100,
        text="最早的讨论",
    )["record_id"]
    projects.approve(d.hub, me.owner, pid, ids[1], "筛选", "进行中", "v1")
    assert a("project_list", {})["projects"][0]["last_activity"]["topic"] == "导出"
    view = b("project_context", scope)
    assert view["history"]["page"]["open_questions"] == [latest]
    assert view["history"]["page"]["commits"][0]["records"] == [ids[13], ids[0]]
    assert view["current_decisions"][0]["basis"]["id"] == ids[1]
    assert view["history"]["coverage"] == "recorded_only"
    more = b("project_context", {**scope, "before_id": view["before_id"]})
    assert more["before_id"] is None
    assert [r["id"] for r in view["recent_records"] + more["recent_records"]] == [
        latest,
        *reversed(ids),
        old,
    ]
    assert more["recent_records"][-1]["submitted"] > earlier
    search = b("project_search", {**scope, "query": "讨论", "before_id": ids[2]})
    assert [r["id"] for r in search["records"]] == [ids[1], ids[0], old]
    corrected = append(
        a,
        pid,
        "reply",
        kind="correction",
        text="暂不做品牌",
        corrects=latest,
    )["record_id"]
    updated = b("project_context", scope)
    assert not updated["history"]["page"]["open_questions"]
    assert updated["recent_records"][0]["id"] == corrected
    assert b("project_read", {"project_id": pid, "record_id": latest})[
        "corrections"
    ] == [corrected]
    assert (
        append(a, pid, "future", occurred_at=now() + 3000)["error"]
        == "invalid_occurred_at"
    )
    assert append(a, pid, "missing", mode="backfill")["error"] == "missing_occurred_at"


def test_proposal_delivery_without_verified_receipt():
    proposal = Proposal(("首轮提议交一张值班表。",))
    draft = "首轮提议交两张值班表。"
    for reason in ("declined", "read_only"):
        unsent = proposal.unsent(reason, draft)
        assert unsent.status == reason and not unsent.verified
        assert unsent.text == draft and "未提交" in unsent.notice

    read = AsyncMock()
    call = ProposalCall(proposal, "first", "duty", "requested", read)
    for receipt in (
        None,
        {"status": "recorded"},
        {"status": "recorded", "record_id": "   "},
        {"status": "recorded", "record_id": 12},
        {"status": "pending", "record_id": "candidate"},
        {"error": "internal_error", "request_id": "unknown"},
    ):
        result = asyncio.run(call.deliver(receipt, draft))
        assert result.status == "unknown" and not result.verified
        assert result.text == draft and "暂勿重发" in result.notice
        assert "申请稿" in result.notice and "已存「" not in result.notice
    read.assert_not_awaited()


async def read_proposal(client, pid, rid):
    return client("project_read", {"project_id": pid, "record_id": rid})


@pytest.mark.parametrize("key", ["v1", "提案"])
def test_proposal_key_is_not_a_redaction_rule(key):
    proposal = Proposal(("v1 提案，先做一场预演。",))
    row = {
        "id": "record",
        "kind": "proposal",
        "mode": "requested",
        "text": proposal.text,
        "corrections": [],
    }
    call = ProposalCall(
        proposal, "target", key, "requested", AsyncMock(return_value=row)
    )
    receipt = {"record_id": "record", "status": "recorded"}
    delivery = asyncio.run(call.deliver(receipt))
    assert delivery.verified and delivery.text == proposal.text
    assert "原提案" in delivery.notice
    explicit = asyncio.run(call.deliver(receipt, hidden=(key,)))
    assert key not in explicit.answer


def test_proposal_delivery_checks_real_read_before_comparing_draft(domain):
    me = Browser(domain).login("delivery", domain.admin.invite())
    a = connect(domain, me, "writer")
    pid = register(a, REPO, "first")["project_id"]
    other = register(a, SECOND, "second")["project_id"]
    auto(me, True)
    plan = Proposal(
        ("v1 提议听到铃声后交一张工单。", "v2 提议增加一次演练。"),
        ("两轮都走东门，先校验铃声以免漏听。",),
    )
    read = AsyncMock(wraps=partial(read_proposal, a))
    call = ProposalCall(plan, pid, "bell", "automatic", read)
    receipt = a("project_append", call.arguments())
    rid = receipt["record_id"]
    initial = asyncio.run(call.deliver(receipt))
    read.assert_awaited_once_with(pid, rid)
    assert initial.status == "recorded" and initial.verified
    assert initial.text == plan.text and initial.text.count("东门") == 1

    draft = f"v1 提议铃声或手势后交一张工单。\n{plan.items[1]}\nv3 增加复盘会。"
    updated = asyncio.run(call.deliver(receipt, draft))
    assert updated.text == draft and updated.verified
    assert "未随本次申请保存" in updated.notice
    for line in ("听到铃声", "铃声或手势", "都走东门", "复盘会"):
        assert line in updated.notice
    assert plan.items[1] not in updated.notice

    # A search hit, even an exact one after a lost receipt, proves no submission identity.
    [candidate] = a("project_search", {"project_id": pid, "query": plan.items[0]})[
        "records"
    ]
    assert candidate["id"] == rid and candidate["text"] == plan.text
    lost = asyncio.run(call.deliver(None))
    assert lost.status == "unknown" and not lost.verified and read.await_count == 2
    wrong = ProposalCall(plan, other, "bell", "automatic", read)
    assert not asyncio.run(wrong.deliver(receipt)).verified
    read.assert_awaited_with(other, rid)

    original = asyncio.run(read_proposal(a, pid, rid))
    for faulty in (
        None,
        AsyncMock(side_effect=TimeoutError("private_marker")),
        AsyncMock(return_value={"error": "forbidden"}),
        AsyncMock(return_value=candidate),
        AsyncMock(return_value=dict(original, id="wrong")),
        AsyncMock(return_value=dict(original, project=other)),
        AsyncMock(return_value=dict(original, project_id=other)),
        AsyncMock(return_value=dict(original, kind="observation")),
        AsyncMock(return_value=dict(original, mode="requested")),
        AsyncMock(return_value=dict(original, text="private_marker")),
    ):
        check = ProposalCall(plan, pid, "bell", "automatic", faulty)
        reply = asyncio.run(check.deliver(receipt, draft))
        assert reply.status == "recorded" and not reply.verified
        assert reply.text == draft and "未核实" in reply.notice
        assert "private_marker" not in reply.answer and "已存「" not in reply.notice
    [row] = a("project_context", {"project_id": pid})["recent_records"]
    assert row["id"] == rid and row["text"] == plan.text
    assert not a("project_context", {"project_id": other})["recent_records"]


def test_proposal_handoff_rechecks_current_decision_and_corrections(domain):
    me = Browser(domain).login("continuation", domain.admin.invite())
    a, b = (connect(domain, me, name) for name in ("sender", "receiver"))
    pid = register(a, REPO, "first")["project_id"]
    plan = Proposal(("展厅提议只做纸质单页，内部单号 BOX-777。",))
    call = ProposalCall(plan, pid, "leaflet", "requested", partial(read_proposal, a))
    receipt = a("project_append", call.arguments())
    rid = receipt["record_id"]
    hidden = ("BOX-777",)
    draft = f"展厅提议不印单页。BOX-777 {rid}"
    delivery = asyncio.run(call.deliver(receipt, draft, hidden))
    assert delivery.verified and "只做纸质单页" in delivery.notice
    assert "BOX-777" not in delivery.answer and rid not in delivery.answer

    async def context(project_id):
        return b("project_context", {"project_id": project_id})

    read = AsyncMock(wraps=partial(read_proposal, b))

    def receive(view=context):
        return asyncio.run(
            handoff(
                pid, rid, read, view, suggestion=f"另试双色印刷。{pid}", hidden=hidden
            )
        )

    first = receive()
    read.assert_awaited_once_with(pid, rid)
    assert "项目记录中的提案\n展厅提议只做纸质单页" in first
    assert "未核实" in first and "本端新建议\n另试双色印刷" in first
    assert all(value not in first for value in (rid, pid, "BOX-777", "sender", "我写"))
    approve = partial(projects.approve, domain.hub, me.owner, pid, rid)
    approve("旧版", "进行中", "过期稿", expires=now() - 1)
    approve("下阶段", "验收", "验收稿")
    assert "未核实" in receive()
    current = approve("纸质样张", "进行中", "v1")
    valid = receive()
    assert "已确认决定\n纸质样张（进行中，v1）" in valid
    assert all(value not in valid for value in (current, "过期稿", "验收稿"))
    view = asyncio.run(context(pid))
    [decision] = view["current_decisions"]
    changed = dict(decision, basis=dict(decision["basis"], text="另一份材料"))
    for bad in (
        dict(view, id="another"),
        dict(view, review_source={"kind": "owner", "error": "source_unavailable"}),
        dict(view, current_decisions=[changed]),
        {"error": "forbidden"},
    ):
        answer = receive(AsyncMock(return_value=bad))
        assert "未核实" in answer and "纸质样张" not in answer
    approve("纸质样张", "进行中", "v2")
    assert "未核实" in receive()
    append(a, pid, "fix", kind="correction", corrects=rid, text="改做手册。")
    assert not asyncio.run(call.deliver(receipt)).verified
    amended = receive()
    assert "未核实当前版本" in amended and "只做纸质单页" not in amended
    assert "改做手册" not in amended and "另试双色印刷" in amended
    assert len(asyncio.run(context(pid))["recent_records"]) == 2
