"""Cross-agent indexing and history through the real MCP and Console ASGI routes."""

import json
from concurrent.futures import ThreadPoolExecutor
from functools import partial

import pytest
from test_agent_setup import commit, git
from test_hub import rpc
from test_web_console import Browser, web_domain

from personal_open_platform.hub import (
    account_policy,
    accounts,
    agent_setup,
    project_index,
    projects,
)
from personal_open_platform.hub.agent_setup import event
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
