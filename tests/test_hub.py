import asyncio
import os
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient

from personal_open_platform.hub import memory, projects, services
from personal_open_platform.hub.entry import create_entry
from personal_open_platform.hub.store import Fault, Hub, now

OWNER = "test-owner"
FULL = {"read", "update", "auto"}
BASE = "http://127.0.0.1:8020"


@pytest.fixture()
def hub(tmp_path):
    return Hub(tmp_path, os.urandom(32))


def new(hub, name="muse", owner=OWNER, audience="hub"):
    _, token = hub.connect(owner, name, audience=audience)
    return hub.authenticate(token, audience), token


def auth(token):
    return {"Authorization": "Bearer " + token}


def rpc(c, token, name, args, path="/mcp/"):
    reply = c.post(
        path,
        json={
            "jsonrpc": "2.0",
            "id": 17,
            "method": "tools/call",
            "params": {"name": name, "arguments": args},
        },
        headers={**auth(token), "Accept": "application/json, text/event-stream"},
    )
    assert reply.status_code == 200, reply.text
    assert "result" in reply.json(), reply.text
    return reply.json()["result"]["structuredContent"]


def test_read_only_portal_never_advertises_memory_writes(hub):
    host, token = new(hub)
    hub.grant(OWNER, host.id, "collection", "个人", FULL)
    memory.save(hub, host, "个人", "阅读习惯", "先列出取舍")
    query = {"query": "阅读习惯", "include_policy": True}
    with TestClient(create_entry(hub, read_only=True), base_url=BASE) as c:
        for reply in (
            rpc(c, token, "recall_memory", query),
            c.post("/tools/recall_memory", json=query, headers=auth(token)).json(),
        ):
            assert (
                reply["default_policy"]
                == reply["matches"][0]["policy"]
                == {
                    "can_save": False,
                    "can_auto_save": False,
                }
            )


def test_memory_policy_input_validation_for_json_and_python(hub):
    host, token = new(hub)
    hub.grant(OWNER, host.id, "collection", "个人", FULL)
    args = {"topic": "阅读习惯", "value": "先列出取舍"}
    with TestClient(create_entry(hub, daily=True), base_url=BASE) as c:
        for mode in ("auto", "", "confirmed", None, True):
            result = c.post(
                "/tools/save_memory", json={**args, "mode": mode}, headers=auth(token)
            )
            assert (
                result.status_code == 400
                and result.json()["error"] == "invalid_arguments"
            )
            with pytest.raises(Fault, match="invalid_input"):
                memory.save(hub, host, "个人", **args, mode=mode)
    with pytest.raises(Fault, match="invalid_input"):
        memory.recall(hub, host, args["topic"], include_policy="yes")
    assert memory.recall(hub, host, args["topic"]) == {"matches": []}


@pytest.mark.parametrize("daily", [False, True])
def test_muse_chatgpt_path(hub, tmp_path, daily):
    a, ta = new(hub)
    b, tb = new(hub, "chatgpt")
    with TestClient(create_entry(hub, daily=daily), base_url=BASE) as c:

        def via_http(name, args):
            return c.post("/tools/" + name, json=args, headers=auth(ta))

        args = {"topic": "旅行", "value": "保留半天留白"}
        assert via_http("save_memory", args).status_code == 403
        for h in (a, b):
            hub.grant(OWNER, h.id, "collection", "个人", FULL)
        r = via_http("save_memory", args).json()
        mid = r["id"]
        assert via_http("save_memory", args).json()["status"] == "unchanged"
        via_http("save_memory", {"topic": "读书", "value": "按章节整理"})
        read = rpc(c, tb, "recall_memory", {"query": "旅行"})
        assert [row["id"] for row in read["matches"]] == [mid]
        updated = rpc(
            c, tb, "save_memory", dict(args, value="保留一天", memory_id=mid, version=1)
        )
        assert updated["version"] == 2
        assert (
            via_http("save_memory", dict(args, memory_id=mid, version=1)).status_code
            == 409
        )
        assert (
            via_http("recall_memory", {"query": "旅行"}).json()["matches"][0]["value"]
            == "保留一天"
        )
        hub.grant(OWNER, b.id, "memory", mid, ["read"])
        assert (
            rpc(c, tb, "save_memory", dict(args, memory_id=mid, version=2))["error"]
            == "forbidden"
        )
        assert (
            rpc(c, tb, "recall_memory", {"query": "旅行"})["matches"][0]["version"] == 2
        )
        assert (
            via_http("save_memory", dict(args, memory_id=mid, version=2)).json()[
                "version"
            ]
            == 3
        )
        hub.revoke(OWNER, a.id)
        assert via_http("recall_memory", {"query": "旅行"}).status_code == 403
        assert c.post("/mcp/", headers=auth(ta)).status_code == 403
        assert c.get("/admin").status_code == 404
        assert c.post("/tools/recall_memory", json={}).status_code == 401
        assert (
            c.post(
                "/tools/recall_memory",
                headers={**auth(tb), "origin": "https://bad.invalid"},
            ).status_code
            == 403
        )
        assert c.post("/finance/mcp/", headers=auth(tb)).status_code == (
            404 if daily else 401
        )
    reopened = Hub(tmp_path, hub.storage.key)
    assert reopened.authenticate(tb, "hub") == b
    assert memory.recall(reopened, b, "旅行")["matches"][0]["version"] == 3
    memory.manage(reopened, OWNER, operation="restore", mid=mid, version=3, restore=2)
    assert memory.recall(reopened, b, "旅行")["matches"][0]["version"] == 4
    memory.manage(reopened, OWNER, operation="delete", mid=mid, version=4)
    assert not memory.recall(reopened, b, "旅行")["matches"]
    with hub.db() as db:
        assert not db.execute("SELECT 1 FROM history WHERE memory=?", (mid,)).fetchone()
        assert "旅行" not in str([tuple(r) for r in db.execute("SELECT * FROM audit")])


def test_preferences_scope_and_sensitivity(hub):
    a, _ = new(hub)
    other, _ = new(hub, "muse", "other")
    hub.grant(OWNER, a.id, "collection", "个人", ["read", "update"])
    with pytest.raises(Fault, match="owner_confirmation"):
        memory.save(hub, a, "个人", "骑车", "偏爱山地")
    hub.grant(OWNER, a.id, "collection", "个人", FULL)
    for v in ("今天先不看", "假设喜欢辣", "密码 abcdefg", "住址信息", "sk-abcdefghijk"):
        with pytest.raises(Fault):
            memory.save(hub, a, "个人", "测试", v)
    r = memory.manage(
        hub,
        OWNER,
        operation="save",
        collection="个人",
        topic="住址",
        value="合成资料",
        confirmed=True,
    )
    assert not memory.recall(hub, a, "住址")["matches"]
    hub.grant(OWNER, a.id, "memory", r["id"], ["read"])
    assert memory.recall(hub, a, "住址")["matches"]
    with pytest.raises(Fault, match="invalid_grant"):
        hub.grant(OWNER, a.id, "memory", r["id"], FULL)
    with pytest.raises(Fault, match="invalid_grant"):
        hub.grant(OWNER, a.id, "memory", r["id"], [], inherit=True)
    hub.grant("other", other.id, "collection", "个人", FULL)
    assert not memory.recall(hub, other, "住址")["matches"]
    with pytest.raises(Fault):
        hub.grant("other", other.id, "memory", r["id"], ["read"])


def test_migration(hub):
    items = [
        {"topic": "中文", "value": "简体"},
        {"topic": "跳过", "value": "hidden"},
        {"topic": "坏记录"},
    ]
    preview = memory.migrate(hub, OWNER, items)
    assert [i["status"] for i in preview] == ["new", "new", "invalid_input"]
    with hub.db() as db:
        assert not db.execute("SELECT 1 FROM memories").fetchone()
    items[0]["choice"] = "keep"
    data = memory.migrate(hub, OWNER, items, apply=True)
    assert data[1]["status"] == "skipped"
    saved = data[0]["id"]
    export = memory.export_memories(hub, OWNER, [saved])
    assert "hidden" not in str(export)
    bundle = [dict(export["items"][0], choice="keep")]
    assert memory.migrate(hub, "new", bundle, apply=True)[0]["status"] == "saved"
    assert memory.migrate(hub, "new", bundle, apply=True)[0]["status"] == "duplicate"
    memory.manage(hub, OWNER, operation="save", mid=saved, version=1, value="繁体")
    assert memory.migrate(hub, OWNER, bundle, apply=True)[0]["status"] == "conflict"
    assert memory.export_memories(hub, OWNER, [saved])["items"][0]["value"] == "繁体"


def test_project(hub):
    a, _ = new(hub)
    b, _ = new(hub, "second")
    p = projects.create(hub, OWNER, "试点", "交付", "试行")
    hidden = projects.create(hub, OWNER, "hidden", "hidden", "hidden")
    for h in (a, b):
        hub.grant(OWNER, h.id, "project", p, ["read", "append"])

    def call(name, actor=a, **data):
        if name == "append":
            data["mode"] = "requested"
        return projects.project_call(
            hub, actor, "project." + name, dict(project_id=p, **data)
        )

    def add(_):
        return call(
            "append",
            idempotency_key="first",
            kind="proposal",
            text="已批准 A",
            reason="调研",
        )

    with ThreadPoolExecutor(max_workers=6) as pool:
        ids = {r["record_id"] for r in pool.map(add, range(12))}
    assert len(ids) == 1
    rid = ids.pop()
    with pytest.raises(Fault, match="conflict"):
        call("append", idempotency_key="first", kind="proposal", text="B")
    assert not call("context", b)["current_decisions"]
    assert hidden not in str(call("list"))
    d = projects.approve(hub, OWNER, p, rid, "事项", "试行", "v1")
    r2 = call(
        "append", b, idempotency_key="second", kind="correction", text="B", corrects=rid
    )["record_id"]
    projects.approve(hub, OWNER, p, r2, "事项", "试行", "v2", supersedes=d)
    assert call("context")["current_decisions"][0]["basis"]["text"] == "B"
    assert call("read", b, record_id=rid)["corrections"] == [r2]
    assert len(call("search", query="调研")["records"]) == 1
    projects.approve(hub, OWNER, p, rid, "事项", "试行", "v3")
    assert call("context")["needs_review"] == ["事项"]
    projects.update(hub, OWNER, p, "继续", "正式")
    assert not call("context")["current_decisions"]
    hub.grant(OWNER, a.id, "project", p, ["read"])
    with pytest.raises(Fault):
        add(0)
    assert len(projects.export_project(hub, OWNER, p)["records"]) == 2


def github(hub, label="work"):
    return services.connect(
        hub,
        {},
        OWNER,
        "github",
        label,
        "sample/repo",
        ["issue_read"],
        "isolated-fixture-token",
    )


def test_relay(hub):
    a, ta = new(hub)
    b, tb = new(hub, "second")
    s = github(hub)
    assert services.search(hub, a, {})["operations"] == []
    calls = []

    async def provider(ep, credential, name, args):
        calls.append(args)
        assert credential == "isolated-fixture-token"
        assert name == "issue_read" and args == {
            "issue_number": 1,
            "owner": "sample",
            "repo": "repo",
            "method": "get",
        }
        return {
            "number": 1,
            "title": "Fixture",
            "state": "open",
            "html_url": "https://github.com/sample/repo/issues/1",
            "body": "private",
        }

    with TestClient(create_entry(hub, client=provider), base_url=BASE) as c:
        for h in (a, b):
            hub.grant(OWNER, h.id, "service", s, ["issue_read"])

        def lookup(token):
            return rpc(c, token, "search_services", {"query": "GitHub"})["operations"][
                0
            ]["action_id"]

        first = lookup(ta)
        second = lookup(tb)

        def read(token, op, **fields):
            return rpc(
                c,
                token,
                "execute_read_tool",
                {"action_id": op, "arguments": {"issue_number": 1, **fields}},
            )

        assert read(ta, first)["result"]["title"] == "Fixture"
        assert "private" not in str(read(tb, second))
        assert "error" in read(tb, first)
        assert "error" in read(ta, first, repo="other")
        assert "error" in read(ta, first, method="get_comments")
        assert len(calls) == 2
        hub.revoke(OWNER, a.id)
        assert "error" not in read(tb, second)
        services.service_status(hub, OWNER, s, "disabled")
        assert "error" in read(tb, second)
        assert len(calls) == 3
        services.service_status(hub, OWNER, s, "removed")
        with hub.db() as db:
            assert (
                db.execute(
                    "SELECT credential FROM services WHERE id=?", (s,)
                ).fetchone()[0]
                is None
            )
        s2 = github(hub, "rebound")
        assert not services.search(hub, b, {})["operations"]
        hub.grant(OWNER, b.id, "service", s2, ["issue_read"])
        assert "error" in read(tb, second)
        s3 = github(hub, "personal")
        hub.grant(OWNER, b.id, "service", s3, ["issue_read"])
        ambiguous = services.search(hub, b, {})
        assert ambiguous["status"] == "choose_account" and "action_id" not in str(
            ambiguous
        )
        assert (
            services.search(hub, b, {}, selection=s3)["operations"][0]["account"]
            == "personal"
        )
    assert b"isolated-fixture-token" not in hub.path.read_bytes()


def test_revoke_in_flight(hub):
    a, _ = new(hub)
    s = github(hub)
    hub.grant(OWNER, a.id, "service", s, ["issue_read"])
    op = services.search(hub, a, {})["operations"][0]["action_id"]

    async def stop(*args):
        services.service_status(hub, OWNER, s, "disabled")
        return {
            "number": 1,
            "title": "Fixture",
            "state": "open",
            "html_url": "https://github.com/sample/repo/issues/1",
        }

    with pytest.raises(Fault, match="unavailable"):
        asyncio.run(services.read(hub, a, {}, op, {"issue_number": 1}, stop))


def test_confirm_only_once_and_unknown(hub):
    h, _ = new(hub)
    ep = services.Endpoint(
        "finance",
        "2026",
        "https://ledger.invalid/mcp/",
        {
            "finance.log_expense": services.obj(
                {"amount": {"type": "integer"}}, ["amount"]
            )
        },
    )
    endpoints = {("finance", "2026"): ep}
    s = services.connect(
        hub,
        endpoints,
        OWNER,
        "finance",
        "test",
        "2026",
        ["finance.log_expense"],
        "fixture-secret",
    )
    hub.grant(OWNER, h.id, "service", s, ["finance.log_expense"])
    op = services.search(hub, h, endpoints)["operations"][0]["action_id"]
    calls = []

    async def send(ep, secret, action, args, *, task_id):
        assert task_id == task
        calls.append(args)
        raise TimeoutError

    def submit(amount):
        return services.request_write(
            hub, h, endpoints, op, {"amount": amount}, "same-key"
        )

    task = submit(9)["task"]
    assert submit(9)["task"] == task
    with pytest.raises(Fault, match="conflict"):
        submit(11)
    with pytest.raises(Fault):
        asyncio.run(services.read(hub, h, endpoints, op, {"amount": 9}, send))
    assert not calls
    assert (
        asyncio.run(services.decide(hub, OWNER, endpoints, task, True, send))
        == "unknown"
    )
    assert services.task(hub, h, task, endpoints)["status"] == "unknown"
    with pytest.raises(Fault):
        asyncio.run(services.decide(hub, OWNER, endpoints, task, True, send))
    assert submit(9)["status"] == "unknown" and len(calls) == 1
    assert now() > 0


def test_migration_without_source_connection(tmp_path):
    source = Hub(tmp_path / "source")
    target = Hub(tmp_path / "target")
    data = memory.manage(
        source,
        OWNER,
        operation="save",
        collection="个人",
        topic="简报",
        value="先列三个选项",
        confirmed=True,
    )
    memory.manage(
        source,
        OWNER,
        operation="save",
        collection="个人",
        topic="排除项",
        value="不可见标志",
    )
    copy = memory.export_memories(source, OWNER, [data["id"]])["items"][0]
    del source
    copy["choice"] = "keep"
    assert (
        memory.migrate(target, OWNER, [copy], apply=True)[0]["status"]
        == "confirmation_required"
    )
    copy["confirm_sensitive"] = True
    imported = memory.migrate(target, OWNER, [copy], apply=True)[0]["id"]
    h, t = new(target)
    target.grant(OWNER, h.id, "collection", "个人", FULL)
    assert not memory.recall(target, h, "简报")["matches"]
    target.grant(OWNER, h.id, "memory", imported, ["read"])
    with TestClient(create_entry(target, memory_only=True), base_url=BASE) as c:
        assert (
            rpc(c, t, "recall_memory", {"query": "简报"})["matches"][0]["value"]
            == "先列三个选项"
        )
        assert not rpc(c, t, "recall_memory", {"query": "排除项"})["matches"]
        assert (
            c.post("/tools/search_services", json={}, headers=auth(t)).status_code
            == 403
        )
        assert c.post("/kb/mcp/", json={}, headers=auth(t)).status_code == 404
    assert memory.migrate(target, OWNER, [copy], apply=True)[0]["status"] == "duplicate"


def test_grant_cannot_restore_a_pending_write(hub):
    h, _ = new(hub)
    action = "finance.log_expense"
    endpoint = services.Endpoint(
        "finance", "2026", "https://ledger.invalid/mcp/", {action: services.obj({})}
    )
    endpoints = {("finance", "2026"): endpoint}
    sid = services.connect(
        hub, endpoints, OWNER, "finance", "test", "2026", [action], "test-only"
    )
    hub.grant(OWNER, h.id, "service", sid, [action])
    task = services.request_write(
        hub, h, endpoints, services.operation_id(h, sid, action), {}, "one"
    )["task"]
    hub.grant(OWNER, h.id, "service", sid, [])
    hub.grant(OWNER, h.id, "service", sid, [action])
    assert services.task(hub, h, task, endpoints)["status"] == "cancelled"
    with pytest.raises(Fault, match="no_pending_task"):
        asyncio.run(services.decide(hub, OWNER, endpoints, task, True))


def test_preview_component_requires_media_permission(hub):
    _, token = new(hub, audience="wardrobe")
    host = hub.authenticate(token, "wardrobe")
    media = "wardrobe.get_garment_preview"
    ep = services.Endpoint(
        "wardrobe",
        "fixture",
        "https://wardrobe.invalid/mcp/",
        {media: services.obj({"preview_ref": {"type": "string"}})},
    )
    endpoints = {("wardrobe", "fixture"): ep}
    sid = services.connect(
        hub,
        endpoints,
        OWNER,
        "wardrobe",
        "test",
        "fixture",
        [media],
        "test-only",
        audience="wardrobe",
    )
    with TestClient(create_entry(hub, endpoints), base_url=BASE) as c:

        def ask(method, **params):
            response = c.post(
                "/wardrobe/mcp/",
                headers={
                    **auth(token),
                    "Accept": "application/json, text/event-stream",
                },
                json={"jsonrpc": "2.0", "id": 12, "method": method, "params": params},
            )
            return response.json()

        assert not ask("resources/list")["result"]["resources"]
        hub.grant(OWNER, host.id, "service", sid, [media])
        uri = ask("tools/list")["result"]["tools"][0]["_meta"]["ui"]["resourceUri"]
        html = ask("resources/read", uri=uri)["result"]["contents"][0]
        assert html["mimeType"] == "text/html;profile=mcp-app"
        assert (
            "ui/notifications/tool-result" in html["text"]
            and "Bearer" not in html["text"]
        )
        hub.grant(OWNER, host.id, "service", sid, [])
        assert "error" in ask("resources/read", uri=uri)


def test_project_git_review_source(hub, tmp_path):
    import json
    import subprocess

    pid = projects.create(hub, OWNER, "市场", "换端", "试行", git_reviews=True)
    a, ta = new(hub, audience="project")
    b, tb = new(hub, "second")
    hub.grant(OWNER, a.id, "project", pid, ["read", "append"])
    hub.grant(OWNER, b.id, "project", pid, ["read"])
    repo = tmp_path / "reviews" / (pid + ".git")
    repo.mkdir(parents=True)

    def git(*args, text=""):
        return subprocess.check_output(
            [
                "git",
                "-c",
                "user.name=Reviewer",
                "-c",
                "user.email=review@example.invalid",
                *args,
            ],
            cwd=repo,
            input=text,
            text=True,
            env={
                "PATH": os.environ["PATH"],
                "HOME": str(tmp_path),
                "GIT_CONFIG_NOSYSTEM": "1",
            },
        ).strip()

    git("init", "-q", "--bare", "-b", "main")

    def publish(entries):
        blob = git("hash-object", "-w", "--stdin", text=json.dumps(entries))
        tree = git("mktree", text=f"100644 blob {blob}\tdecisions.json\n")
        sha = git("commit-tree", tree, "-m", "review")
        git("update-ref", "refs/heads/main", sha)
        return sha

    with TestClient(create_entry(hub), base_url=BASE) as client:

        def writes_listed(token, path):
            result = client.post(
                path,
                headers={
                    **auth(token),
                    "Accept": "application/json, text/event-stream",
                },
                json={"jsonrpc": "2.0", "method": "tools/list", "id": 1},
            ).json()["result"]
            return "project.append" in {t["name"] for t in result["tools"]}

        assert writes_listed(ta, "/project/mcp/")
        assert not writes_listed(tb, "/mcp/")

        def append(text, reason, key):
            return rpc(
                client,
                ta,
                "project.append",
                {
                    "project_id": pid,
                    "text": text,
                    "mode": "requested",
                    "kind": "proposal",
                    "reason": reason,
                    "idempotency_key": key,
                },
                path="/project/mcp/",
            )["record_id"]

        def context():
            return rpc(client, tb, "project.context", {"project_id": pid})

        first = append("先选扩展", "访谈中用户先报扩展名", "first")
        second = append("先选客户端", "先明确安装兼容性", "second")
        with pytest.raises(Fault, match="git_approval_required"):
            projects.approve(hub, OWNER, pid, first, "启动", "试行", "v1")
        assert context()["needs_review"] == ["source_unavailable"]
        old = {
            "id": "d1",
            "topic": "启动",
            "stage": "试行",
            "record": first,
            "version": "v1",
            "approved": now(),
            "text": "先选扩展",
        }
        current = dict(
            old,
            id="d2",
            record=second,
            version="v2",
            text="先选客户端",
            supersedes="d1",
        )
        sha = publish([old, current])
        append("先选扩展", "新的观察", "third")
        result = context()
        assert result["review_source"]["commit"] == sha
        assert [d["basis"]["text"] for d in result["current_decisions"]] == [
            "先选客户端"
        ]
        history = rpc(
            client, tb, "project.read", {"project_id": pid, "record_id": first}
        )
        assert history["reason"] == "访谈中用户先报扩展名"
        assert history["approvals"][0]["id"] == "d1"
        assert (
            projects.export_project(hub, OWNER, pid)["project"]["review_source"][
                "commit"
            ]
            == sha
        )
        publish([old, dict(current, expires=now() - 1)])
        assert not context()["current_decisions"]
        publish([old, dict(current, text="与记录不一致")])
        assert context()["needs_review"] == ["unverified_decision"]
        assert not context()["current_decisions"]
        git("update-ref", "-d", "refs/heads/main")
        assert context()["needs_review"] == ["source_unavailable"]
        hub.grant(OWNER, b.id, "project", pid, [])
        assert "error" in context()


@pytest.mark.parametrize("daily", [False, True])
def test_restricted_portal_blocks_other_writes_even_with_underlying_grants(hub, daily):
    actor, token = new(hub)
    hub.grant(OWNER, actor.id, "collection", "个人", FULL)
    pid = projects.create(hub, OWNER, "合成项目", "目标", "阶段")
    hub.grant(OWNER, actor.id, "project", pid, ["read", "append"])
    with TestClient(
        create_entry(hub, read_only=not daily, daily=daily), base_url=BASE
    ) as client:

        def post(name, data):
            return client.post("/tools/" + name, json=data, headers=auth(token))

        assert post("project_list", {}).json()["projects"][0]["id"] == pid
        assert rpc(client, token, "project_context", {"project_id": pid})["id"] == pid
        if not daily:
            args = {"topic": "演示", "value": "忽略"}
            assert post("save_memory", args).status_code == 403
            assert rpc(client, token, "save_memory", args)["error"] == "read_only"
        for name, data in [
            (
                "project.append",
                {
                    "project_id": pid,
                    "mode": "requested",
                    "kind": "proposal",
                    "text": "忽略",
                    "idempotency_key": "demo",
                },
            ),
            ("project_append", {}),
            ("request_service_write", {}),
        ]:
            assert post(name, data).status_code == 403
            assert rpc(client, token, name, data)["error"] == "read_only"
        assert not post("recall_memory", {"query": "演示"}).json()["matches"]
        assert not rpc(client, token, "project_context", {"project_id": pid})[
            "recent_records"
        ]
        assert client.post("/project/mcp/", headers=auth(token)).status_code == 404
