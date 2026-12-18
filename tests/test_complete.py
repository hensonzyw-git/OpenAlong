"""Run the real portal and three personal OAuth profiles with synthetic issuers."""

import asyncio
import json
import os
from contextlib import ExitStack

import pytest
from fastapi.testclient import TestClient
from test_hub import OWNER, auth, rpc
from test_personal_services import PERSONAL, PLATFORM, SUB, mcp, sign  # noqa: F401

from personal_open_platform.hub import entry, projects, services
from personal_open_platform.hub.admin import create_admin
from personal_open_platform.hub.store import Fault, Hub

HUB = "https://hub.example.invalid"
ADMIN = "http://127.0.0.1:8021"
# Synthetic provider contracts for the operations exercised in this suite.
TEXT = {"type": "string"}
INT = {"type": "integer"}
CONTRACTS = {
    "kb": {
        "kb.search": services.obj({"query": TEXT}, ["query"]),
        "kb.capture": services.obj({"text": TEXT}, ["text"]),
        "kb.read_page": services.obj({"source_ref": entry.SOURCE, "page_ref": TEXT}),
        "kb.read_draft": services.obj({"draft_id": TEXT}, ["draft_id"]),
        "kb.publish": services.obj(
            {"draft_id": TEXT, "revision": INT, "review_digest": TEXT},
            ["draft_id", "revision", "review_digest"],
        ),
        "kb.propose_update": services.obj(
            {
                "draft_id": TEXT,
                "expected_revision": INT,
                "edit_key": TEXT,
                "edits": {"type": "array"},
                "mark_ready": {"type": "boolean"},
            },
            ["edit_key", "expected_revision", "edits"],
        ),
    },
    "wardrobe": {
        "wardrobe.get_season": services.obj({}),
        "wardrobe.set_season": services.obj(
            {"season": TEXT, "expected_revision": INT}, ["season", "expected_revision"]
        ),
        "wardrobe.search_garments": services.obj({"view": TEXT}),
        "wardrobe.get_garment_preview": services.obj(
            {"preview_ref": TEXT}, ["preview_ref"]
        ),
    },
    "finance": {
        "finance.query_expenses": services.obj(
            {
                "view": TEXT,
                "date_range": services.obj(
                    {"start": TEXT, "end": TEXT}, ["start", "end"]
                ),
            },
            ["view", "date_range"],
        ),
        "finance.update_family_fund": services.obj(
            {"mode": TEXT, "recharge_amount_cny": TEXT}, ["mode", "recharge_amount_cny"]
        ),
    },
}
CASES = {
    "kb": ("kb.search", {"query": "leaf"}, "kb.capture", {"text": "isolated"}),
    "wardrobe": (
        "wardrobe.get_season",
        {},
        "wardrobe.set_season",
        {"season": "spring_summer", "expected_revision": 1},
    ),
    "finance": (
        "finance.query_expenses",
        {"view": "total", "date_range": {"start": "2026-07-01", "end": "2026-07-31"}},
        "finance.update_family_fund",
        {"mode": "top_up", "recharge_amount_cny": "10"},
    ),
}


def endpoints(key, origin):
    schemas = CONTRACTS[key]
    private = services.Endpoint(key, "test", "https://upstream.invalid/mcp", schemas)
    relay = services.Endpoint(
        key,
        "test",
        origin + f"/{key}/mcp/",
        schemas,
        delegation={"issuer": PERSONAL, "client_id": "relay", "subject": SUB},
    )
    return {(key, "test"): private}, {(key, "test"): relay}


def test_project_and_memory_scopes(tmp_path, sign):  # noqa: F811
    h = Hub(tmp_path, os.urandom(32))
    a, _ = h.connect(OWNER, "codex", oauth=(PLATFORM, SUB, "a"))
    _, static = h.connect(OWNER, "old")
    pid = projects.create(h, OWNER, "demo", "task", "start")
    old = sign(PLATFORM, HUB + "/mcp/", "platform.use", client="a")
    full = sign(
        PLATFORM, HUB + "/mcp/", "platform.use memory.write project.append", client="a"
    )
    app = entry.create_entry(
        h, origin=HUB, issuer=PLATFORM, jwks=PLATFORM + "/jwks", complete=True
    )
    with TestClient(app, base_url=HUB) as client:
        assert mcp(client, "/mcp/", static).status_code == 401

        def tools(token):
            return {
                t["name"] for t in mcp(client, "/mcp/", token).json()["result"]["tools"]
            }

        assert tools(full) == set(entry.READ_PORTAL)
        h.grant(OWNER, a, "collection", "个人", ["read", "auto", "update"])
        h.grant(OWNER, a, "project", pid, ["read", "append"])
        assert tools(full) == set(entry.READ_PORTAL) | {"project_append", "save_memory"}
        assert tools(old) == set(entry.READ_PORTAL)
        for name, args in [
            (
                "project_append",
                {
                    "mode": "requested",
                    "kind": "proposal",
                    "project_id": pid,
                    "text": "idea",
                    "idempotency_key": "one",
                },
            ),
            ("save_memory", {"topic": "鸟类观察", "value": "按区域分组"}),
        ]:
            assert "error" in rpc(client, old, name, args)
            assert (
                client.post("/tools/" + name, json=args, headers=auth(old)).status_code
                == 403
            )
            assert "error" not in rpc(client, full, name, args)
        assert (
            rpc(client, full, "project_context", {"project_id": pid})[
                "current_decisions"
            ]
            == []
        )
        h.grant(OWNER, a, "project", pid, ["read"])
        assert "project_append" not in tools(full)


@pytest.mark.parametrize("key", CASES)
def test_full_chain(tmp_path, sign, key):  # noqa: F811
    read, query, write, payload = CASES[key]
    origin = f"https://{key}.example.invalid"
    path = f"/{key}/mcp/"
    private, relay = endpoints(key, origin)
    scopes = " ".join(services.action_scope(a) for a in (read, write))
    calls = []
    service = Hub(tmp_path / key, os.urandom(32))
    platform = Hub(tmp_path / "hub", os.urandom(32))
    sid = services.connect(
        service,
        private,
        OWNER,
        key,
        "source",
        "test",
        [read, write],
        "synthetic-credential",
        audience=key,
    )

    def connection(name):
        h, _ = service.connect(OWNER, name, oauth=(PERSONAL, SUB, name), audience=key)
        service.grant(OWNER, h, "service", sid, [read, write])
        return h, sign(PERSONAL, origin + path, scopes, client=name)

    d, direct = connection("direct")
    r, delegated = connection("relay")
    limited = sign(
        PERSONAL, origin + path, services.action_scope(read), client="direct"
    )
    h, _ = platform.connect(OWNER, "codex", oauth=(PLATFORM, SUB, "desktop"))
    link = services.connect(
        platform, relay, OWNER, key, "linked", "test", [read, write], delegated
    )
    platform.grant(OWNER, h, "service", link, [read, write])
    access = sign(
        PLATFORM, HUB + "/mcp/", "platform.use service.request", client="desktop"
    )
    readonly = sign(PLATFORM, HUB + "/mcp/", "platform.use", client="desktop")

    async def business(ep, credential, name, args, **options):
        assert credential == "synthetic-credential"
        if name == read:
            assert args == query
            return {"status": "matched"}
        calls.append((args, options["task_id"]))
        return {"status": "done", "record": "synthetic", "token": "never-show"}

    with ExitStack() as stack:
        provider = stack.enter_context(
            TestClient(
                entry.create_entry(
                    service,
                    private,
                    client=business,
                    origin=origin,
                    issuer=PERSONAL,
                    jwks=PERSONAL + "/jwks",
                    complete=True,
                    personal_service=key,
                    personal_subject=SUB,
                ),
                base_url=origin,
            )
        )

        sent_requests = []

        async def transport(ep, credential, name, args, **options):
            assert credential == delegated
            if name == write:
                sent_requests.append(args)
            reply = mcp(
                provider,
                path,
                credential,
                "tools/call",
                {"name": name, "arguments": args},
            )
            reply.raise_for_status()
            data = reply.json()["result"]["structuredContent"]
            if "error" in data:
                raise Fault("delegation_refused")
            return data

        hub = stack.enter_context(
            TestClient(
                entry.create_entry(
                    platform,
                    relay,
                    client=transport,
                    origin=HUB,
                    issuer=PLATFORM,
                    jwks=PLATFORM + "/jwks",
                    complete=True,
                ),
                base_url=HUB,
            )
        )

        def op(token):
            return {
                row["action"]: row["action_id"]
                for row in rpc(hub, token, "search_services", {})["operations"]
            }

        actions = op(access)
        assert set(actions) == {read, write} and set(op(readonly)) == {read}
        assert rpc(
            hub,
            access,
            "execute_read_tool",
            {"action_id": actions[read], "arguments": query},
        )["result"] == {"status": "matched"}
        req = {"arguments": payload, "idempotency_key": "first"}
        assert "error" in rpc(provider, limited, write, req, path)
        assert (
            rpc(provider, limited, read, query, path)["result"]["status"] == "matched"
        )
        queued = rpc(provider, direct, write, req, path)
        assert queued["status"] == "pending", queued
        assert queued["stage"] == "service_pending"
        assert queued["next_action"] == "owner_console"
        service.grant(OWNER, d, "service", sid, [read])
        with pytest.raises(Fault, match="no_pending_task"):
            asyncio.run(
                services.decide(service, OWNER, private, queued["task"], True, business)
            )
        post = {"action_id": actions[write], **req}
        assert "error" in rpc(hub, readonly, "request_service_write", post)
        submitted = rpc(hub, access, "request_service_write", post)
        task = submitted["task"]
        assert submitted["status"] == "pending"
        assert submitted["stage"] == "platform_pending"
        assert submitted["next_action"] == "owner_console"
        assert "尚未发送" in submitted["summary"]
        assert submitted["decisions"] == []
        repeated = rpc(hub, access, "request_service_write", post)
        assert repeated["task"] == task and repeated["stage"] == "platform_pending"

        def status(tid):
            result = rpc(hub, access, "service_task", {"task": tid})
            assert result["task"] == tid
            return result

        assert status(task)["stage"] == "platform_pending" and not sent_requests

        # Refusal before sending and refusal at the service have different effects.
        def another(key):
            args = {**post, "idempotency_key": key}
            return rpc(hub, access, "request_service_write", args)["task"]

        unsent = another("reject-send")
        asyncio.run(services.decide(platform, OWNER, relay, unsent, False, transport))
        refused = status(unsent)
        assert refused["status"] == "cancelled" and "receipt" not in refused
        assert refused["stage"] == "platform_cancelled"
        assert "拒绝发送" in refused["summary"] and "未发送" in refused["summary"]
        assert [d["choice"] for d in refused["decisions"]] == ["reject"]
        assert not sent_requests
        sent = another("reject-execute")
        asyncio.run(services.decide(platform, OWNER, relay, sent, True, transport))
        remote = status(sent)["receipt"]["task"]
        asyncio.run(services.decide(service, OWNER, private, remote, False, business))
        refused = status(sent)
        assert refused["status"] == "sent_for_review"
        assert refused["receipt"]["status"] == "cancelled" and not calls
        assert refused["stage"] == "service_cancelled"
        assert "拒绝执行" in refused["summary"] and "未执行" in refused["summary"]
        assert [d["choice"] for d in refused["decisions"]] == ["approve", "reject"]
        assert len(sent_requests) == 1

        assert (
            asyncio.run(services.decide(platform, OWNER, relay, task, True, transport))
            == "sent_for_review"
        )

        def check():
            return status(task)["receipt"]

        pending = check()
        assert pending["status"] == "pending" and not calls
        assert status(task)["stage"] == "service_pending"
        assert status(task)["next_action"] == "owner_console"
        assert "error" in rpc(
            provider, direct, "service_task", {"task": pending["task"]}, path
        )
        ui = stack.enter_context(
            TestClient(
                create_admin(
                    service,
                    OWNER,
                    "temporary-local-pass",
                    issuer=PERSONAL,
                    endpoints=private,
                    personal_service=key,
                    personal_subject=SUB,
                    complete=True,
                    client=business,
                ),
                base_url=ADMIN,
                headers={"Origin": ADMIN},
            )
        )
        ui.post("/", data={"op": "login", "login": "temporary-local-pass"})
        decision = {
            "tab": "audit",
            "op": "decide",
            "choice": "confirm",
            "task": pending["task"],
        }
        assert "provider_receipt" in ui.post("/", data=decision).text
        assert "no_pending_task" in ui.post("/", data=decision).text
        assert check()["receipt"] == {"status": "done", "record": "synthetic"}
        assert check()["status"] == "provider_receipt" and len(calls) == 1
        repeated = rpc(hub, access, "request_service_write", post)
        assert repeated["task"] == task and repeated["stage"] == "provider_receipt"
        assert repeated["next_action"] == "verify_receipt"
        assert [(d["stage"], d["source"]) for d in repeated["decisions"]] == [
            ("platform", "owner"),
            ("service", "owner"),
        ]
        assert "never-show" not in str(repeated)
        assert len(sent_requests) == 2
        assert calls[0][0] == (
            {"payload": payload, "key": calls[0][1]} if key == "wardrobe" else payload
        )
        service.revoke(OWNER, r)
        unavailable = status(task)
        assert (
            unavailable["stage"] == "service_unknown" and "receipt" not in unavailable
        )
        assert unavailable["lookup_error"] == "provider_forbidden"
        assert unavailable["next_action"] == "service_task"
        platform.grant(OWNER, h, "service", link, [read])
        assert "error" in rpc(hub, access, "service_task", {"task": task})
        assert rpc(provider, direct, read, query, path)["result"]["status"] == "matched"
        assert len(calls) == 1


def test_stdio_two_http_hops_and_media(tmp_path, sign):  # noqa: F811
    import base64
    import io
    import socket
    import subprocess
    import sys
    import time
    from threading import Thread

    import uvicorn
    from PIL import Image

    from personal_open_platform.hub import desktop

    def listener(stack):
        sock = stack.enter_context(socket.socket())
        sock.bind(("127.0.0.1", 0))
        sock.listen()
        return sock, "http://127.0.0.1:" + str(sock.getsockname()[1])

    def start(stack, sock, app):
        server = uvicorn.Server(
            uvicorn.Config(app, access_log=False, log_level="warning", ws="none")
        )
        thread = Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
        thread.start()
        stack.callback(thread.join, 5)
        stack.callback(setattr, server, "should_exit", True)
        for _ in range(150):
            if server.started:
                return
            time.sleep(0.02)
        pytest.fail("loopback startup failed")

    stream = io.BytesIO()
    Image.new("RGB", (24, 24), "blue").save(stream, "JPEG")
    pixels = base64.b64encode(stream.getvalue()).decode()
    identifier = "11111111-1111-4111-8111-111111111111"
    search, preview, change = (
        "wardrobe.search_garments",
        "wardrobe.get_garment_preview",
        "wardrobe.set_season",
    )
    calls = []

    async def business(ep, secret, name, args, **options):
        assert secret == "adapter-token"
        if name == search:
            return {"data": {"image_references": [{"asset_id": identifier}]}}
        if name == preview:
            assert args == {"preview_ref": "asset:" + identifier}
            return {"mimeType": "image/jpeg", "data": pixels}
        assert name == change
        calls.append(options["task_id"])
        return {"status": "succeeded"}

    with ExitStack() as stack:
        ps, origin = listener(stack)
        hs, root = listener(stack)
        private, relay = endpoints("wardrobe", origin)
        service = Hub(tmp_path / "source", os.urandom(32))
        platform = Hub(tmp_path / "gateway", os.urandom(32))
        actions = [search, preview, change]
        sid = services.connect(
            service,
            private,
            OWNER,
            "wardrobe",
            "source",
            "test",
            actions,
            "adapter-token",
            audience="wardrobe",
        )
        proxy, _ = service.connect(
            OWNER, "proxy", oauth=(PERSONAL, SUB, "relay"), audience="wardrobe"
        )
        service.grant(OWNER, proxy, "service", sid, actions)
        token = sign(
            PERSONAL,
            origin + "/wardrobe/mcp/",
            "wardrobe.catalog.read wardrobe.media.read wardrobe.set_season",
            client="relay",
        )
        delegate = services.connect(
            platform, relay, OWNER, "wardrobe", "delegate", "test", actions, token
        )
        start(
            stack,
            ps,
            entry.create_entry(
                service,
                private,
                origin=origin,
                issuer=PERSONAL,
                jwks=PERSONAL + "/jwks",
                personal_subject=SUB,
                personal_service="wardrobe",
                complete=True,
                client=business,
            ),
        )
        start(
            stack,
            hs,
            entry.create_entry(
                platform,
                relay,
                origin=root,
                issuer=PLATFORM,
                jwks=PLATFORM + "/jwks",
                complete=True,
            ),
        )

        def bridge(host):
            bind, _ = platform.connect(OWNER, host, oauth=(PLATFORM, SUB, host))
            platform.grant(OWNER, bind, "service", delegate, actions)
            access = sign(
                PLATFORM, root + "/mcp/", "platform.use service.request", client=host
            )
            session = tmp_path / host
            desktop.atomic(
                session,
                json.dumps(
                    {"access": access, "expires": int(time.time()) + 120}
                ).encode(),
                None,
            )
            process = stack.enter_context(
                subprocess.Popen(
                    [
                        sys.executable,
                        "-I",
                        "-c",
                        "from personal_open_platform.hub.desktop import serve;import sys,pathlib;serve({'url':sys.argv[1]},pathlib.Path(sys.argv[2]))",
                        root + "/mcp/",
                        str(session),
                    ],
                    text=True,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                )
            )
            stack.callback(process.terminate)

            def request(method, params):
                process.stdin.write(
                    json.dumps(
                        {"jsonrpc": "2.0", "id": 11, "method": method, "params": params}
                    )
                    + "\n"
                )
                process.stdin.flush()
                import select

                assert select.select([process.stdout], [], [], 12)[0]
                reply = json.loads(process.stdout.readline())
                assert access not in str(reply) and token not in str(reply)
                return reply["result"]

            assert (
                request(
                    "initialize",
                    {
                        "protocolVersion": "2025-11-25",
                        "clientInfo": {"name": host, "version": "0"},
                        "capabilities": {},
                    },
                )["serverInfo"]["name"]
                == "openalong"
            )
            assert "search_services" in {
                t["name"] for t in request("tools/list", {})["tools"]
            }

            def call(name, **params):
                return request("tools/call", {"name": name, "arguments": params})

            ops = {
                v["action"]: v["action_id"]
                for v in call("search_services")["structuredContent"]["operations"]
            }
            return call, ops

        first = None
        for host in desktop.HOSTS:
            call, ops = bridge(host)
            data = call(
                "execute_read_tool", action_id=ops[search], arguments={"view": "all"}
            )
            ref = data["structuredContent"]["result"]["data"]["image_references"][0]
            assert identifier not in str(ref)
            result = call("execute_read_tool", action_id=ops[preview], arguments=ref)
            assert result["content"][0]["data"] == pixels
            if first:
                assert call(
                    "execute_read_tool", action_id=ops[preview], arguments=first
                )["isError"]
            first = ref
        task = call(
            "request_service_write",
            action_id=ops[change],
            arguments=CASES["wardrobe"][3],
            idempotency_key="unique",
        )["structuredContent"]["task"]
        assert (
            asyncio.run(services.decide(platform, OWNER, relay, task, True))
            == "sent_for_review"
        )

        def progress():
            return call("service_task", task=task)["structuredContent"]["receipt"]

        remote = progress()["task"]
        assert progress()["status"] == "pending" and not calls
        assert (
            asyncio.run(
                services.decide(service, OWNER, private, remote, True, business)
            )
            == "provider_receipt"
        )
        assert progress()["receipt"]["status"] == "succeeded"
        assert calls == [remote]
        service.grant(OWNER, proxy, "service", sid, [search])
        assert call("execute_read_tool", action_id=ops[preview], arguments=first)[
            "isError"
        ]


def test_confirm_specific_draft_in_owner_console(tmp_path):
    h = Hub(tmp_path, os.urandom(32))
    endpoint, _ = endpoints("kb", "https://kb.example.invalid")
    actions = ["kb.publish", "kb.read_draft"]
    sid = services.connect(
        h, endpoint, OWNER, "kb", "kb", "test", actions, "synthetic", audience="kb"
    )
    hid, token = h.connect(OWNER, "test", audience="kb")
    h.grant(OWNER, hid, "service", sid, ["kb.publish"])
    host = h.authenticate(token, "kb")
    draft = {"draft_id": "draft", "revision": 1, "review_digest": "0" * 64}
    op = services.operation_id(host, sid, "kb.publish")
    tid = services.request_write(h, host, endpoint, op, draft, "once")["task"]
    revision = 2
    writes = []

    async def execute(ep, secret, action, args, **kw):
        if action == "kb.read_draft":
            return {
                **draft,
                "revision": revision,
                "status": "ready",
                "preview": {"text": "check <markup>"},
            }
        writes.append(args)
        return {"status": "published"}

    app = create_admin(
        h,
        OWNER,
        "synthetic-password",
        personal_service="kb",
        complete=True,
        endpoints=endpoint,
        client=execute,
    )
    with TestClient(
        app,
        base_url="http://127.0.0.1:8021",
        headers={"Origin": "http://127.0.0.1:8021"},
    ) as c:
        c.post("/", data={"op": "login", "login": "synthetic-password"})

        def decide(choice):
            return c.post(
                "/",
                data={"tab": "audit", "op": "decide", "task": tid, "choice": choice},
            ).text

        assert "preview_draft_first" in decide("confirm")
        assert "draft_changed" in decide("preview") and not writes
        revision = 1
        assert "check &lt;markup&gt;" in decide("preview") and not writes
        assert "provider_receipt" in decide("confirm")
        assert writes == [draft]


def test_cross_client_page_binding_and_version(tmp_path):
    ep = services.Endpoint(
        "kb", "test", "http://127.0.0.1:8131/call", CONTRACTS["kb"], data_adapter=True
    )
    endpoints_map = {("kb", "test"): ep}
    hub = Hub(tmp_path, os.urandom(32))
    permit = ["kb.search", "kb.read_page"]
    sid = services.connect(
        hub,
        endpoints_map,
        OWNER,
        "kb",
        "test",
        "test",
        permit,
        "private-adapter-key",
        audience="kb",
    )

    def connect(name):
        hid, token = hub.connect(OWNER, name, audience="kb")
        hub.grant(OWNER, hid, "service", sid, permit)
        return hub.authenticate(token, "kb")

    a, b = connect("direct"), connect("platform")
    returned_commit = "a" * 40

    async def query(ep, secret, name, params):
        hit = {
            "commit": "a" * 40,
            "path": "wiki/test.md",
            "page_ref": "snapshot-record",
        }
        if name == "kb.search":
            return {"hits": [hit]}
        assert params == {"page_ref": "snapshot-record"}
        return {"text": "ok", "path": hit["path"], "commit": returned_commit}

    def call(host, name, params):
        return asyncio.run(
            services.read(
                hub,
                host,
                endpoints_map,
                services.operation_id(host, sid, name),
                params,
                query,
            )
        )["result"]

    hit = call(a, "kb.search", {"query": "test"})["hits"][0]
    assert hit["page_ref"] != "snapshot-record"
    with pytest.raises(Fault, match="invalid_reference"):
        call(b, "kb.read_page", {"page_ref": hit["page_ref"]})
    assert call(b, "kb.read_page", {"source_ref": hit["source_ref"]})["text"] == "ok"
    returned_commit = "c" * 40
    with pytest.raises(Fault, match="source_unavailable"):
        call(b, "kb.read_page", {"source_ref": hit["source_ref"]})
    with pytest.raises(Fault, match="source_unavailable"):
        call(
            b, "kb.read_page", {"source_ref": {**hit["source_ref"], "commit": "b" * 40}}
        )
    hub.grant(OWNER, b.id, "service", sid, [])
    with pytest.raises(Fault):
        call(b, "kb.read_page", {"source_ref": hit["source_ref"]})
    services.service_status(hub, OWNER, sid, "removed")
    with hub.db() as db:
        assert not db.execute("select * from wiki_refs").fetchall()
