"""Real stateless MCP and two independent auth domains. Only synthetic KB data."""

import asyncio
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from types import SimpleNamespace

import httpx
import pytest
from test_complete import CONTRACTS
from test_continuous import OWNER, SUB, Domain
from test_personal_services import mcp

from personal_open_platform.hub import (
    review_access as access,
)
from personal_open_platform.hub import (
    review_mcp as ui,
)
from personal_open_platform.hub import (
    services,
)
from personal_open_platform.hub.review import ACTION, PREPARE, SUBMIT
from personal_open_platform.hub.store import encode, now, uid

FORM = {"openalong/form": True}
PAYLOAD = {
    "edit_key": "test",
    "expected_revision": 0,
    "mark_ready": True,
    "edits": [
        {
            "path": "wiki/example.md",
            "create_text": "合成正文",
            "summary": "合成摘要",
            "index_section": "## Demo",
        }
    ],
}


def call(d, tool, args, meta=None):
    params = {"name": tool, "arguments": args}
    if meta is not None:
        params["_meta"] = meta
    reply = mcp(d.http, d.path, d.token, "tools/call", params)
    assert reply.status_code == 200, reply.text
    data = reply.json()["result"]
    if "_meta" in data and "proof" in data["_meta"]:
        assert data["_meta"]["proof"] not in encode(
            [data["structuredContent"], data["content"]]
        )
    return data


def tools(d):
    return {
        t["name"]: t for t in mcp(d.http, d.path, d.token).json()["result"]["tools"]
    }


def setup(d, credential):
    d.token = d.sessions.issue(d.sessions.begin(d.app_id, d.allowed, None), None)[
        "access_token"
    ]
    d.host = d.sessions.authenticate(d.token)
    d.sid = services.connect(
        d.hub,
        d.endpoints,
        OWNER,
        "kb",
        "合成知识库",
        "fixture",
        [ACTION],
        credential,
        audience=d.kind,
    )
    d.hub.grant(OWNER, d.host.id, "service", d.sid, [ACTION])


def enable(d, **kw):
    return access.configure(
        d.hub, OWNER, d.host.id, d.sid, d.endpoints, enabled=True, **kw
    )


@contextmanager
def chain(tmp_path, monkeypatch, *, relay=True, business=None):
    events = []
    calls = []
    lose_reply = set()

    async def source(ep, secret, action, args, **kw):
        assert secret == "synthetic" and action == ACTION
        calls.append((kw["task_id"], args))
        if business:
            return business(action, args, kw["task_id"])
        return {
            "status": "ready",
            "revision": 1,
            "draft_id": "Example-7",
            "review_digest": "b" * 64,
        }

    schemas = {ACTION: CONTRACTS["kb"][ACTION]}
    ep = services.Endpoint("kb", "fixture", "https://source.invalid/mcp/", schemas)
    k = Domain(tmp_path, "kb", {("kb", "fixture"): ep}, source, scope=ACTION)
    k.app_id = k.app
    setup(k, "synthetic")
    relay_ep = services.Endpoint(
        "kb",
        "fixture",
        k.resource,
        schemas,
        delegation={"issuer": k.origin, "client_id": k.app, "subject": SUB},
    )

    # Route the real SDK through TestClient without opening a network port.
    def handle(request):
        assert request.url.host == "kb.invalid" and request.url.path == k.path
        assert request.headers["authorization"] == "Bearer " + k.token
        import json

        content = json.loads(request.content) if request.content else {}
        if content.get("method") == "tools/call":
            events.append(content["params"])
        response = k.http.request(
            request.method, k.path, headers=request.headers, content=request.content
        )
        sent = content.get("params", {}).get("name")
        if sent in lose_reply:
            lose_reply.remove(sent)
            raise httpx.ReadTimeout("synthetic lost response", request=request)
        return httpx.Response(
            response.status_code, headers=response.headers, content=response.content
        )

    client = httpx.AsyncClient
    monkeypatch.setattr(
        services.httpx,
        "AsyncClient",
        lambda **kw: client(transport=httpx.MockTransport(handle), **kw),
    )
    p = Domain(
        tmp_path, endpoints={("kb", "fixture"): relay_ep}, client=services.remote
    )
    p.app_id = "codex"
    p.allowed.append("service.request")
    p.clients["codex"]["scopes"] = p.allowed
    p.restart()
    p.hub.relay.passwords = {k.app: k.password}
    setup(p, encode({"access": k.token, "expires": now() + 500, "scopes": [ACTION]}))
    ref = enable(p, relay=relay)
    enable(k, no_fee=True, reference=ref, relay=relay)
    with p.http, k.http:
        yield SimpleNamespace(
            p=p, k=k, ref=ref, events=events, calls=calls, lose_reply=lose_reply
        )


@pytest.fixture
def pair(tmp_path, monkeypatch):
    with chain(tmp_path, monkeypatch) as c:
        yield c


def start(c, key="first", payload=PAYLOAD):
    post = {
        "action_id": services.operation_id(c.p.host, c.p.sid, ACTION),
        "arguments": payload,
        "idempotency_key": key,
    }
    return call(c.p, "request_service_write", post)["structuredContent"]


def read(c, task):
    return call(c.p, "service_task", {"task": task})["structuredContent"]


def show(c, task, channel="card"):
    tool = ui.CARD if channel == "card" else ui.PROMPT
    args = {"task": task}
    if channel == "relay":
        args["text_only"] = True
    reply = call(c.p, tool, args, FORM if channel != "card" else None)
    assert not reply.get("isError"), reply
    data = reply["structuredContent"]
    assert data["task"] == task and data["review"]["channel"] == channel
    assert "合成正文" in data["review"]["preview"]
    return reply


def choose(c, reply, choice="approve", **override):
    data = reply["structuredContent"]
    details = data["review"]
    channel = details["channel"]
    args = {"task": data["task"], "step": details["step"], "choice": choice}
    if channel == "relay":
        args["question"] = data["question"]
    else:
        args["proof"] = reply["_meta"]["proof"]
    return call(
        c.p,
        ui.RELAY if channel == "relay" else ui.DECIDE,
        {**args, **override},
        FORM if channel == "form" else None,
    )


@pytest.mark.parametrize("channel", ["card", "form", "relay"])
def test_two_steps(pair, channel):
    c = pair
    a = start(c)
    assert a["stage"] == "platform_pending" and a["next_action"] == ui.CARD
    task = a["task"]
    assert (
        start(c)["task"] == task and read(c, task)["decisions"] == [] and not c.events
    )
    first = show(c, task, channel)
    assert all(
        e["name"] == PREPARE and e["arguments"] == {"ref": c.ref} for e in c.events
    )
    assert task not in encode(c.events) and "合成正文" not in encode(c.events)
    second = choose(c, first)
    assert not second.get("isError"), second
    assert second["structuredContent"]["review"]["step"] == "execute", second
    assert not c.calls
    sent = [e for e in c.events if e["name"] == ACTION]
    assert len(sent) == 1 and sent[0]["arguments"] == {
        "arguments": PAYLOAD,
        "idempotency_key": task,
    }
    assert sent[0]["_meta"]["openalong/origin"]["ref"] == c.ref
    assert choose(c, first)["isError"] and not c.calls
    pending = start(c)
    assert pending["stage"] == "service_pending"
    assert "_meta" not in encode(pending)
    final = choose(c, second)["structuredContent"]
    assert final["stage"] == "draft_ready" and "尚未发布" in final["summary"], final
    assert [d["source"] for d in final["decisions"]] == [channel, channel]
    assert c.calls == [(pending["receipt"]["task"], PAYLOAD)]
    assert (
        start(c)["stage"] == "draft_ready" and read(c, task)["stage"] == "draft_ready"
    )
    choose(c, second)
    assert len(c.calls) == 1 and len([e for e in c.events if e["name"] == ACTION]) == 1


def test_private_tools_and_scopes(pair):
    c = pair
    task = start(c)["task"]
    catalog = tools(c.p)
    assert catalog[ui.DECIDE]["_meta"]["ui"]["visibility"] == ["app"]
    assert catalog[ui.CARD]["_meta"]["ui"]["resourceUri"] == ui.URI
    assert {PREPARE, SUBMIT}.isdisjoint(catalog)
    assert {PREPARE, SUBMIT} <= tools(c.k).keys()
    listing = mcp(c.p.http, c.p.path, c.p.token, "resources/list").json()["result"]
    assert listing["resources"][0]["uri"] == ui.URI
    assert (
        "decide_service_review"
        in mcp(c.p.http, c.p.path, c.p.token, "resources/read", {"uri": ui.URI}).text
    )
    for tool in (ui.RELAY, ui.DECIDE, ui.CARD):
        assert c.p.http.post(
            "/tools/" + tool,
            headers={"Authorization": "Bearer " + c.p.token},
            json={"task": task},
        ).status_code in (403, 404)
    assert call(c.p, ui.DECIDE, {"task": task, "step": "send", "choice": "approve"})[
        "isError"
    ]
    assert not c.events
    enable(c.p, relay=False)
    assert ui.RELAY not in tools(c.p)
    assert call(c.p, ui.PROMPT, {"task": task, "text_only": True}, FORM)["isError"]
    enable(c.p, relay=True)
    enable(c.k, reference=c.ref, no_fee=True, relay=False)
    assert call(c.p, ui.PROMPT, {"task": task, "text_only": True}, FORM)["isError"]
    assert read(c, task)["stage"] == "platform_pending"
    assert not c.calls


def test_later_decline_and_mixed_channels(pair):
    c = pair
    task = start(c)["task"]
    first = show(c, task)
    assert choose(c, first, "later")["structuredContent"]["stage"] == "platform_pending"
    assert choose(c, first)["isError"]
    fresh = show(c, task, "form")
    assert (
        choose(c, fresh, "reject")["structuredContent"]["stage"] == "platform_cancelled"
    )
    assert read(c, task)["decisions"][0]["choice"] == "reject"
    assert all(e["name"] == PREPARE for e in c.events)
    task = start(c, "second")["task"]
    pending = choose(c, show(c, task))
    assert (
        choose(c, pending, "later")["structuredContent"]["stage"] == "service_pending"
    )
    new = show(c, task, "form")
    assert choose(c, pending)["isError"]
    assert choose(c, new, "reject")["structuredContent"]["stage"] == "service_cancelled"
    assert [d["source"] for d in read(c, task)["decisions"]] == ["card", "form"]
    assert not c.calls
    task = start(c, "third")["task"]
    pending = choose(c, show(c, task))
    text = show(c, task, "relay")
    assert choose(c, pending)["isError"]
    receipt = choose(c, text)["structuredContent"]
    assert [d["source"] for d in receipt["decisions"]] == ["card", "relay"]
    assert "Agent 代传" in receipt["summary"]
    assert len(c.calls) == 1


def test_expired_changed_or_revoked(pair):
    c = pair
    task = start(c)["task"]
    other = start(c, "other")["task"]
    card = show(c, task)
    assert choose(c, card, task=other)["isError"]
    assert choose(c, card, step="execute")["isError"]
    assert choose(c, card, proof="wrong")["isError"]
    assert choose(c, card, source="owner")["isError"]
    with c.p.hub.db(True) as db:
        db.execute("UPDATE review_prompts SET expires=?", (now(),))
    assert choose(c, card, "reject")["isError"]
    card = show(c, task)
    with c.p.hub.db(True) as db:
        orig = db.execute(
            "SELECT payload FROM requests WHERE id=?", (task,)
        ).fetchone()[0]
        db.execute(
            "UPDATE requests SET payload=? WHERE id=?",
            (c.p.hub.seal(OWNER, task, encode({**PAYLOAD, "mark_ready": False})), task),
        )
    assert choose(c, card)["isError"]
    with c.p.hub.db(True) as db:
        db.execute("UPDATE requests SET payload=? WHERE id=?", (orig, task))
    access.configure(
        c.k.hub,
        OWNER,
        c.k.host.id,
        c.k.sid,
        c.k.endpoints,
        enabled=False,
        reference=c.ref,
    )
    assert choose(c, card)["isError"]
    enable(c.k, no_fee=True, reference=c.ref)
    assert choose(c, card)["isError"]
    assert all(e["name"] == PREPARE for e in c.events)
    second = choose(c, show(c, task))
    access.configure(c.p.hub, OWNER, c.p.host.id, c.p.sid, c.p.endpoints, enabled=False)
    assert choose(c, second, "reject")["isError"]
    assert read(c, task)["stage"] == "service_pending"
    assert enable(c.p) == c.ref
    assert choose(c, second)["isError"] and not c.calls
    new = show(c, task)
    access.configure(
        c.k.hub,
        OWNER,
        c.k.host.id,
        c.k.sid,
        c.k.endpoints,
        enabled=False,
        reference=c.ref,
    )
    assert choose(c, new)["isError"] and not c.calls
    assert read(c, task)["stage"] == "service_pending"


def test_old_request_and_origin_binding(pair):
    c = pair
    task = start(c)["task"]
    asyncio.run(services.decide(c.p.hub, OWNER, c.p.endpoints, task, True))
    state = read(c, task)
    child = state["receipt"]["task"]
    with c.p.hub.db(True) as db:
        db.execute("DELETE FROM review_drafts")
        db.execute("DELETE FROM review_decisions")
    with c.k.hub.db() as db:
        assert not db.execute("SELECT * FROM review_origins").fetchall()
        fingerprint = db.execute(
            "SELECT fingerprint FROM requests WHERE id=?", (child,)
        ).fetchone()[0]
    foreign = uid()
    info = {
        "task": child,
        "parent": task,
        "ref": foreign,
        "channel": "card",
        "platform_version": "other",
        "fingerprint": fingerprint,
    }
    assert call(c.k, PREPARE, info)["isError"]
    enable(c.k, no_fee=True, reference=foreign)
    assert call(c.k, SUBMIT, {**info, "proof": "unrelated", "choice": "reject"})[
        "isError"
    ]
    assert call(c.k, PREPARE, {**info, "parent": uid()})["isError"]
    second = show(c, task)
    assert call(c.k, PREPARE, info)["isError"]
    assert choose(c, second)["structuredContent"]["stage"] == "draft_ready"
    assert len(c.calls) == 1
    assert len([e for e in c.events if e["name"] == ACTION]) == 1


def test_single_user_rights(pair):
    c = pair
    task = start(c)["task"]
    second = choose(c, show(c, task))
    before = len(c.events)
    access.set_write_rights(c.p.hub, OWNER, c.p.host.id, request=True, receipt=False)
    catalog = tools(c.p)
    assert "service_task" not in catalog and "request_service_write" in catalog
    assert ui.CARD not in catalog and ui.RELAY not in catalog
    assert "error" in read(c, task)
    result = start(c)
    assert "receipt" not in result and not result["decisions"]
    assert len(c.events) == before
    access.set_write_rights(c.p.hub, OWNER, c.p.host.id, request=False, receipt=True)
    assert "request_service_write" not in tools(c.p)
    assert "error" in start(c) and choose(c, second)["isError"]
    assert read(c, task)["stage"] == "service_pending" and not c.calls


def test_concurrent_consumption(pair):
    c = pair
    task = start(c)["task"]
    first = show(c, task)
    with ThreadPoolExecutor(2) as pool:
        replies = list(pool.map(lambda _: choose(c, first), range(2)))
    assert len([e for e in c.events if e["name"] == ACTION]) == 1
    assert sum(bool(r["isError"]) for r in replies) == 1
    second = next(r for r in replies if not r["isError"])
    with ThreadPoolExecutor(2) as pool:
        list(pool.map(lambda _: choose(c, second), range(2)))
    assert len(c.calls) == 1
    assert read(c, task)["stage"] == "draft_ready"


def test_recover_only_by_reading_after_lost_reply(pair):
    c = pair
    task = start(c)["task"]
    first = show(c, task)
    c.lose_reply.add(ACTION)
    unknown = choose(c, first)["structuredContent"]
    assert unknown["stage"] == "platform_unknown"
    assert read(c, task)["stage"] == start(c)["stage"] == "platform_unknown"
    assert choose(c, first)["isError"]
    assert not c.calls and len([e for e in c.events if e["name"] == ACTION]) == 1
    task = start(c, "reply")["task"]
    second = choose(c, show(c, task))
    c.lose_reply.add(SUBMIT)
    status = choose(c, second)["structuredContent"]
    assert status["stage"] == "draft_ready" and "decision_error" in status
    assert read(c, task)["stage"] == "draft_ready" and len(c.calls) == 1
    assert len([e for e in c.events if e["name"] == SUBMIT]) == 1


def test_wrong_connection_or_direct_kb_cannot_take_over(pair):
    c = pair
    task = start(c)["task"]
    second = choose(c, show(c, task))
    original = c.p.token
    for d in (c.p, c.k):
        d.app_id = "antigravity"
        d.clients[d.app_id]["scopes"] = d.allowed
        d.token = d.sessions.issue(d.sessions.begin(d.app_id, d.allowed, None), None)[
            "access_token"
        ]
        host = d.sessions.authenticate(d.token)
        d.hub.grant(OWNER, host.id, "service", d.sid, [ACTION])
        assert {ui.CARD, ui.DECIDE, PREPARE, SUBMIT, ui.RELAY}.isdisjoint(tools(d))
        assert call(d, ui.CARD, {"task": task})["isError"]
    assert choose(c, second, "reject")["isError"]
    assert "error" in read(c, task) and not c.calls
    c.p.token = original


def test_preview_after_console_refusal_returns_final_outcome(pair):
    c = pair
    task = start(c)["task"]
    second = choose(c, show(c, task))
    service_task = read(c, task)["receipt"]["task"]
    asyncio.run(services.decide(c.k.hub, OWNER, c.k.endpoints, service_task, False))
    assert choose(c, second)["isError"]
    reopened = call(c.p, ui.CARD, {"task": task})
    assert not reopened["isError"] and "_meta" not in reopened
    received = reopened["structuredContent"]
    assert received["stage"] == "service_cancelled"
    assert received["decisions"][-1]["source"] == "owner"
    assert not c.calls


@pytest.mark.parametrize(
    "code",
    ["check_task_identity", "invalid_action_or_input", "provider_result_unverified"],
)
def test_only_pre_dispatch_rejections_are_definitive(monkeypatch, code):
    ep = services.Endpoint(
        "kb",
        "fixture",
        "http://127.0.0.1:9999/call",
        {ACTION: CONTRACTS["kb"][ACTION]},
        data_adapter=True,
    )
    http = httpx.AsyncClient
    unknown = code == "provider_result_unverified"
    response = httpx.Response(502 if unknown else 400, json={"error": code})
    monkeypatch.setattr(
        services.httpx,
        "AsyncClient",
        lambda **kw: http(transport=httpx.MockTransport(lambda _: response), **kw),
    )
    run = services.remote(ep, "synthetic", ACTION, PAYLOAD, task_id=uid())
    if unknown:
        with pytest.raises(httpx.HTTPStatusError):
            asyncio.run(run)
    else:
        assert asyncio.run(run) == {"status": "failed", "error": code}
