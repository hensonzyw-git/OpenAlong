"""Isolated continuous consent, synthetic identity and independently advancing devices."""

import asyncio
import hmac
import json
import os
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from fastapi.testclient import TestClient
from five_client_access import stage_desktops
from five_client_write import scopes, stage_write_access
from test_hub import OWNER, rpc
from test_personal_services import CASES, PERSONAL, PLATFORM, SUB, endpoint, mcp
from vault_fixture import daily_snapshot, simulate_rollback

from personal_open_platform.hub import (
    admin,
    cli,
    desktop,
    entry,
    identity,
    projects,
    protected,
    renewal,
    services,
    store,
)
from personal_open_platform.hub.continuous import IDLE, Sessions
from personal_open_platform.hub.store import Fault, Hub, digest, encode, now

DAY = 86400
BASE = "https://platform.invalid"
CALLBACK = "http://127.0.0.1:8222/callback"
HOOK = "synthetic-key-for-isolated-testing"
APPS = ("codex", "antigravity", "grok-build")


@pytest.fixture()
def clock(monkeypatch):
    class Clock:
        initial = now()

        def set(self, seconds):
            assert self.initial + seconds >= now()
            monkeypatch.setattr(
                store,
                "time",
                type("Clock", (), {"time": lambda: self.initial + seconds}),
            )

    clock = Clock()
    clock.set(0)
    return clock


class Domain:
    def __init__(self, root, kind="hub", endpoints=None, client=None, scope=None):
        self.kind = kind
        self.origin = BASE if kind == "hub" else f"https://{kind}.invalid"
        self.path = "/mcp/" if kind == "hub" else f"/{kind}/mcp/"
        self.resource = self.origin + self.path
        self.scope = scope or (CASES[kind][1] if kind != "hub" else "platform.use")
        self.app = "relay-" + kind
        self.password = "isolated-" + kind
        self.issuer = PLATFORM if kind == "hub" else PERSONAL
        self.clients = {
            a: {"name": a, "scopes": [self.scope], "redirect_uri": CALLBACK}
            for a in APPS
        }
        if kind != "hub":
            self.clients[self.app] = {
                **self.clients["codex"],
                "name": "relay",
                "secret_hash": digest(self.password),
            }
        self.config = {
            "clients": self.clients,
            "subject": SUB,
            "owner": OWNER,
            "login_client": "upstream",
            "dsn": "host=/unavailable",
            "schema": "sample",
            "hook_key": HOOK,
            "hook_id": "sample",
        }
        self.root, self.key, self.endpoints, self.client = (
            root / kind,
            os.urandom(32),
            endpoints,
            client,
        )
        self.allowed = [self.scope]
        self.interactions = 0
        self.restart()

    def restart(self):
        self.hub = Hub(self.root, self.key)
        app = entry.create_entry(
            self.hub,
            self.endpoints,
            origin=self.origin,
            issuer=self.issuer,
            jwks=self.issuer + "/jwks",
            complete=True,
            continuous=self.config,
            personal_service=None if self.kind == "hub" else self.kind,
            personal_subject=SUB if self.kind != "hub" else None,
            client=self.client,
        )
        self.sessions = self.hub.continuous
        self.sessions.authority = lambda *args: self.allowed
        self.http = TestClient(app, base_url=self.origin, follow_redirects=False)

    def flow(self, app="codex", previous=None, *, scopes=None):
        return renewal.ConsentFlow(
            renewal.Client(
                self.origin,
                self.resource,
                app,
                self.password if app == self.app else None,
            ),
            CALLBACK,
            [self.scope] if scopes is None else scopes,
            previous,
        )

    def code(self, flow):
        self.interactions += 1
        first = self.http.get(flow.url())
        assert first.status_code == 303, first.text
        p = parse_qs(urlsplit(first.headers["location"]).query)
        assert p["scope"] == ["openid"]
        query = {"state": p["state"][0], "code": "synthetic"}
        screen = self.http.get("/oauth/oidc-callback", params=query)
        assert screen.status_code == 200, screen.text
        assert screen.headers["referrer-policy"] == "strict-origin"
        assert self.http.get("/oauth/oidc-callback", params=query).status_code == 400
        f = {
            "csrf": re.search('name="csrf" type="hidden" value="([^"]+)"', screen.text)[
                1
            ],
            "choice": "allow",
        }
        assert self.http.post("/oauth/consent", data=f).status_code == 403
        assert (
            self.http.post(
                "/oauth/consent", data=f, headers={"Origin": "null"}
            ).status_code
            == 403
        )
        response = self.http.post(
            "/oauth/consent", headers={"Origin": self.origin}, data=f
        )
        assert response.status_code == 303
        assert response.headers["referrer-policy"] == "no-referrer"
        result = parse_qs(urlsplit(response.headers["location"]).query)
        assert result["state"] == [flow.state]
        return {
            "grant_type": "authorization_code",
            "code": result["code"][0],
            "redirect_uri": CALLBACK,
            "code_verifier": flow.verifier,
            **(
                {"installation": flow.previous["installation"]} if flow.previous else {}
            ),
        }

    def login(self, app="codex", previous=None, *, scopes=None):
        flow = self.flow(app, previous, scopes=scopes)
        reply = flow.client.post(self.http, "token", self.code(flow))
        assert reply.status_code == 200, reply.text
        assert reply.headers["cache-control"] == "no-store"
        data = reply.json()
        return {
            **flow.client.parse(reply, flow.scopes, now()),
            "binding": data["binding"],
            "installation": data["installation"],
        }

    def refresh(self, state, app="codex", expected=200):
        client = self.flow(app).client
        reply = client.post(
            self.http,
            "token",
            {"grant_type": "refresh_token", "refresh_token": state["refresh"]},
        )
        assert reply.status_code == expected, reply.text
        if expected == 200:
            state.update(client.parse(reply, state["scopes"], now()))

    def use(self, state, tool="project_list", args=None):
        return rpc(self.http, state["access"], tool, args or {}, self.path)

    def last(self, state):
        with self.hub.db() as db:
            return db.execute(
                "SELECT last_used FROM sessions WHERE host=?", (state["binding"],)
            ).fetchone()[0]


@pytest.fixture(autouse=True)
def simulated_logto(monkeypatch):
    monkeypatch.setattr(identity.Logto, "verify", lambda self, code, ctx: None)


def test_five_client_upgrade_and_shared_preferences(tmp_path, clock):
    d = Domain(tmp_path)
    d.allowed.append("memory.write")
    d.config["muse_tools"] = True
    d.clients["chatgpt"] = {
        "name": "chatgpt",
        "scopes": d.allowed,
        "redirect_uri": CALLBACK,
    }
    d.restart()

    with d.http:
        old = {name: d.login(name) for name in APPS}
        chat = d.login("chatgpt", scopes=d.allowed)
        muse, key = d.sessions.issue_muse_key()
    with d.hub.db(True) as db:
        updated = stage_desktops(db, d.clients, APPS)
        assert stage_desktops(db, updated, APPS, rollback=True) == d.clients
        assert stage_desktops(db, d.clients, APPS) == updated
    d.config["clients"] = d.clients = updated
    d.restart()
    full = ["read", "update", "auto"]

    def via_muse(name, args):
        return d.http.post(
            "/tools/" + name, json=args, headers={"Authorization": "Bearer " + key}
        ).json()

    with d.http:
        for host in (muse, chat["binding"]):
            d.hub.grant(OWNER, host, "collection", "个人", full)
        pref = {"topic": "配色", "value": "蓝"}
        first = via_muse("save_memory", pref)
        for host in (muse, chat["binding"]):
            d.hub.grant(OWNER, host, "memory", first["id"], ["read"])
            d.hub.grant(OWNER, host, "memory", first["id"], [], inherit=True)
        devices = {"chatgpt": chat}
        for name, state in old.items():
            binding = state["binding"]
            d.hub.grant(OWNER, binding, "collection", "个人", ["read"])
            with pytest.raises(Fault, match="invalid_scope"):
                d.sessions.refresh(name, state["refresh"], frozenset(d.allowed))
            d.refresh(state, name)
            assert d.use(state, "recall_memory", {"query": "配色"})["matches"]
            h = d.sessions.authenticate(state["access"])
            assert set(entry.complete_portal(d.hub, h, {})) == set(entry.READ_PORTAL)
            assert d.use(state, "save_memory", pref)["error"] == "read_only"
            result = d.login(name, state, scopes=d.allowed)
            assert result["binding"] == binding
            with pytest.raises(Fault, match="invalid_token"):
                d.sessions.authenticate(state["access"])
            restored = d.sessions.authenticate(result["access"])
            assert "save_memory" not in entry.complete_portal(d.hub, restored, {})
            d.hub.grant(OWNER, binding, "collection", "个人", full)
            devices[name] = result
        with pytest.raises(Fault), d.hub.db(True) as db:
            stage_desktops(db, updated, APPS, rollback=True)
        clock.set(601)
        interactions = d.interactions
        change = dict(pref, memory_id=first["id"], version=first["version"])
        for i, (name, device) in enumerate(devices.items()):
            with pytest.raises(Fault, match="access_expired"):
                d.sessions.authenticate(device["access"])
            d.refresh(device, name)
            h = d.sessions.authenticate(device["access"])
            assert h.id == device["binding"]
            assert set(entry.complete_portal(d.hub, h, {})) == set(entry.DAILY_PORTAL)
            (latest,) = d.use(device, "recall_memory", {"query": "配色"})["matches"]
            assert latest["version"] == first["version"] + i
            change.update(value=f"绿色 {i}", version=first["version"] + i)
            assert d.use(device, "save_memory", change)["status"] == "saved"
        assert d.interactions == interactions
        assert (
            via_muse("recall_memory", {"query": "配色"})["matches"][0]["value"]
            == "绿色 3"
        )
        stale = {**change, "value": "红色"}
        assert via_muse("save_memory", stale)["error"] == "version_conflict"
        assert (
            via_muse("save_memory", {"topic": "住址", "value": "示例"})["error"]
            == "owner_confirmation_required"
        )
        d.hub.revoke(OWNER, old["codex"]["binding"])
        assert d.use(devices["grok-build"], "recall_memory", {"query": "配色"})[
            "matches"
        ]


def test_five_client_staging_fails_closed(tmp_path):
    d = Domain(tmp_path)
    with d.http:
        states = [d.login(name) for name in APPS]
    changed = {**d.clients, APPS[-1]: {**d.clients[APPS[-1]], "name": "renamed"}}
    with pytest.raises(Fault), d.hub.db(True) as db:
        stage_desktops(db, changed, APPS)
    d.restart()
    for state in states:
        assert d.sessions.authenticate(state["access"]).id == state["binding"]


def test_muse_business_key_has_separate_consent_and_grants(tmp_path):
    action = "finance.log_expense"
    ep = services.Endpoint(
        "finance",
        "fixture",
        "https://finance.invalid/finance/mcp/",
        {action: services.obj({})},
        delegation={"issuer": PERSONAL, "client_id": "relay", "subject": SUB},
    )
    endpoints = {("finance", "fixture"): ep}
    d = Domain(tmp_path, endpoints=endpoints)
    d.config["muse_tools"] = True
    d.allowed = scopes("hub", True)
    d.restart()
    old, key = d.sessions.issue_muse_key()
    with pytest.raises(Fault):
        d.sessions.issue_muse_key(business=True)
    d.config["muse_business"] = True
    d.restart()
    host, new = d.sessions.issue_muse_key(business=True)
    assert d.sessions.authenticate_muse(key).id == old
    pid = projects.create(d.hub, OWNER, "example", "goal", "start")
    sid = services.connect(
        d.hub, endpoints, OWNER, "finance", "fixture", "fixture", [action], "local"
    )

    def call(secret, path, **data):
        return d.http.post(
            "/tools/" + path, json=data, headers={"Authorization": "Bearer " + secret}
        )

    with d.http:
        assert call(new, "request_service_write").status_code == 403
        for h in (old, host):
            d.hub.grant(OWNER, h, "project", pid, ["read", "append"])
            d.hub.grant(OWNER, h, "collection", "个人", ["read", "update", "auto"])
            d.hub.grant(OWNER, h, "service", sid, [action])
        assert (
            set(
                entry.complete_portal(
                    d.hub, d.sessions.authenticate_muse(new), endpoints
                )
            )
            == set(entry.DAILY_PORTAL) | entry.MUSE_BUSINESS_TOOLS
        )
        for path in entry.MUSE_BUSINESS_TOOLS:
            assert call(key, path).status_code == 403
        assert (
            call(
                new,
                "project_append",
                project_id=pid,
                mode="requested",
                kind="observation",
                text="example",
                idempotency_key="a",
            ).json()["status"]
            == "recorded"
        )
        (op,) = call(new, "search_services", query="finance").json()["operations"]
        args = {
            "action_id": op["action_id"],
            "arguments": {},
            "idempotency_key": "sample",
        }
        req = call(new, "request_service_write", **args).json()
        assert req["status"] == "pending"
        assert call(new, "request_service_write", **args).json()["task"] == req["task"]
        assert call(new, "service_task", task=req["task"]).json()["status"] == "pending"
        d.hub.grant(OWNER, host, "service", sid, [])
        assert call(new, "request_service_write", **args).status_code == 403
        with d.hub.db() as db:
            assert db.execute("SELECT state FROM requests").fetchone()[0] == "cancelled"
    d.config["muse_business"] = False
    d.restart()
    assert d.sessions.authenticate_muse(key).id == old
    with pytest.raises(Fault):
        d.sessions.authenticate_muse(new)


@pytest.mark.parametrize("kind", ["hub", *CASES])
def test_stage_business_registrations_preserves_original_tickets(tmp_path, kind):
    keys = list(CASES) if kind == "hub" else [kind]
    schemas = {
        k: {a: services.obj({}) for a in services.READ[k] | services.WRITE[k]}
        for k in keys
    }
    endpoints = {}
    for k in keys:
        endpoints[(k, "fixture")] = services.Endpoint(
            k,
            "fixture",
            f"https://{k}.invalid/{k}/mcp/",
            {a: schemas[k][a] for a in services.PERSONAL[k][1]},
            delegation={"issuer": PERSONAL, "client_id": "relay", "subject": SUB}
            if kind == "hub"
            else None,
        )
    d = Domain(tmp_path, kind, endpoints)
    names = (*APPS, "chatgpt") if kind == "hub" else (d.app,)
    d.allowed = scopes(kind, True)
    for n in names:
        d.clients[n] = {
            **d.clients.get(n, d.clients["codex"]),
            "scopes": scopes(kind, False),
        }
    d.restart()
    with d.http:
        states = {n: d.login(n, scopes=scopes(kind, False)) for n in names}
    for (k, _), ep in endpoints.items():
        sid = services.connect(
            d.hub,
            endpoints,
            OWNER,
            k,
            "test",
            "fixture",
            ep.schemas,
            "backend",
            audience=kind,
        )
        for s in states.values():
            d.hub.grant(OWNER, s["binding"], "service", sid, ep.schemas)

    def stage(db, clients, eps, reverse=False):
        return stage_write_access(
            db, OWNER, kind, clients, names, eps, schemas, rollback=reverse
        )

    original = list(endpoints.values())
    with d.hub.db(True) as db:
        expanded, eps = stage(db, d.clients, original)
        assert stage(db, expanded, eps, True) == (d.clients, original)
        db.execute("UPDATE services SET contract='mismatch'")
    with pytest.raises(Fault), d.hub.db(True) as db:
        stage(db, d.clients, original)
    with d.hub.db(True) as db:
        for e in original:
            db.execute(
                "UPDATE services SET contract=? WHERE provider=?",
                (e.fingerprint, e.provider),
            )
        d.config["clients"], eps = stage(db, d.clients, original)
    d.clients = d.config["clients"]
    d.endpoints = {(ep.provider, ep.resource): ep for ep in eps}
    d.restart()
    with d.http:
        for n, s in states.items():
            d.refresh(s, n)
            old = d.sessions.authenticate(s["access"])
            with d.hub.db() as db:
                assert all(
                    ep.is_read(a)
                    for _, ep, a in services.permitted(db, old, d.endpoints)
                )
            new = d.login(n, s, scopes=d.allowed)
            assert new["binding"] == s["binding"]
            assert d.sessions.authenticate(new["access"]).scopes == frozenset(d.allowed)
    with pytest.raises(Fault), d.hub.db(True) as db:
        stage(db, d.clients, eps, True)


def test_muse_key_is_not_an_oauth_credential(tmp_path, clock):
    d = Domain(tmp_path)
    with pytest.raises(Fault):
        d.sessions.issue_muse_key()
    d.config["muse_tools"] = True
    d.restart()
    with pytest.raises(Fault, match="invalid_scope"):
        d.sessions.issue_muse_key()
    d.allowed.append("memory.write")
    host, key = d.sessions.issue_muse_key()
    with d.hub.db() as db:
        assert not db.execute("SELECT 1 FROM grants WHERE host=?", (host,)).fetchone()
        for table in ("accesses", "refreshes"):
            assert not db.execute(f"SELECT 1 FROM {table}").fetchone()
        assert key not in "".join(db.iterdump())
    d.restart()
    with d.http:
        auth = {"Authorization": "Bearer " + key}
        path = "/tools/project_list"
        assert d.http.post("/mcp/", headers=auth, json={}).status_code == 401
        assert (
            d.http.post("/tools/project_append", headers=auth, json={}).status_code
            == 404
        )
        assert (
            d.http.post("/tools/save_memory", headers=auth, json={}).status_code == 403
        )
        assert d.http.post(path, headers=auth, json={}).json()["projects"] == []
        assert d.http.get(d.flow(":muse").url()).status_code == 400
        d.refresh({"refresh": key}, expected=400)
        state = d.login()
        other = {"Authorization": "Bearer " + state["access"]}
        assert d.http.post(path, headers=other, json={}).status_code == 401
        d.allowed.remove("memory.write")
        clock.set(600)
        assert d.http.post(path, headers=auth, json={}).status_code == 403
        d.allowed.append("memory.write")
        clock.set(IDLE - 1)
        assert d.http.post(path, headers=auth, json={}).status_code == 200
        assert d.last({"binding": host}) == now()
        clock.set(IDLE + 1)
        assert d.http.post(path, headers=auth, json={}).status_code == 200
        clock.set(2 * IDLE + 1)
        assert d.http.post(path, headers=auth, json={}).status_code == 401


def test_muse_revoke_and_role_outage(tmp_path, clock):
    d = Domain(tmp_path)
    d.config["muse_tools"] = True
    d.restart()
    d.allowed.append("memory.write")
    host, key = d.sessions.issue_muse_key()
    second, other = d.sessions.issue_muse_key()
    d.hub.revoke(OWNER, host)
    with pytest.raises(Fault):
        d.sessions.authenticate_muse(key)
    assert d.sessions.authenticate_muse(other).id == second
    clock.set(600)

    def outage(*args):
        raise Fault("temporarily_unavailable", 503)

    d.sessions.authority = outage
    with pytest.raises(Fault, match="temporarily_unavailable"):
        d.sessions.authenticate_muse(other)
    d.config["muse_tools"] = False
    d.restart()
    d.config["muse_tools"] = True
    d.restart()
    with pytest.raises(Fault):
        d.sessions.authenticate_muse(other)
    personal = Domain(tmp_path, "kb", endpoint("kb", "kb.search"))
    personal.config["muse_tools"] = True
    with pytest.raises(Fault, match="invalid_registration"):
        personal.restart()


def test_protocol(tmp_path):
    d = Domain(tmp_path)
    with d.http:
        assert d.http.get("/.well-known/oauth-protected-resource/mcp/").json()[
            "authorization_servers"
        ] == [BASE]
        assert (
            d.http.get("/.well-known/oauth-authorization-server").json()["issuer"]
            == BASE
        )
        flow = d.flow()
        params = flow.url()
        localized = params + "&ui_locales=zh-CN"
        redirect = d.http.get(localized)
        assert redirect.status_code == 303
        assert "ui_locales" not in redirect.headers["location"]
        for url in [
            localized + "&ui_locales=en",
            localized + "&unrecognized=1",
            localized.replace("S256", "plain"),
            localized.replace("8222", "9000"),
            localized.replace("platform.use", "memory.write"),
            params + "&resource=second",
            params.replace("S256", "plain"),
            params.replace("platform.use", "memory.write"),
            params.replace("8222", "9000"),
            params.replace("resource=", "other="),
        ]:
            assert d.http.get(url).status_code == 400
        fields = d.code(flow)
        for resource in [
            None,
            "https://finance.invalid/mcp/",
            [d.resource, d.resource],
        ]:
            data = {"client_id": "codex", **fields}
            if resource:
                data["resource"] = resource
            assert d.http.post("/oauth/token", data=data).status_code == 400
        assert (
            flow.client.post(
                d.http, "token", {**fields, "code_verifier": "x" * 43}
            ).status_code
            == 400
        )
        fields = d.code(flow)
        assert flow.client.post(d.http, "token", fields).status_code == 200
        assert flow.client.post(d.http, "token", fields).status_code == 400
        state = d.login()
        for override in [
            {"resource": "wrong"},
            {"scope": "platform.use memory.write"},
            {"client_id": "antigravity"},
        ]:
            assert (
                d.http.post(
                    "/oauth/token",
                    data={
                        "client_id": "codex",
                        "resource": d.resource,
                        "grant_type": "refresh_token",
                        "refresh_token": state["refresh"],
                        **override,
                    },
                ).status_code
                == 400
            )
        assert d.http.get("/oauth/authorize").status_code == 400
        assert mcp(d.http, d.path, "pop_host_synthetic").status_code == 401
        assert mcp(d.http, d.path, "synthetic.jwt.value").status_code == 401
        assert d.use(state)["projects"] == []
        with d.hub.db() as db:
            snapshot = " ".join(db.iterdump())
            assert all(
                state[k] not in snapshot for k in ["access", "refresh", "installation"]
            )


def test_sliding_and_restoration(tmp_path, clock):
    d = Domain(tmp_path)
    with d.http:
        a, b, c, e = [
            d.login(name) for name in ("codex", "codex", "antigravity", "grok-build")
        ]
        assert len({i["binding"] for i in (a, b, c, e)}) == 4
        d.hub.grant(OWNER, b["binding"], "collection", "test", ["read"])
        for day in range(7, 90, 7):
            clock.set(day * DAY)
            d.refresh(a)
            assert d.use(a)["projects"] == []
            d.refresh(b)
            assert mcp(d.http, d.path, b["access"]).status_code == 200
            assert d.use(b, "search_services")["status"] == "no_match"
            assert "error" in d.use(b, "project_context", {"project_id": "missing"})
        assert d.last(b) is None
        clock.set(IDLE - 60)
        d.refresh(b)
        d.refresh(c, "antigravity")
        assert d.use(c)["projects"] == []
        assert d.last(c) == now()
        clock.set(IDLE)
        assert mcp(d.http, d.path, b["access"]).json()["error"] == "idle_expired"
        d.refresh(b, expected=400)
        d.refresh(e, "grok-build", 400)
        old = dict(b)
        restored = d.login(previous=b)
        assert restored["binding"] == b["binding"]
        assert d.last(restored) is None
        assert mcp(d.http, d.path, old["access"]).status_code == 401
        d.refresh(old, expected=400)
        assert d.use(restored)["projects"] == []
        with d.hub.db() as db:
            assert (
                db.execute(
                    "SELECT COUNT(*) FROM grants WHERE host=?", (restored["binding"],)
                ).fetchone()[0]
                == 1
            )
    d.restart()
    with d.http:
        for day in [*range(91, 370, 7), 370]:
            clock.set(day * DAY)
            d.refresh(a)
            assert d.use(a)["projects"] == []
        assert d.last(a) == clock.initial + 370 * DAY
        assert d.interactions == 5
        d.refresh(restored, expected=400)
        d.refresh(c, "antigravity", 400)
        d.refresh(e, "grok-build", 400)


def test_revoke_waits_for_commit_without_blocking_discovery(tmp_path, monkeypatch):
    d = Domain(tmp_path)
    started = threading.Event()
    revoke = d.sessions.revoke

    def observe_revoke(client, token):
        started.set()
        revoke(client, token)

    monkeypatch.setattr(d.sessions, "revoke", observe_revoke)
    with d.http, ThreadPoolExecutor(1) as pool:
        state = d.login()
        peer = d.login("antigravity")
        # Hold the SQLite writer until the same ASGI loop serves discovery.
        with d.hub.db(True):
            pending = pool.submit(
                d.flow().client.post, d.http, "revoke", {"token": state["refresh"]}
            )
            assert started.wait(timeout=5)
            metadata = d.http.get("/.well-known/oauth-authorization-server")
            assert metadata.json()["issuer"] == d.origin
            assert not pending.done()
        assert pending.result(timeout=5).status_code == 200
        assert mcp(d.http, d.path, state["access"]).status_code == 401
        d.refresh(state, expected=400)
        assert d.use(peer)["projects"] == []


def test_revoke_version_replay_and_installation(tmp_path, clock):
    d = Domain(tmp_path)
    with d.http:
        a, b = d.login(), d.login()
        d.hub.grant(OWNER, a["binding"], "collection", "test", ["read"])
        fake = d.login(previous={**a, "installation": "wrong"})
        assert fake["binding"] != a["binding"]
        with d.hub.db() as db:
            assert not db.execute(
                "SELECT 1 FROM grants WHERE host=?", (fake["binding"],)
            ).fetchone()
        flow = d.flow(previous=a)
        unused = d.code(flow)
        newer = d.login(previous=a)
        assert newer["binding"] == a["binding"]
        assert flow.client.post(d.http, "token", unused).status_code == 400
        d.refresh(a, expected=400)
        assert mcp(d.http, d.path, a["access"]).status_code == 401
        generation = dict(newer)
        for _ in range(4):
            d.refresh(newer)
        d.refresh(generation, expected=400)
        d.refresh(newer, expected=400)
        assert mcp(d.http, d.path, newer["access"]).status_code == 401
        assert d.use(b)["projects"] == []
        flow = d.flow(previous=b)
        unused = d.code(flow)
        host = d.sessions.authenticate(b["access"])
        clock.set(45)
        d.hub.revoke(OWNER, b["binding"])
        d.hub.audit(host, "project.list", "ok", "late", used_at=now())
        assert d.last(b) == clock.initial
        assert mcp(d.http, d.path, b["access"]).status_code == 401
        assert flow.client.post(d.http, "token", unused).status_code == 400
        assert d.login(previous=b)["binding"] != b["binding"]


def test_active_extension_uses_business_result(tmp_path, clock):
    endpoints = cli.endpoint_config(
        Path(__file__).parents[1] / "examples" / "reading-room.json"
    )

    async def read(ep, secret, action, args):
        return {"code": args["code"], "title": "Solaris"}

    d = Domain(tmp_path, endpoints=endpoints, client=read)
    with d.http:
        a = d.login()
        sid = services.connect(
            d.hub,
            endpoints,
            OWNER,
            "ext.reading",
            "fixture",
            "books",
            ["lookup_title"],
            "fixture",
        )
        d.hub.grant(OWNER, a["binding"], "service", sid, ["lookup_title"])
        clock.set(300)
        identifier = services.operation_id(
            d.sessions.authenticate(a["access"]), sid, "lookup_title"
        )
        assert (
            d.use(
                a,
                "execute_read_tool",
                {"action_id": identifier, "arguments": {"code": "fir"}},
            )["result"]["title"]
            == "Solaris"
        )
        assert d.last(a) == now()
        clock.set(301)
        d.use(
            a, "execute_read_tool", {"action_id": identifier, "arguments": {"code": 5}}
        )
        assert d.last(a) == clock.initial + 300


def transport_for(domains, requests):
    def handle(request):
        d = domains[request.url.host.split(".")[0]]
        requests.append((d.kind, request.url.path))
        return d.http.request(
            request.method,
            str(request.url),
            content=request.content,
            headers=dict(request.headers),
        )

    return httpx.MockTransport(handle)


def test_three_independent_services_and_relay(tmp_path, clock):
    domains, relays, links, directs, delegated, requests, called = (
        {},
        {},
        {},
        {},
        {},
        [],
        [],
    )
    bad = set()

    async def source(ep, key, action, args):
        assert key == "private-" + ep.provider
        called.append(ep.provider)
        return (
            {"status": "source_unavailable"}
            if ep.provider in bad
            else {"status": "matched", "items": []}
        )

    async def relay(ep, access, action, args):
        d = domains[ep.provider]
        return d.use({"access": access}, action, args)

    with ExitStack() as stack:
        for kind, (action, _, _) in CASES.items():
            private = endpoint(kind, action)
            d = domains[kind] = Domain(tmp_path, kind, private, source)
            stack.enter_context(d.http)
            sid = services.connect(
                d.hub,
                private,
                OWNER,
                kind,
                "fixture",
                "fixture",
                [action],
                "private-" + kind,
                audience=kind,
            )
            direct = directs[kind] = d.login()
            credential = delegated[kind] = d.login(d.app)
            for item in [direct, credential]:
                d.hub.grant(OWNER, item["binding"], "service", sid, [action])
            ep = services.Endpoint(
                kind,
                "fixture",
                d.resource,
                {action: services.obj({})},
                delegation={"issuer": d.origin, "client_id": d.app, "subject": SUB},
            )
            relays[(kind, "fixture")] = ep
            assert (
                d.http.post(
                    "/oauth/token",
                    data={
                        "resource": d.resource,
                        "client_id": d.app,
                        "grant_type": "refresh_token",
                        "refresh_token": credential["refresh"],
                    },
                ).status_code
                == 401
            )
        platform = Domain(tmp_path, endpoints=relays, client=relay)
        stack.enter_context(platform.http)
        platform.hub.relay = renewal.Relay(
            platform.hub,
            {d.app: d.password for d in domains.values()},
            transport_for(domains, requests),
        )
        a, b, limited = (
            platform.login(),
            platform.login("antigravity"),
            platform.login("grok-build"),
        )
        for kind, (action, _, _) in CASES.items():
            sid = links[kind] = services.connect(
                platform.hub,
                relays,
                OWNER,
                kind,
                "fixture",
                "fixture",
                [action],
                encode(delegated[kind]),
            )
            platform.hub.grant(OWNER, a["binding"], "service", sid, [action])
            assert (
                mcp(domains[kind].http, domains[kind].path, a["access"]).status_code
                == 401
            )
            assert (
                mcp(platform.http, platform.path, directs[kind]["access"]).status_code
                == 401
            )

        def through(state, kind):
            host = platform.sessions.authenticate(state["access"])
            op = services.operation_id(host, links[kind], CASES[kind][0])
            return platform.use(
                state, "execute_read_tool", {"action_id": op, "arguments": {}}
            )

        assert "error" in through(limited, "finance")
        clock.set(50)
        bad.add("kb")
        assert through(a, "kb")["result"]["status"] == "source_unavailable"
        assert platform.last(a) is None and domains["kb"].last(delegated["kb"]) is None
        bad.clear()
        for kind, (action, _, _) in CASES.items():
            assert domains[kind].use(directs[kind], action)["result"]["items"] == []
        called.clear()
        for day in [30, 60, 90, 120, 150, 180, 210, 240, 270, 300, 330, 360, 366]:
            clock.set(day * DAY)
            platform.refresh(a)
            assert platform.use(a)["projects"] == []
        assert not called and not requests
        assert through(a, "finance")["result"]["status"] == "matched"
        assert called == ["finance"] and requests == [("finance", "/oauth/token")]
        assert platform.interactions == 3 and domains["finance"].interactions == 2
        for kind in CASES:
            domains[kind].refresh(directs[kind], expected=400)
        clock.set(486 * DAY)
        platform.refresh(a, expected=400)
        platform.refresh(b, "antigravity", 400)
        a = platform.login(previous=a)
        for kind in CASES:
            assert through(a, kind)["result"]["items"] == []
            assert domains[kind].interactions == 2
        assert platform.interactions == 4
        platform.refresh(b, "antigravity", 400)
        finance = domains["finance"]
        direct = finance.login(previous=directs["finance"])
        origin = "http://127.0.0.1:8021"
        app = admin.create_admin(
            platform.hub,
            OWNER,
            "local-test-password",
            origin=origin,
            endpoints=relays,
            issuer=PLATFORM,
            complete=True,
        )
        with TestClient(app, base_url=origin, headers={"Origin": origin}) as owner:
            assert (
                "上次有效使用"
                in owner.post(
                    "/", data={"op": "login", "login": "local-test-password"}
                ).text
            )
            result = owner.post(
                "/",
                data={
                    "op": "status",
                    "tab": "services",
                    "sid": links["finance"],
                    "state": "removed",
                },
            )
            assert "均已撤销" in result.text
        assert requests[-1] == ("finance", "/oauth/revoke")
        finance.refresh(delegated["finance"], finance.app, 400)
        assert finance.use(direct, CASES["finance"][0])["result"]["status"] == "matched"
        a = platform.login(previous=a)
        assert "error" in through(a, "finance")
        assert through(a, "kb")["result"]["items"] == []
        assert through(a, "wardrobe")["result"]["items"] == []
        assert domains["kb"].last(directs["kb"]) == clock.initial + 50
        with platform.hub.db() as db:
            assert delegated["kb"]["refresh"] not in " ".join(db.iterdump())


class Vault:
    def __init__(self, state):
        self.state = state

    def load(self):
        return self.state

    def save(self, state):
        self.state = state


def test_five_windows_crash_and_ambiguous_refresh(tmp_path, clock):
    d = Domain(tmp_path)
    with d.http:
        state = d.login()
        vault = Vault(state)
        session = desktop.DesktopSession(
            {"url": d.resource, "issuer": d.origin, "client_id": "codex"},
            tmp_path / "desktop.lock",
            vault,
        )
        request = {
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {"name": "project_list", "arguments": {}},
        }
        calls = []

        def transport(req):
            if req.url.path == "/oauth/token":
                calls.append(1)
                time.sleep(0.02)
            return d.http.request(
                req.method, str(req.url), headers=dict(req.headers), content=req.content
            )

        clock.set(541)
        with (
            httpx.Client(transport=httpx.MockTransport(transport)) as http,
            ThreadPoolExecutor(5) as pool,
        ):

            def run(_):
                return session.send(http, request)["result"]["structuredContent"][
                    "projects"
                ]

            assert list(pool.map(run, range(5))) == [[]] * 5
        assert calls == [1] and vault.state["refresh"] != state["refresh"]
        clock.set(1200)

        def unsent(req):
            raise httpx.ConnectError("not sent")

        with (
            httpx.Client(transport=httpx.MockTransport(unsent)) as http,
            pytest.raises(Fault, match="authorization_unavailable"),
        ):
            session.send(http, request)
        assert not vault.state.get("pending")

        def lost(req):
            reply = transport(req)
            assert reply.status_code == 200
            raise httpx.ReadTimeout("response lost")

        with httpx.Client(transport=httpx.MockTransport(lost)) as http:
            with pytest.raises(Fault, match="refresh_uncertain"):
                session.send(http, request)
            with pytest.raises(Fault, match="login_required"):
                session.send(http, request)
        assert len(calls) == 2 and vault.state["pending"]
        assert d.login(previous=vault.state)["binding"] == state["binding"]
        assert (tmp_path / "desktop.lock").read_bytes() == b""


def test_retry_only_confirmed_reads_and_reject_permissions(tmp_path):
    d = Domain(tmp_path)
    with d.http:
        state = d.login()
        session = desktop.DesktopSession(
            {"url": d.resource, "issuer": d.origin, "client_id": "codex"},
            tmp_path / "test.lock",
            Vault(state),
        )
        calls = []

        def expired(request):
            calls.append(request.url.path)
            if request.url.path == "/oauth/token":
                return d.http.post(
                    request.url.path,
                    headers=dict(request.headers),
                    content=request.content,
                )
            return httpx.Response(
                401, headers={"OpenAlong-Auth": "expired-before-dispatch"}
            )

        with httpx.Client(transport=httpx.MockTransport(expired)) as http:
            for name, expected in (
                ("project_list", 3),
                ("project_append", 1),
                ("request_service_write", 1),
                ("wardrobe.lookup_product", 1),
            ):
                calls.clear()
                with pytest.raises(Fault, match="access_expired"):
                    session.send(
                        http, {"method": "tools/call", "params": {"name": name}}
                    )
                assert len(calls) == expected
        with (
            httpx.Client(
                transport=httpx.MockTransport(lambda r: httpx.Response(403))
            ) as http,
            pytest.raises(Fault, match="permission_denied"),
        ):
            session.send(
                http, {"method": "tools/call", "params": {"name": "project_list"}}
            )
        assert d.use(session.vault.state)["projects"] == []


def test_event_order_identity_scope_and_ten_minute_bound(tmp_path, clock):
    d = Domain(tmp_path)
    other = Domain(tmp_path, "kb", endpoint("kb", "kb.search"))
    with d.http, other.http:
        state = d.login()
        independent = other.login()
        start = now()

        def send(delta, disabled, sub=SUB, hook="sample", valid=True, deleted=False):
            body = encode(
                {
                    "event": "User.Deleted"
                    if deleted
                    else "User.SuspensionStatus.Updated",
                    "hookId": hook,
                    "createdAt": datetime.fromtimestamp(start + delta, UTC).isoformat(),
                    "data": {"id": sub, "isSuspended": disabled},
                }
            ).encode()
            mac = hmac.digest(HOOK.encode(), body, "sha256").hex() if valid else "fake"
            return d.http.post(
                "/oauth/logto-event",
                content=body,
                headers={"logto-signature-sha-256": mac},
            ).status_code

        assert send(0, True, valid=False) == 403
        assert send(0, True, hook="other") == 403
        assert send(0, True, sub="other") == 204
        assert d.use(state)["projects"] == []
        pending = d.flow(previous=state)
        old = d.code(pending)
        assert send(0, True) == 204
        assert pending.client.post(d.http, "token", old).status_code == 400
        assert mcp(d.http, d.path, state["access"]).status_code == 401
        d.refresh(state, expected=400)
        assert mcp(other.http, other.path, independent["access"]).status_code == 200
        clock.set(10)
        assert send(10, False) == 204
        assert mcp(d.http, d.path, state["access"]).status_code == 401
        state = d.login()
        assert send(0, True) == 204
        assert send(9, True) == 204
        assert d.use(state)["projects"] == []
        d.allowed = None
        clock.set(609)
        assert d.use(state)["projects"] == []
        clock.set(610)
        assert mcp(d.http, d.path, state["access"]).status_code == 401
        d.refresh(state, expected=400)
        d.allowed = [d.scope]
        state = d.login()
        d.allowed = []
        d.refresh(state, expected=400)
        assert mcp(d.http, d.path, state["access"]).status_code == 401
        d.allowed = [d.scope]
        state = d.login()
        authority = d.sessions.authority
        d.sessions.authority = identity.RoleView("host=/unavailable", "sample")
        d.refresh(state, expected=503)
        d.sessions.authority = authority
        d.refresh(state)
        assert send(610, False, deleted=True) == 204
        assert mcp(d.http, d.path, state["access"]).status_code == 401


def fail_checkpoint_boundary(patch, target):
    atomic = protected.atomic

    def interrupted(path, data, **options):
        if path == target:
            raise OSError("simulated interruption")
        atomic(path, data, **options)

    patch.setattr(protected, "atomic", interrupted)


def test_initial_authorization_marker_waits_for_commit(tmp_path, monkeypatch):
    hub = Hub(tmp_path, os.urandom(32))
    args = (hub, OWNER, "hub", BASE + "/mcp/", PLATFORM, SUB, {}, None)
    with monkeypatch.context() as patch:
        fail_checkpoint_boundary(patch, hub.storage.head)
        with pytest.raises(OSError, match="simulated interruption"):
            Sessions(*args)
    assert not hub.checkpoint.exists() and hub.continuous is None
    session = Sessions(*args)
    assert hub.continuous is session
    with hub.db(True) as db:
        assert hub.checkpoint_matches(db)


@pytest.mark.parametrize("committed", [False, True])
def test_revoke_checkpoint_at_commit_boundary(tmp_path, monkeypatch, committed):
    d = Domain(tmp_path)
    with d.http:
        state = d.login()
        hub = d.hub
        previous = hub.checkpoint.read_bytes()
        with monkeypatch.context() as patch:
            fail_checkpoint_boundary(
                patch, hub.checkpoint if committed else hub.storage.head
            )
            with pytest.raises(OSError, match="simulated interruption"):
                hub.revoke(OWNER, state["binding"])
        assert hub.checkpoint.read_bytes() == previous
        if committed:
            # A committed revocation with an old marker must never be undone.
            with (
                pytest.raises(Fault, match="authorization_checkpoint_mismatch"),
                hub.db(True),
            ):
                pytest.fail("unverified authorization state permitted a write")
        else:
            # Pre-commit failure leaves the previous credentials usable in place.
            assert d.use(state)["projects"] == []
            hub.revoke(OWNER, state["binding"])
            assert hub.checkpoint.read_bytes() != previous
    d.restart()
    with d.http:
        assert mcp(d.http, d.path, state["access"]).status_code == 401
        d.refresh(state, expected=400)


def test_restart_rollback_and_backup_exclude_authorizations(tmp_path):
    d = Domain(tmp_path)
    with d.http:
        state = d.login()
        d.hub.grant(OWNER, state["binding"], "collection", "test", ["read"])
        with d.hub.db(True) as db:
            db.execute(
                "INSERT INTO services(id,owner,status,credential,audience) VALUES('service',?,'active',?,'hub')",
                (OWNER, d.hub.seal(OWNER, "service", "fake")),
            )
            db.execute(
                "INSERT INTO requests(id,host,service,state,payload) VALUES('task',?,'service','pending',?)",
                (state["binding"], b"isolated"),
            )
        with daily_snapshot(d.hub, tmp_path / "backup") as db:
            for table in ["refreshes", "accesses", "grants"]:
                assert db.execute(f"SELECT count(*) FROM {table}").fetchone()[0] == 0
            assert db.execute("SELECT credential,status FROM services").fetchone() == (
                None,
                "removed",
            )
            assert db.execute("SELECT payload,state FROM requests").fetchone() == (
                None,
                "cancelled",
            )
    d.restart()
    with d.http:
        assert d.use(state)["projects"] == []
    with simulate_rollback(d, tmp_path):
        d.hub.revoke(OWNER, state["binding"])
    with d.http:
        assert mcp(d.http, d.path, state["access"]).status_code == 401
        d.refresh(state, expected=400)
        assert d.login(previous=state)["binding"] != state["binding"]
    with pytest.raises(ValueError):
        entry.create_entry(Hub(d.root, d.key))


def test_server_rotation_races_and_revoke_during_authority_check(tmp_path):
    d = Domain(tmp_path)
    with d.http:
        state = d.login()
        barrier = threading.Barrier(2)

        def concurrent(*args):
            barrier.wait(timeout=5)
            return [d.scope]

        def rotate(_):
            try:
                return d.sessions.refresh("codex", state["refresh"], None)
            except Fault as exc:
                assert exc.code == "invalid_grant"
                return None

        d.sessions.authority = concurrent
        with ThreadPoolExecutor(2) as pool:
            winners = [r for r in pool.map(rotate, range(2)) if r]
        assert len(winners) == 1
        assert mcp(d.http, d.path, winners[0]["access_token"]).status_code == 401
        d.sessions.authority = lambda *a: [d.scope]
        state = d.login()

        def revoke(*args):
            d.hub.revoke(OWNER, state["binding"])
            return [d.scope]

        d.sessions.authority = revoke
        d.refresh(state, expected=400)
        assert mcp(d.http, d.path, state["access"]).status_code == 401


def test_relay_single_flight_and_errors(tmp_path, clock):
    key = "kb"
    action = "kb.search"
    d = Domain(tmp_path, key, endpoint(key, action))
    ep = services.Endpoint(
        key,
        "fixture",
        d.resource,
        {action: services.obj({})},
        delegation={"issuer": d.origin, "client_id": d.app, "subject": SUB},
    )
    relays = {(key, "fixture"): ep}
    platform = Domain(tmp_path, endpoints=relays)
    hub = platform.hub
    calls = []
    with d.http:
        credential = d.login(d.app)
        sid = services.connect(
            hub, relays, OWNER, key, "fixture", "fixture", [action], encode(credential)
        )

        def row():
            with hub.db() as db:
                return db.execute(
                    "SELECT * FROM services WHERE id=?", (sid,)
                ).fetchone()

        old = row()
        hub.relay = renewal.Relay(
            hub, {d.app: d.password}, transport_for({"kb": d}, calls)
        )

        async def wrong_source(ep, secret, action, args):
            # A valid token for the MCP URL cannot establish the wiki source.
            assert secret == credential["access"] and ep.url != ep.resource
            return {
                "provider": ep.provider,
                "action": action,
                "resource": ep.url,
                "result": {"status": "matched"},
            }

        with pytest.raises(Fault, match="unexpected_result"):
            asyncio.run(services.invoke(hub, old, ep, action, {}, wrong_source))
        assert not calls and row()["verified"] is None
        clock.set(600)
        with ThreadPoolExecutor(5) as pool:
            responses = list(pool.map(lambda _: hub.relay.access(old, ep), range(5)))
        assert len(set(responses)) == 1 and len(calls) == 1
        outcomes = []

        async def provider(ep, secret, action, args, **kwargs):
            outcomes.append(action)
            response = httpx.Response(
                status,
                headers={"OpenAlong-Auth": "expired-before-dispatch"},
                request=httpx.Request("POST", ep.url),
            )
            response.raise_for_status()

        status = 401
        with pytest.raises(Fault, match="access_expired"):
            asyncio.run(services.invoke(hub, old, ep, action, {}, provider))
        assert len(outcomes) == 2 and len(calls) == 2
        with pytest.raises(Fault, match="access_expired"):
            asyncio.run(
                services.invoke(
                    hub, old, ep, "kb.publish", {}, provider, task_id="task"
                )
            )
        assert len(outcomes) == 3 and len(calls) == 2
        for status, reason in [
            (403, "provider_forbidden"),
            (500, "provider_unavailable"),
        ]:
            with pytest.raises(Fault, match=reason):
                asyncio.run(services.invoke(hub, old, ep, action, {}, provider))
            assert row()["status"] == "active"
        clock.set(1200)
        d.sessions.authority = identity.RoleView("host=/unavailable", "sample")
        with pytest.raises(Fault, match="authorization_unavailable"):
            hub.relay.access(old, ep)
        assert row()["status"] == "active" and not hub.relay.state(row()).get("pending")
        services.service_status(hub, OWNER, sid, "disabled")
        with pytest.raises(Fault, match="operation_unavailable"):
            hub.relay.access(old, ep)
        assert row()["status"] == "disabled"


@pytest.mark.parametrize("algorithm", ["RS256", "ES384"])
def test_id_token_and_code_binding(monkeypatch, algorithm):
    monkeypatch.undo()
    if algorithm == "RS256":
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()))
    else:
        key = ec.generate_private_key(ec.SECP384R1())
        public = json.loads(jwt.algorithms.ECAlgorithm.to_jwk(key.public_key()))
        public.update(alg="ES384", use="sig")
    claims = {
        "iss": PLATFORM,
        "sub": SUB,
        "aud": "upstream",
        "iat": now(),
        "exp": now() + 60,
    }

    def upstream(request):
        if request.url.path.endswith("/jwks"):
            return httpx.Response(200, json={"keys": [{**public, "kid": "kid"}]})
        f = parse_qs(request.content.decode())
        assert f["code_verifier"] == [ctx[0]]
        token = jwt.encode(claims, key, algorithm=algorithm, headers={"kid": "kid"})
        return httpx.Response(200, json={"id_token": token})

    login = identity.Logto(
        PLATFORM,
        PLATFORM + "/jwks",
        "upstream",
        BASE,
        SUB,
        httpx.MockTransport(upstream),
    )
    url, ctx = login.start("state")
    assert parse_qs(urlsplit(url).query)["code_challenge"] == [
        identity.challenge(ctx[0])
    ]
    claims["nonce"] = ctx[1]
    login.verify("code", ctx)
    if algorithm == "ES384":
        with pytest.raises(identity.InvalidToken):
            login.keys.signing_key("kid")
        for bad in ({"crv": "P-256"}, {"alg": "ES256"}, {"kty": "RSA"}, {"use": "enc"}):
            previous = dict(public)
            public.update(bad)
            wrong = identity.Logto(
                PLATFORM,
                PLATFORM + "/jwks",
                "upstream",
                BASE,
                SUB,
                httpx.MockTransport(upstream),
            )
            with pytest.raises(Fault):
                wrong.verify("code", ctx)
            public.clear()
            public.update(previous)
    for name, value in [
        ("nonce", "wrong"),
        ("iss", PERSONAL),
        ("sub", "other"),
        ("aud", "other"),
        ("azp", "other"),
        ("exp", now() - 1),
    ]:
        before = dict(claims)
        claims[name] = value
        with pytest.raises(Fault):
            login.verify("code", ctx)
        claims.clear()
        claims.update(before)


def test_delayed_approval_checks_authority_and_never_extends_activity(tmp_path, clock):
    kind, action = "kb", "kb.capture"
    private = endpoint(kind, action)
    d = Domain(tmp_path, kind, private, scope=action)
    calls = []

    async def provider(ep, credential, name, args, **extra):
        calls.append(name)
        return {"status": "done"}

    with d.http:
        a = d.login()
        sid = services.connect(
            d.hub,
            private,
            OWNER,
            kind,
            "test",
            "fixture",
            [action],
            "fixture",
            audience=kind,
        )
        d.hub.grant(OWNER, a["binding"], "service", sid, [action])

        def queue(key):
            return d.use(a, action, {"arguments": {}, "idempotency_key": key})["task"]

        def approve(task):
            return asyncio.run(
                services.decide(d.hub, OWNER, private, task, True, provider)
            )

        one, two, three = queue("one"), queue("two"), queue("three")
        assert d.last(a) is None
        clock.set(900)
        assert approve(one) == "provider_receipt"
        assert calls == [action] and d.last(a) is None
        clock.set(1800)
        d.allowed = []
        with pytest.raises(Fault):
            approve(two)
        d.allowed = [action]
        clock.set(IDLE)
        with pytest.raises(Fault):
            approve(two)
        restored = d.login(previous=a)
        assert restored["binding"] == a["binding"]
        with pytest.raises(Fault):
            approve(three)
        assert calls == [action]


def test_client_exchange_and_local_binding(tmp_path, monkeypatch):
    d = Domain(tmp_path)
    with d.http:
        flow = d.flow()
        code = d.code(flow)["code"]
        original = httpx.Client

        def token(request):
            return d.http.post(
                request.url.path, headers=dict(request.headers), content=request.content
            )

        monkeypatch.setattr(
            renewal.httpx,
            "Client",
            lambda **kw: original(transport=httpx.MockTransport(token), **kw),
        )
        state = json.loads(
            flow.exchange({"iss": [BASE], "state": [flow.state], "code": [code]})[0]
        )
        assert d.use(state)["projects"] == []
        with pytest.raises(Fault, match="authorization_incomplete"):
            flow.exchange({"iss": [PERSONAL], "state": [flow.state], "code": [code]})
    profile = {
        "continuous": True,
        "client_id": "codex",
        "url": d.resource,
        "issuer": BASE,
        "scopes": [d.scope],
    }
    path = desktop.session_file(tmp_path, profile, "codex", "openalong")
    for name in ["antigravity", "grok-build"]:
        assert desktop.session_file(tmp_path, profile, name, "openalong") != path
    assert (
        desktop.session_file(tmp_path, {**profile, "scopes": []}, "codex", "openalong")
        == path
    )
    assert (
        desktop.session_file(
            tmp_path, {**profile, "continuous": False}, "codex", "openalong"
        )
        != path
    )
    assert not path.exists()


def test_audit_monotonic_and_idle_while_refreshing(tmp_path, clock):
    d = Domain(tmp_path)
    with d.http:
        a = d.login()
        host = d.sessions.authenticate(a["access"])
        clock.set(100)
        d.hub.audit(host, "project.list", "ok", "recent", used_at=now() - 1)
        d.hub.audit(host, "project.list", "ok", "late", used_at=now() - 25)
        assert d.last(a) == clock.initial + 99
        clock.set(IDLE + 98)

        def slow_check(*args):
            clock.set(IDLE + 99)
            return [d.scope]

        d.sessions.authority = slow_check
        d.refresh(a, expected=400)
        assert d.last(a) == clock.initial + 99


def desktop_worker(path, shared, barrier, queue):
    """Child process with a volatile, shared stand-in for macOS Keychain."""

    class SharedVault:
        def load(self):
            return shared["state"]

        def save(self, state):
            shared["state"] = state

    def send(request):
        if request.url.path == "/oauth/token":
            shared["rotations"] += 1
            time.sleep(0.05)
            return httpx.Response(
                200,
                json={
                    "access_token": "next",
                    "refresh_token": "rotated",
                    "expires_in": 600,
                    "resource": BASE + "/mcp/",
                    "scope": "platform.use",
                    "token_type": "Bearer",
                },
            )
        assert request.headers["Authorization"] == "Bearer next"
        return httpx.Response(
            200, json={"jsonrpc": "2.0", "id": 1, "result": {"projects": []}}
        )

    session = desktop.DesktopSession(
        {"issuer": BASE, "url": BASE + "/mcp/", "client_id": "codex"},
        path,
        SharedVault(),
    )
    with httpx.Client(transport=httpx.MockTransport(send)) as http:
        barrier.wait(30)
        queue.put(
            session.send(
                http,
                {
                    "jsonrpc": "2.0",
                    "method": "tools/call",
                    "params": {"name": "project_list"},
                    "id": 1,
                },
            )["result"]
        )


def test_five_separate_stdio_processes(tmp_path):
    import multiprocessing

    context = multiprocessing.get_context("spawn")
    with context.Manager() as manager:
        shared = manager.dict(
            rotations=0,
            state={
                "access": "expired",
                "refresh": "old",
                "scopes": ["platform.use"],
                "expires": 0,
            },
        )
        barrier = context.Barrier(5)
        results = context.Queue()
        lock = tmp_path / "desktop.lock"
        children = [
            context.Process(
                target=desktop_worker, args=(lock, shared, barrier, results)
            )
            for _ in range(5)
        ]
        try:
            for child in children:
                child.start()
            for child in children:
                child.join(45)
                assert child.exitcode == 0
            assert (
                shared["rotations"] == 1
                and [results.get(timeout=3) for _ in children] == [{"projects": []}] * 5
            )
            assert lock.read_bytes() == b""
        finally:
            for child in children:
                if child.is_alive():
                    child.terminate()
                    child.join()
