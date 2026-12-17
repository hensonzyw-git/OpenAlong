"""Test two login systems with deliberately identical user and client identifiers."""

import json
import os
import time
from contextlib import ExitStack

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from test_hub import OWNER, auth, rpc

from personal_open_platform.hub import entry, services
from personal_open_platform.hub.admin import create_admin
from personal_open_platform.hub.store import Hub
from personal_open_platform.hub.tokens import TokenVerifier

PERSONAL = "https://accounts.example.invalid/oidc"
PLATFORM = "https://platform.example.invalid/oidc"
SUB = "same-user-id"
CLIENT = "same-client-id"
CASES = {
    "kb": ("kb.search", "kb.wiki.read", "personal-knowledge"),
    "wardrobe": (
        "wardrobe.search_garments",
        "wardrobe.catalog.read",
        "personal-wardrobe",
    ),
    "finance": ("finance.query_expenses", "finance.expense.read", "personal-ledger"),
}


def endpoint(key, action):
    ep = services.Endpoint(
        key,
        "fixture",
        "https://service.example.invalid/mcp/",
        {action: services.obj({})},
    )
    return {(key, ep.resource): ep}


def mcp(client, path, token, method="tools/list", params=None):
    return client.post(
        path,
        headers={**auth(token), "Accept": "application/json, text/event-stream"},
        json={"id": 1, "jsonrpc": "2.0", "method": method, "params": params or {}},
    )


@pytest.fixture()
def sign(monkeypatch):
    keys = {
        iss: rsa.generate_private_key(public_exponent=65537, key_size=2048)
        for iss in (PERSONAL, PLATFORM)
    }

    def jwks(request):
        issuer = str(request.url).removesuffix("/jwks")
        key = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(keys[issuer].public_key()))
        return httpx.Response(
            200, json={"keys": [key | {"kid": "same-id", "use": "sig", "alg": "RS256"}]}
        )

    monkeypatch.setattr(
        entry,
        "TokenVerifier",
        lambda **kw: TokenVerifier(**kw, transport=httpx.MockTransport(jwks)),
    )

    def issue(iss, audience, scope, subject=SUB, client=CLIENT):
        now = int(time.time())
        return jwt.encode(
            {
                "iss": iss,
                "aud": audience,
                "sub": subject,
                "client_id": client,
                "scope": scope,
                "iat": now,
                "exp": now + 300,
            },
            keys[iss],
            algorithm="RS256",
            headers={"kid": "same-id", "typ": "at+jwt"},
        )

    return issue


def test_separate_issuers_and_independent_grants(tmp_path, sign):
    identities = {}
    with ExitStack() as stack:
        platform = Hub(tmp_path / "platform")
        platform.connect(OWNER, "host", oauth=(PLATFORM, SUB, CLIENT))
        root = "https://hub.example.invalid"
        app = entry.create_entry(
            platform, origin=root, issuer=PLATFORM, jwks=PLATFORM + "/jwks"
        )
        main = stack.enter_context(TestClient(app, base_url=root))
        platform_token = sign(PLATFORM, root + "/mcp/", "platform.use")
        assert (
            mcp(
                main, "/mcp/", sign(PERSONAL, root + "/mcp/", "platform.use")
            ).status_code
            == 401
        )
        for key, (action, scope, server) in CASES.items():
            db = Hub(tmp_path / key, os.urandom(32))
            endpoints = endpoint(key, action)
            ref = services.connect(
                db,
                endpoints,
                OWNER,
                key,
                key,
                "fixture",
                [action],
                "synthetic-" + key,
                audience=key,
            )
            host, _ = db.connect(
                OWNER, "host", oauth=(PERSONAL, SUB, CLIENT), audience=key
            )
            origin = f"https://{key}.example.invalid"
            path = f"/{key}/mcp/"

            async def provider(ep, secret, method, params):
                assert secret == "synthetic-" + ep.provider
                return {"action": method}

            app = entry.create_entry(
                db,
                endpoints,
                origin=origin,
                issuer=PERSONAL,
                jwks=PERSONAL + "/jwks",
                personal_service=key,
                personal_subject=SUB,
                client=provider,
            )
            client = stack.enter_context(TestClient(app, base_url=origin))
            token = sign(PERSONAL, origin + path, scope)
            assert mcp(main, path, platform_token).status_code == 404
            metadata = "/.well-known/oauth-protected-resource" + path
            assert main.get(metadata).status_code == 404
            meta = client.get(metadata, params={"resource": root + "/mcp/"}).json()
            assert meta["resource"] == origin + path
            assert meta["authorization_servers"] == [PERSONAL]
            assert meta["scopes_supported"] == [scope]
            version = mcp(
                client,
                path,
                token,
                "initialize",
                {
                    "protocolVersion": "2025-11-25",
                    "capabilities": {},
                    "clientInfo": {"name": "fixture", "version": "1"},
                },
            )
            assert version.json()["result"]["serverInfo"]["name"] == server
            assert mcp(client, "/mcp/", token).status_code == 404
            assert (
                client.post("/tools/recall_memory", headers=auth(token)).status_code
                == 404
            )
            assert mcp(client, path, token).json()["result"]["tools"] == []
            assert "error" in rpc(client, token, action, {}, path)
            db.grant(OWNER, host, "service", ref, [action])
            assert [
                t["name"] for t in mcp(client, path, token).json()["result"]["tools"]
            ] == [action]
            assert (
                mcp(client, path, sign(PLATFORM, origin + path, scope)).status_code
                == 401
            )
            assert (
                mcp(
                    client, path, sign(PERSONAL, origin + path, scope, "other")
                ).status_code
                == 403
            )
            assert "error" in rpc(
                client, sign(PERSONAL, origin + path, "platform.use"), action, {}, path
            )
            _, static = db.connect(OWNER, "other", audience=key)
            assert mcp(client, path, static).status_code == 401
            # Same service owner, different OAuth clients for direct and delegated access.
            proxy, _ = db.connect(
                OWNER, "OpenAlong", oauth=(PERSONAL, SUB, "relay"), audience=key
            )
            delegated = sign(PERSONAL, origin + path, scope, client="relay")
            assert "error" in rpc(client, delegated, action, {}, path)
            db.grant(OWNER, proxy, "service", ref, [action])
            identities[key] = (client, path, token, db, host, ref, proxy, delegated)

        for key, (
            client,
            path,
            token,
            db,
            host,
            ref,
            proxy,
            delegated,
        ) in identities.items():
            action = CASES[key][0]
            db.grant(OWNER, host, "service", ref, [])
            assert "error" in rpc(client, token, action, {}, path)
            assert (
                rpc(client, delegated, action, {}, path)["result"]["action"] == action
            )
            for other, (peer, url, original, *_) in identities.items():
                if other != key:
                    assert mcp(peer, url, token).status_code == 401
                    method = CASES[other][0]
                    assert (
                        rpc(peer, original, method, {}, url)["result"]["action"]
                        == method
                    )
            assert mcp(main, "/mcp/", platform_token).status_code == 200
            db.grant(OWNER, host, "service", ref, [action])
            db.revoke(OWNER, proxy)
            assert mcp(client, path, delegated).status_code == 403
            assert rpc(client, token, action, {}, path)["result"]["action"] == action
        for client, path, token, db, host, *_ in identities.values():
            db.revoke(OWNER, host)
            assert mcp(client, path, token).status_code == 403


def test_console_uses_only_the_configured_identity(tmp_path):
    hub = Hub(tmp_path, os.urandom(32))
    origin = "http://127.0.0.1:8021"
    password = "synthetic-console-only"
    app = create_admin(
        hub,
        OWNER,
        password,
        issuer=PERSONAL,
        personal_service="kb",
        personal_subject=SUB,
        endpoints=endpoint("kb", "kb.search"),
    )
    with TestClient(app, base_url=origin, headers={"Origin": origin}) as c:
        res = c.post("/", data={"op": "login", "login": password})
        assert "Personal Knowledge" in res.text and "个人记忆" not in res.text
        assert c.get("/?tab=memory").status_code == 404
        assert c.post("/", data={"op": "save"}).status_code == 403
        fields = {
            "op": "connect",
            "name": "fixture",
            "days": 1,
            "audience": "kb",
            "subject": "wrong",
        }
        assert c.post("/", data=fields).status_code == 400
        fields["client"] = CLIENT
        assert c.post("/", data=fields | {"audience": "hub"}).status_code == 403
        assert "已登记" in c.post("/", data=fields).text
        with hub.db() as db:
            assert tuple(
                db.execute(
                    "select issuer,subject,client,audience from hosts"
                ).fetchone()
            ) == (PERSONAL, SUB, CLIENT, "kb")


@pytest.mark.parametrize(
    "key,action",
    [
        ("kb", "kb.publish"),
        ("kb", "kb.read_source"),
        ("wardrobe", "wardrobe.search_garments"),
    ],
)
def test_service_profile_rejects_mismatched_config(tmp_path, key, action):
    with pytest.raises(ValueError, match="approved read"):
        entry.create_entry(
            Hub(tmp_path),
            endpoint(key, action),
            personal_service="kb",
            personal_subject=SUB,
            issuer=PERSONAL,
            jwks=PERSONAL + "/jwks",
        )


def test_three_synthetic_clients_after_move(tmp_path, sign):
    """Existing daily profile. Simulate clients, never access their home directories."""
    from personal_open_platform.hub import projects
    from personal_open_platform.hub.cli import backup

    source, target = tmp_path / "source", tmp_path / "target"
    target.mkdir()
    hub = Hub(source)
    pid = projects.create(hub, OWNER, "试验", "跨端接续", "隔离")
    origin = "https://hub.example.invalid"
    bindings = []
    for name in ("codex", "antigravity", "grok-build"):
        host, _ = hub.connect(OWNER, name, oauth=(PLATFORM, SUB, name))
        hub.grant(OWNER, host, "collection", "个人", ["read", "update", "auto"])
        if name != "grok-build":
            hub.grant(OWNER, host, "project", pid, ["read"])
        bindings.append(
            (
                host,
                sign(
                    PLATFORM, origin + "/mcp/", "platform.use memory.write", client=name
                ),
            )
        )
    (first, a), (_, b), (_, c) = bindings

    def server(db):
        return TestClient(
            entry.create_entry(
                db, origin=origin, daily=True, issuer=PLATFORM, jwks=PLATFORM + "/jwks"
            ),
            base_url=origin,
        )

    note = {"topic": "观鸟记录", "value": "按地点分组"}
    query = {"query": note["topic"]}
    with server(hub) as client:
        saved = rpc(client, a, "save_memory", note)
        assert rpc(client, b, "recall_memory", query)["matches"][0]["id"] == saved["id"]
        edit = {**note, "memory_id": saved["id"], "version": 1, "value": "按季节分组"}
        assert rpc(client, b, "save_memory", edit)["version"] == 2
        assert rpc(client, c, "project_list", {})["projects"] == []
        assert rpc(client, a, "project_list", {})["projects"][0]["id"] == pid
        hub.revoke(OWNER, first)
        backup(source, target / "hub.sqlite3")
    with server(Hub(target)) as client:
        assert mcp(client, "/mcp/", a).status_code == 403
        assert rpc(client, b, "project_list", {})["projects"][0]["id"] == pid
        assert rpc(client, c, "project_list", {})["projects"] == []
        assert (
            rpc(client, c, "recall_memory", query)["matches"][0]["value"]
            == edit["value"]
        )


@pytest.mark.parametrize("key", CASES)
def test_move_preserves_independent_grants_and_credentials(tmp_path, sign, key):
    """Restore both sides, including the encrypted, separately revocable delegation."""
    from personal_open_platform.hub.cli import backup
    from personal_open_platform.hub.store import Fault

    action, scope, _ = CASES[key]
    secrets = {k: os.urandom(32) for k in ["platform", key]}
    root = "https://hub.example.invalid"
    origin = f"https://{key}.example.invalid"
    path = f"/{key}/mcp/"
    delegate = sign(PERSONAL, origin + path, scope, client="delegated")
    direct = sign(PERSONAL, origin + path, scope)
    access = sign(PLATFORM, root + "/mcp/", "platform.use")
    private = Hub(tmp_path / key, secrets[key])
    platform = Hub(tmp_path / "platform", secrets["platform"])
    backend = endpoint(key, action)
    relay = {
        (key, "fixture"): services.Endpoint(
            key, "fixture", origin + path, {action: services.obj({})}
        )
    }
    source = services.connect(
        private,
        backend,
        OWNER,
        key,
        key,
        "fixture",
        [action],
        "synthetic-private",
        audience=key,
    )
    private_hosts = {}
    for name in (CLIENT, "delegated"):
        h, _ = private.connect(OWNER, name, oauth=(PERSONAL, SUB, name), audience=key)
        private_hosts[name] = h
        private.grant(OWNER, h, "service", source, [action])
    h, _ = platform.connect(OWNER, "desktop", oauth=(PLATFORM, SUB, CLIENT))
    linked = services.connect(
        platform, relay, OWNER, key, key, "fixture", [action], delegate
    )
    platform.grant(OWNER, h, "service", linked, [action])

    for name in ("platform", key):
        dest = tmp_path / "restored" / name
        dest.mkdir(parents=True)
        backup(tmp_path / name, dest / "hub.sqlite3")
        assert delegate.encode() not in (dest / "hub.sqlite3").read_bytes()
    restored = Hub(tmp_path / "restored" / key, secrets[key])
    moved = Hub(tmp_path / "restored" / "platform", secrets["platform"])
    with moved.db() as db:
        row = db.execute(
            "SELECT credential FROM services WHERE id=?", (linked,)
        ).fetchone()
        with pytest.raises(Fault, match="key_mismatch"):
            restored.open_secret(OWNER, linked, row[0])

    async def business(ep, credential, method, params):
        assert credential == "synthetic-private" and method == action
        return {"proof": key}

    private_app = entry.create_entry(
        restored,
        backend,
        origin=origin,
        issuer=PERSONAL,
        jwks=PERSONAL + "/jwks",
        personal_service=key,
        personal_subject=SUB,
        client=business,
    )
    with TestClient(private_app, base_url=origin) as provider:

        async def forward(ep, credential, method, params):
            assert credential == delegate and ep.url == origin + path
            result = rpc(provider, credential, method, params, path)
            if result.get("error"):
                raise Fault("delegation_refused")
            return result["result"]

        gateway = entry.create_entry(
            moved,
            relay,
            client=forward,
            daily=True,
            origin=root,
            issuer=PLATFORM,
            jwks=PLATFORM + "/jwks",
        )
        with TestClient(gateway, base_url=root) as client:
            op = rpc(client, access, "search_services", {})["operations"][0][
                "action_id"
            ]

            def read():
                return rpc(
                    client,
                    access,
                    "execute_read_tool",
                    {"action_id": op, "arguments": {}},
                )

            assert read()["result"] == {"proof": key}
            moved.grant(OWNER, h, "service", linked, [])
            assert "error" in read()
            assert rpc(provider, direct, action, {}, path)["result"] == {"proof": key}
            moved.grant(OWNER, h, "service", linked, [action])
            assert read()["result"] == {"proof": key}
            restored.grant(OWNER, private_hosts["delegated"], "service", source, [])
            assert "error" in read()
            assert rpc(provider, direct, action, {}, path)["result"] == {"proof": key}
