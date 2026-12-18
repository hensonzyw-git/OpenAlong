"""End-to-end ASGI tests. Synthetic Logto and third-party endpoints only."""

import hmac
import json
import re
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi.testclient import TestClient
from test_continuous import CALLBACK, OWNER, SUB, Domain, mcp, rpc

from personal_open_platform.hub import accounts as a
from personal_open_platform.hub import (
    identity,
    outbound,
    remote_mcp,
    services,
    web_signin,
    website,
)
from personal_open_platform.hub.store import Fault, digest, now

ROOT = "https://site.invalid"
URL = "https://books.invalid/mcp"
ISS = "https://login.books.invalid"
HEAD = {"Origin": ROOT}
READ = ["execute_read_tool", "search_services"]


def extract(page, name):
    match = re.search(f'name="{name}" value="([^"]+)"', page.text)
    assert match, page.text[:900]
    return match[1]


def query(response):
    assert response.status_code == 303, response.text
    return {
        k: v[0]
        for k, v in parse_qs(urlsplit(response.headers["location"]).query).items()
    }


class Browser:
    def __init__(self, d):
        self.d = d
        self.http = TestClient(d.site, base_url=ROOT, follow_redirects=False)

    def start(self, invite=None, subject=SUB, mode=None, password="synthetic-pass"):
        home = self.http.get("/")
        assert (
            home.status_code == 200
            and 'data-entry="register"' in home.text
            and "用户管理" not in home.text
        )
        form = {
            "challenge": extract(home, "challenge"),
            "username": "owner" if subject == SUB else subject,
            "password": password,
            "mode": mode or ("register" if invite else "login"),
        }
        if invite:
            form["invite"] = invite
        return self.http.post("/login", data=form, headers=HEAD)

    def login(self, subject, invite=None):
        done = self.start(invite, subject)
        assert done.status_code == 204, done.text
        self.csrf = extract(self.http.get("/console"), "csrf")
        self.token = self.http.cookies[website.COOKIE]
        with self.d.hub.db() as db:
            self.owner = a.session(db, self.token)["owner"]
        return self

    def post(self, op, **data):
        return self.http.post(
            "/actions", data={"csrf": self.csrf, "op": op, **data}, headers=HEAD
        )

    def once(self, op, **data):
        page = self.post(op, **data)
        assert page.status_code == 200, page.text
        return re.search(r'class="secret">([^<]+)', page.text)[1]

    def invite(self):
        return self.once("invite", tab="admin", days="7")

    def key(self, name="mac"):
        token = self.once("create", tab="agents", name=name)
        with self.d.hub.db() as db:
            hid = db.execute(
                "SELECT host FROM sessions WHERE proof=?", (digest(token),)
            ).fetchone()[0]
        return hid, token

    def signature(self, hid):
        with self.d.hub.db() as db:
            return a.signature(db, hid)

    def change(self, hid, **data):
        preview = self.post(
            "grant" if "kind" in data else "configure",
            tab="agents",
            host=hid,
            signature=self.signature(hid),
            **data,
        )
        assert preview.status_code == 200, preview.text
        assert self.post("apply", key=extract(preview, "key")).status_code == 303
        return preview

    def link(self, method="bearer", **details):
        return self.post(
            "remote",
            tab="services",
            url=URL,
            label="书架",
            alias="读书会",
            allowed="yes",
            method=method,
            **details,
        )

    def review(self, sid, tool="books", checks=True):
        with self.d.hub.db() as db:
            version = remote_mcp.get(db, self.owner, sid)["version"]
        r = self.post(
            "review",
            target=sid,
            version=str(version),
            tool=tool,
            checks=["read", "safe", "free", "range"] if checks else [],
        )
        return r

    def assign(self, hid, sid, rights):
        with self.d.hub.db() as db:
            version = remote_mcp.get(db, self.owner, sid)["version"]
        return self.change(
            hid, kind="service", target=sid, version=str(version), rights=rights
        )


class Provider:
    def __init__(self):
        self.calls = []
        self.changed = False
        self.cimd = True
        self.status = 200
        self.tokens = []
        self.dcr = 0

    def __call__(self, method, url, *, headers=None, data=None, form=None):
        self.calls.append((method, url, headers, data))
        if url == URL + "/invalid":
            return 502, {}, {}
        if url == "https://books.invalid/.well-known/oauth-protected-resource/mcp":
            return (
                200,
                {},
                {
                    "resource": URL,
                    "authorization_servers": [ISS],
                    "scopes_supported": ["read_a", "write"],
                },
            )
        if url == ISS + "/.well-known/oauth-authorization-server":
            return (
                200,
                {},
                {
                    "issuer": ISS,
                    "authorization_endpoint": ISS + "/login",
                    "token_endpoint": ISS + "/token",
                    "registration_endpoint": ISS + "/register",
                    "client_id_metadata_document_supported": self.cimd,
                    "code_challenge_methods_supported": ["S256"],
                    "authorization_response_iss_parameter_supported": True,
                    "scopes_supported": ["read_b", "admin"],
                },
            )
        if url == ISS + "/register":
            self.dcr += 1
            assert data["token_endpoint_auth_method"] == "none"
            return 201, {}, {"client_id": "registered"}
        if url == ISS + "/token":
            self.tokens.append(form)
            return (
                200,
                {},
                {
                    "token_type": "bearer",
                    "access_token": "from-service-only",
                    "refresh_token": "isolated-refresh",
                    "expires_in": 300,
                },
            )
        assert url == URL
        if "Authorization" not in headers and "X-API-Key" not in headers:
            return 401, {"www-authenticate": 'Bearer scope="read_a"'}, {}
        assert (
            headers.get(
                "X-API-Key",
                headers.get("Authorization").removeprefix("Bearer ")
                if headers.get("Authorization")
                else "",
            )
            == "from-service-only"
        )
        if self.status != 200:
            return self.status, {}, {}
        if data["method"] == "initialize":
            out = {"protocolVersion": "2025-11-25"}
        elif data["method"] == "notifications/initialized":
            return 202, {}, {}
        elif data["method"] == "tools/list":
            out = {
                "tools": [
                    {
                        "name": name,
                        "description": "new"
                        if self.changed and name == "books"
                        else "lookup",
                        "inputSchema": {
                            "type": "object",
                            "properties": {"q": {"type": "string"}},
                            "additionalProperties": False,
                        },
                        "annotations": {"readOnlyHint": True},
                    }
                    for name in ("books", "loans", "delete_book")
                ]
            }
        else:
            assert data["method"] == "tools/call"
            out = {"content": [{"type": "text", "text": "合成结果"}]}
        return 200, {}, {"jsonrpc": "2.0", "id": data["id"], "result": out}


def install_test_login(monkeypatch):
    def authenticate(identity, username, password, register, recheck):
        if register:
            recheck()
        if password != "synthetic-pass":
            raise Fault("invalid_login", 401)
        return SUB if username == "owner" else username

    monkeypatch.setattr(web_signin, "authenticate", authenticate)
    monkeypatch.setattr(
        identity.Logto, "verify", lambda self, code, ctx, *, any_member: code
    )


@pytest.fixture
def domain(tmp_path, monkeypatch):
    """v0.4 compatibility for accounts that have not opted into migration."""
    monkeypatch.setattr(a.account_policy, "initialize", lambda db, owner: None)
    yield from web_domain(tmp_path, monkeypatch)


def web_domain(tmp_path, monkeypatch):
    install_test_login(monkeypatch)
    action = "finance.log_expense"
    ep = services.Endpoint(
        "finance",
        "synthetic",
        "https://ledger.invalid/finance/mcp/",
        {action: services.obj({"amount": {"type": "integer"}}, ["amount"])},
        fees="合成测试不收费",
        delegation={
            "issuer": "https://ledger.invalid",
            "client_id": "sample",
            "subject": "other",
        },
    )
    d = Domain(tmp_path, endpoints={("finance", "synthetic"): ep})
    d.config["web"] = {"origin": ROOT, "login_client": "root", "port": 18889}
    d.allowed.extend(["memory.write", "project.append", "service.request"])
    d.restart()
    d.wire = Provider()
    d.site = website.create_site(
        d.hub, d.endpoints, d.config, d.issuer, d.issuer + "/jwks", wire=d.wire
    )
    d.admin = Browser(d).login(SUB)
    with d.http:
        yield d


def listed(d, key):
    r = mcp(d.http, d.path, key)
    assert r.status_code == 200, r.text
    return {t["name"] for t in r.json()["result"]["tools"]}


def test_signup_and_disable(domain):
    d = domain
    root = d.admin
    assert root.owner == OWNER
    assert 'href="/console"' in root.http.get("/").text
    assert (
        root.http.get("/console", headers={"Host": "other.invalid"}).status_code == 400
    )
    assert root.post("disable", target=OWNER, confirm="yes").status_code == 409
    invite = root.invite()
    assert invite not in root.http.get("/console/admin").text
    member = Browser(d).login("sample", invite)
    assert Browser(d).start(invite).status_code == 409
    assert member.http.get("/console/admin").status_code == 403
    assert member.post("invite", days=7).status_code == 403
    assert member.post("create", csrf=root.csrf, name="x").status_code == 403
    hid, key = member.key()
    assert listed(d, key) == set()
    assert key not in member.http.get("/console/agents").text
    assert root.post("revoke", target=hid, confirm="yes").status_code == 403
    assert root.post("disable", target=member.owner, confirm="1").status_code == 303
    assert 'data-entry="login"' in member.http.get("/").text
    assert member.http.get("/console").status_code == 401
    assert mcp(d.http, d.path, key).status_code == 401
    assert root.post("enable", target=member.owner, confirm="1").status_code == 303
    assert mcp(d.http, d.path, key).status_code == 401
    assert member.http.get("/console").status_code == 401
    assert not listed(d, member.login("sample").key()[1])


def test_race_revoke_logout(domain, monkeypatch):
    d = domain
    code = d.admin.invite()

    def consume(sub):
        try:
            a.login(d.hub, d.issuer, sub, digest(code))
            return True
        except Fault:
            return False

    with ThreadPoolExecutor(2) as pool:
        assert sum(pool.map(consume, ["one", "two"])) == 1
    inv = d.admin.invite()
    person = Browser(d)
    with d.hub.db() as db:
        target = a.valid_invite(db, digest(inv))["id"]

    def revoke_during_auth(*args):
        assert d.admin.post("cancel_invite", target=target).status_code == 303
        return "three"

    monkeypatch.setattr(web_signin, "authenticate", revoke_during_auth)
    assert person.start(inv, "three").status_code == 409
    assert person.http.get("/console").status_code == 401
    assert d.admin.post("logout").status_code == 303
    assert d.admin.post("invite", days=7).status_code == 401


def test_agent_workflow(domain):
    d = domain
    user = Browser(d).login("alice", d.admin.invite())
    other = Browser(d).login("bob", d.admin.invite())
    hid, key = user.key()
    names = [
        "project.create",
        "project.list",
        "project.append",
        "save_memory",
        "recall_memory",
    ]
    user.change(hid, tools=names, preset=["project.list", "project.append"])
    assert listed(d, key) == {"project_create"}
    task = {"title": "合成项目", "idempotency_key": "work"}
    pid = rpc(d.http, key, "project_create", task)["project_id"]
    assert rpc(d.http, key, "project_create", task)["project_id"] == pid
    assert rpc(d.http, key, "project_list", {})["projects"][0]["id"] == pid
    payload = {
        "project_id": pid,
        "idempotency_key": "first",
        "mode": "requested",
        "kind": "observation",
        "text": "合成记录",
    }
    legacy = {k: v for k, v in payload.items() if k != "mode"}
    assert "error" in rpc(d.http, key, "project_append", legacy)
    assert rpc(d.http, key, "project_list", {})["projects"][0]["id"] == pid
    assert rpc(d.http, key, "project_append", payload)["status"] == "recorded"
    assert "合成记录" in user.http.get("/console/projects").text
    assert "合成记录" not in other.http.get("/console/projects").text
    user.change(hid, kind="collection", target="个人", rights=["read", "update"])
    result = rpc(d.http, key, "save_memory", {"topic": "语言", "value": "偏好中文"})
    assert result["status"] == "pending_confirmation"
    assert other.post("note", target=result["task"], answer="yes").status_code == 403
    assert not rpc(d.http, key, "recall_memory", {"query": "语言"})["matches"]
    assert user.post("note", target=result["task"], answer="yes").status_code == 303
    assert (
        rpc(d.http, key, "recall_memory", {"query": "语言"})["matches"][0]["value"]
        == "偏好中文"
    )
    for tab in ("agents", "memory", "services", "projects", "home"):
        page = user.http.get("/console/" + tab)
        assert page.status_code == 200 and page.headers["cache-control"] == "no-store"
    rotated = user.once(
        "rotate", target=hid, signature=user.signature(hid), confirm="1"
    )
    assert mcp(d.http, d.path, key).status_code == 401
    assert "project_list" in listed(d, rotated)


def agent(d, subject, choices, *, upgrade=None, choice="allow", client="codex"):
    flow = d.flow(client)
    first = query(d.http.get(flow.url()))
    page = d.http.get(
        "/oauth/oidc-callback", params={"state": first["state"], "code": subject}
    )
    assert page.status_code == 200, page.text
    csrf = re.search('name="csrf" type="hidden" value="([^"]+)"', page.text)[1]
    fields = {f"cap_{k}": "yes" for k in choices}
    if upgrade:
        fields["upgrade"] = upgrade
    result = d.http.post(
        "/oauth/consent",
        headers={"Origin": d.origin},
        data={"csrf": csrf, "choice": choice, **fields},
    )
    if result.status_code != 303:
        return result
    response = query(result)
    if choice == "deny":
        return response["error"]
    return lambda: flow.client.post(
        d.http,
        "token",
        {
            "grant_type": "authorization_code",
            "code": response["code"],
            "redirect_uri": CALLBACK,
            "code_verifier": flow.verifier,
        },
    )


def operation(d, key, tool="books"):
    found = rpc(d.http, key, "search_services", {})
    return next(i["action_id"] for i in found["operations"] if i["action"] == tool)


def book(d, key, action):
    return rpc(
        d.http,
        key,
        "execute_read_tool",
        {"action_id": action, "arguments": {"q": "fiction"}},
    )


@pytest.mark.parametrize("method", ["bearer", "api_key"])
def test_two_hosts_upgrade_and_revocation(domain, method):
    d = domain
    user = Browser(d).login("alice", d.admin.invite())
    a_id, key = user.key()
    ticket = agent(d, "alice", ["memory"])().json()
    b_id, old = ticket["binding"], ticket["access_token"]
    user.change(a_id, tools=READ)
    user.change(b_id, tools=READ + ["recall_memory"])
    user.change(b_id, kind="collection", target="个人", rights=["read"])
    sid = (
        user.link(method, credential="from-service-only")
        .headers["location"]
        .split("#s-")[1]
    )
    page = user.http.get("/console/services")
    assert "from-service-only" not in page.text and "delete_book" in page.text
    assert user.review(sid, "delete_book").status_code == 400
    assert user.review(sid).status_code == 303
    assert not listed(d, key)
    user.assign(a_id, sid, ["books"])
    assert not any(c[3] and c[3].get("method") == "tools/call" for c in d.wire.calls)
    op = operation(d, key)
    assert book(d, key, op)["result"]["external_data"] == ["合成结果"]
    preview = user.assign(b_id, sid, ["books"])
    assert "待客户端补授权" in preview.text
    assert listed(d, old) == {"recall_memory"}
    assert (
        agent(d, "alice", ["memory", "query"], upgrade=b_id, choice="deny")
        == "access_denied"
    )
    assert agent(d, SUB, ["memory", "query"], upgrade=b_id).status_code == 403
    assert (
        agent(
            d, "alice", ["memory", "query"], client="antigravity", upgrade=b_id
        ).status_code
        == 403
    )
    submit = agent(d, "alice", ["memory", "query"], upgrade=b_id)
    assert listed(d, old) == {"recall_memory"}
    new = submit().json()
    assert new["binding"] == b_id
    assert mcp(d.http, d.path, old).status_code == 401
    b_token = new["access_token"]
    assert set(READ + ["recall_memory"]) == listed(d, b_token)
    assert book(d, b_token, op)["error"] == "operation_unavailable"
    b_op = operation(d, b_token)
    assert book(d, b_token, b_op)["result"]["status"] == "ok"
    user.assign(a_id, sid, [])
    assert not listed(d, key)
    assert book(d, b_token, b_op)["result"]["status"] == "ok"
    assert user.post("status", target=sid, state="disabled").status_code == 303
    assert listed(d, b_token) == {"recall_memory"}
    assert user.post("status", target=sid, state="active").status_code == 303
    assert not listed(d, key)
    assert book(d, b_token, b_op)["result"]["status"] == "ok"
    assert user.review(sid, "loans").status_code == 303
    user.assign(b_id, sid, ["books", "loans"])
    loan = operation(d, b_token, "loans")
    d.wire.changed = True
    assert book(d, b_token, b_op)["error"] == "operation_unavailable"
    assert book(d, b_token, loan)["result"]["status"] == "ok"
    assert (
        user.post("status", target=sid, state="removed", confirm="yes").status_code
        == 303
    )
    with d.hub.db() as db:
        assert (
            db.execute("SELECT credential FROM services WHERE id=?", (sid,)).fetchone()[
                0
            ]
            is None
        )


def request_authorization(user, scopes, **params):
    page = user.link("oauth", **params)
    assert (
        page.status_code == 200
        and "read_a" in page.text
        and "read_b" in page.text
        and 'name="scope" value="write"' not in page.text
    )
    result = user.post(
        "authorize", tab="services", key=extract(page, "key"), scope=scopes, agree="1"
    )
    return query(result)


@pytest.mark.parametrize("cimd", [True, False])
def test_remote_consent_renew_replacement(domain, cimd):
    d = domain
    d.wire.cimd = cimd
    user = Browser(d).login("reader", d.admin.invite())
    hid, key = user.key()
    user.change(hid, tools=READ)

    def begin(scopes, **details):
        p = request_authorization(user, scopes, **details)
        assert p["resource"] == URL and p["scope"] == " ".join(scopes)
        assert p["client_id"] == (ROOT + "/oauth/client.json" if cimd else "registered")
        assert p["code_challenge_method"] == "S256"
        return {"iss": ISS, "state": p["state"], "code": "temporary-code"}

    def callback(params):
        return user.http.get("/oauth/service", params=params)

    bad = begin(["read_a"])
    assert callback({**bad, "iss": "https://different.invalid"}).status_code == 400
    assert not d.wire.tokens
    state = begin(["read_a"])
    assert d.admin.http.get("/oauth/service", params=state).status_code == 401
    assert not d.wire.tokens
    state = begin(["read_a"])
    result = callback(state)
    sid = result.headers["location"].split("#s-")[1]
    assert callback(state).status_code == 400
    assert d.wire.tokens[-1]["resource"] == URL
    assert d.wire.tokens[-1]["redirect_uri"] == ROOT + "/oauth/service"
    assert user.review(sid).status_code == 303
    user.assign(hid, sid, ["books"])
    op = operation(d, key)
    with d.hub.db(True) as db:
        row = remote_mcp.get(db, user.owner, sid)
        auth = json.loads(d.hub.open_secret(user.owner, sid, row["credential"]))
        auth["expires"] = now()
        db.execute(
            "UPDATE services SET credential=? WHERE id=?",
            (d.hub.seal(user.owner, sid, json.dumps(auth)), sid),
        )
    assert book(d, key, op)["result"]["status"] == "ok"
    assert d.wire.tokens[-1]["grant_type"] == "refresh_token"
    change = {"old": sid, "version": str(row["version"])}
    cancelled = begin(["read_a", "read_b"], **change)
    assert callback({**cancelled, "error": "access_denied"}).status_code == 400
    assert book(d, key, op)["result"]["status"] == "ok"
    new = (
        callback(begin(["read_a", "read_b"], **change))
        .headers["location"]
        .split("#s-")[1]
    )
    assert new != sid and not listed(d, key)
    assert user.review(new).status_code == 303
    user.assign(hid, new, ["books"])
    assert book(d, key, op)["error"] == "operation_unavailable"
    latest = operation(d, key)
    d.wire.status = 503
    assert book(d, key, latest)["error"] == "upstream_unavailable"
    assert operation(d, key) == latest
    d.wire.status = 401
    assert book(d, key, latest)["error"] == "needs_reauth"
    assert not listed(d, key)
    assert "需重新连接" in user.http.get("/console/services").text


def test_egress():
    for url in (
        "http://foo",
        "https://foo?x=1",
        "https://user@foo",
        "https://foo:8080",
        "https://foo#fragment",
    ):
        with pytest.raises(Fault):
            outbound.destination(url)
    for addr in (
        "127.0.0.1",
        "192.168.1.2",
        "::1",
        "::ffff:10.0.0.1",
        "169.254.169.254",
        "224.0.0.1",
    ):
        with pytest.raises(Fault):
            outbound.public_address(addr)


def test_expiry_and_legacy(domain):
    d = domain
    user = d.admin
    hid, key = user.key()
    user.change(hid, tools=["project.create"])
    with d.hub.db(True) as db:
        db.execute("UPDATE hosts SET expires=? WHERE id=?", (now(), hid))
    assert mcp(d.http, d.path, key).status_code == 401
    assert "闲置到期" in user.http.get("/console/agents").text
    fresh = user.once(
        "recover", target=hid, signature=user.signature(hid), confirm="yes"
    )
    assert listed(d, fresh) == {"project_create"}
    assert user.post("revoke", target=hid, confirm="1").status_code == 303
    assert mcp(d.http, d.path, fresh).status_code == 401
    assert (
        user.post(
            "recover", target=hid, signature=user.signature(hid), confirm="yes"
        ).status_code
        == 409
    )


def test_upgrade_from_single_account(tmp_path, monkeypatch):
    monkeypatch.setattr(web_signin, "authenticate", lambda *args: SUB)
    d = Domain(tmp_path)
    d.config["muse_tools"] = True
    d.allowed.append("memory.write")
    d.restart()
    monkeypatch.setattr(identity.Logto, "verify", lambda *args, **kw: SUB)
    with d.http:
        h, muse = d.sessions.issue_muse_key()
        d.hub.grant(OWNER, h, "collection", "个人", ["read"])
        ticket = d.login()
    d.config["web"] = {"origin": ROOT, "login_client": "root", "port": 18889}
    d.restart()
    d.site = website.create_site(d.hub, {}, d.config, d.issuer, d.issuer + "/jwks")
    with d.http:
        user = Browser(d).login(SUB)
        page = user.http.get("/console/agents").text
        assert "Muse 专用密钥" in page and h in page and ticket["binding"] in page
        assert "project_create" not in listed(d, ticket["access"])
        assert user.post("revoke", target=h, confirm="1").status_code == 303
        with pytest.raises(Fault):
            d.sessions.authenticate_muse(muse)
        assert listed(d, ticket["access"])


def test_stale_consent_and_key_isolation(domain):
    d = domain
    user = Browser(d).login("user", d.admin.invite())
    old = agent(d, "user", ["memory"])().json()
    hid = old["binding"]
    user.change(hid, tools=READ + ["recall_memory"])
    submit = agent(d, "user", ["query", "memory"], upgrade=hid)
    user.change(hid, tools=["recall_memory"])
    assert submit().status_code in (400, 409)
    assert not listed(d, old["access_token"])
    assert user.link(credential=old["access_token"]).status_code == 400
    assert user.link(credential=old["refresh_token"]).status_code == 400
    assert user.link(credential=user.key()[1]).status_code == 400
    assert not d.wire.calls
    state = request_authorization(user, ["read_a"])
    assert d.admin.post("disable", target=user.owner, confirm="1").status_code == 303
    assert (
        user.http.get(
            "/oauth/service",
            params={"state": state["state"], "iss": ISS, "code": "late"},
        ).status_code
        == 401
    )
    assert not d.wire.tokens
    assert mcp(d.http, d.path, old["access_token"]).status_code == 401
    with pytest.raises(Fault):
        d.sessions.refresh("codex", old["refresh_token"], None)


def test_empty_result_and_pagination(domain):
    import io

    messages = b': ping\n\ndata: {"id":3}\n\ndata: {"id":7,"result":{}}\n\n'
    assert outbound.event_result(io.BytesIO(messages), 7) == {"id": 7, "result": {}}
    d = domain

    def wire(*args, **kwargs):
        status, h, reply = d.wire(*args, **kwargs)
        data = kwargs.get("data", {})
        if data.get("method") == "tools/list":
            items = reply["result"]["tools"]
            if data["params"].get("cursor") == "second":
                reply["result"] = {"tools": items[1:]}
            else:
                reply["result"] = {"tools": items[:1], "nextCursor": "second"}
        if data.get("method") == "tools/call":
            reply["result"] = {"content": []}
        return status, h, reply

    d.hub.remote.wire = wire
    user = d.admin
    hid, key = user.key()
    sid = user.link(credential="from-service-only").headers["location"].split("#s-")[1]
    assert (
        user.post(
            "review", target=sid, version="1", tool="loans", checks=["read", "free"]
        ).status_code
        == 400
    )
    assert user.review(sid, "loans").status_code == 303
    user.change(hid, tools=READ)
    user.assign(hid, sid, ["loans"])
    op = operation(d, key, "loans")
    with d.hub.db() as db:
        assert (
            db.execute(
                "SELECT last_used FROM sessions WHERE host=?", (hid,)
            ).fetchone()[0]
            is None
        )
    assert book(d, key, op)["result"]["status"] == "empty"
    assert "执行查询" in user.http.get("/console/agents").text
    assert user.review(sid, "loans", False).status_code == 303
    assert not listed(d, key)
    assert user.review(sid, "loans").status_code == 303
    assert not listed(d, key)
    user.assign(hid, sid, ["loans"])
    assert book(d, key, op)["error"] == "operation_unavailable"


def test_reduced_oauth_scope(domain):
    d = domain

    def wire(*args, **kwargs):
        status, h, reply = d.wire(*args, **kwargs)
        if kwargs.get("form", {}).get("grant_type") == "refresh_token":
            reply["scope"] = "read_a"
        if kwargs.get("form", {}).get("grant_type") == "authorization_code":
            reply["expires_in"] = 1
        if kwargs.get("data", {}).get("method") == "tools/list":
            for t in reply["result"]["tools"]:
                t["requiredScopes"] = ["read_a" if t["name"] == "books" else "read_b"]
        return status, h, reply

    d.hub.remote.wire = wire
    user = d.admin
    hid, key = user.key()
    state = request_authorization(user, ["read_a", "read_b"])
    sid = (
        user.http.get(
            "/oauth/service", params={"state": state["state"], "iss": ISS, "code": "ok"}
        )
        .headers["location"]
        .split("#s-")[1]
    )
    assert user.review(sid).status_code == 303
    assert user.review(sid, "loans").status_code == 303
    user.change(hid, tools=READ)
    user.assign(hid, sid, ["loans", "books"])
    loans = operation(d, key, "loans")
    assert book(d, key, operation(d, key))["result"]["status"] == "ok"
    assert book(d, key, loans)["error"] == "operation_unavailable"
    page = user.http.get("/console/services").text
    assert "缺少服务方权限" in page and "服务方已缩权" in page


def test_stale_preview_and_memory(domain):
    d = domain
    u = d.admin
    hid, key = u.key()
    u.change(hid, tools=["save_memory", "recall_memory"])
    u.change(hid, kind="collection", target="个人", rights=["read", "update"])
    r = rpc(d.http, key, "save_memory", {"topic": "饮品", "value": "茶"})
    old = u.post(
        "configure",
        host=hid,
        tab="agents",
        tools=["recall_memory", "save_memory"],
        signature=u.signature(hid),
    )
    u.change(hid, kind="collection", target="个人", rights=["read"])
    assert u.post("apply", key=extract(old, "key")).status_code == 409
    u.change(hid, kind="collection", target="个人", rights=["read", "update", "auto"])
    assert u.post("note", target=r["task"], answer="yes").status_code == 403
    assert (
        rpc(d.http, key, "save_memory", {"topic": "饮品", "value": "咖啡"})["status"]
        == "saved"
    )
    assert u.http.get("/").headers["referrer-policy"] == "strict-origin"


def test_risky_tools():
    base = {
        "name": "lookup",
        "description": "public data",
        "inputSchema": {"type": "object"},
    }
    for hint in [
        {"readOnlyHint": False},
        {"destructiveHint": True},
        {"cost": 2},
        {"paid": True},
    ]:
        assert remote_mcp.inspect_tool({**base, "annotations": hint})["reason"]
    assert remote_mcp.inspect_tool(
        {
            **base,
            "inputSchema": {"type": "object", "$ref": "https://untrusted.invalid/"},
        }
    )["reason"]


def test_only_owner_can_confirm_existing_service(domain, monkeypatch):
    d = domain
    user = d.admin
    other = Browser(d).login("reader", d.admin.invite())
    action = "finance.log_expense"
    sid = services.connect(
        d.hub,
        d.endpoints,
        user.owner,
        "finance",
        "测试账本",
        "synthetic",
        [action],
        "synthetic-credential",
    )
    hid, key = user.key()
    user.change(hid, tools=["search_services", "request_service_write", "service_task"])
    user.change(hid, kind="service", target=sid, rights=[action])
    args = {
        "action_id": operation(d, key, action),
        "arguments": {"amount": 5},
        "idempotency_key": "same",
    }
    task = rpc(d.http, key, "request_service_write", args)["task"]
    assert "合成测试不收费" in user.http.get("/console/services").text
    assert "测试账本" not in other.http.get("/console/services").text
    calls = []

    async def deliver(*args, **kwargs):
        if args[3] == "service_task":
            return {"task": "remote-task", "status": "provider_receipt", "amount": 5}
        calls.append(kwargs["task_id"])
        return {"status": "pending", "task": "remote-task"}

    monkeypatch.setattr(services, "invoke", deliver)
    assert other.post("decide", target=task, confirm=1, answer="yes").status_code == 409
    assert user.post("decide", target=task, answer="yes").status_code == 403
    assert calls == []
    assert user.post("decide", target=task, confirm=1, answer="yes").status_code == 303
    assert user.post("decide", target=task, confirm=1, answer="yes").status_code == 409
    assert "provider_receipt" in user.post("receipt", target=task).text
    assert rpc(d.http, key, "service_task", {"task": task})["receipt"]["amount"] == 5
    assert other.post("receipt", target=task).status_code == 403
    d.allowed.remove("service.request")
    assert user.post("receipt", target=task).status_code == 403
    d.allowed.append("service.request")
    user.change(hid, tools=["search_services", "request_service_write"])
    assert "service_task" not in listed(d, key)
    assert "provider_receipt" in user.post("receipt", target=task).text
    with d.hub.db(True) as db:
        db.execute("UPDATE hosts SET expires=? WHERE id=?", (now(), hid))
    assert "provider_receipt" in user.post("receipt", target=task).text
    assert user.post("revoke", target=hid, confirm=1).status_code == 303
    assert "provider_receipt" in user.post("receipt", target=task).text
    assert mcp(d.http, d.path, key).status_code == 401
    services.service_status(d.hub, user.owner, sid, "disabled")
    assert user.post("receipt", target=task).status_code == 403
    services.service_status(d.hub, user.owner, sid, "active")

    async def disable_during_query(*args, **kwargs):
        assert args[3] == "service_task"
        services.service_status(d.hub, user.owner, sid, "removed")
        return {"task": "remote-task", "status": "provider_receipt"}

    monkeypatch.setattr(services, "invoke", disable_during_query)
    assert user.post("receipt", target=task).status_code == 403
    assert calls == [task]


def test_late_replacement_and_metadata(domain):
    d = domain
    u = d.admin
    meta = u.http.get("/oauth/client.json").json()
    assert meta["client_id"] == ROOT + "/oauth/client.json"
    assert meta["redirect_uris"] == [ROOT + "/oauth/service"]
    sid = u.link(credential="from-service-only").headers["location"].split("#s-")[1]
    p = request_authorization(u, ["read_a"], old=sid, version="1")
    assert u.post("status", target=sid, state="removed", confirm=1).status_code == 303
    assert (
        u.http.get(
            "/oauth/service", params={"state": p["state"], "code": "late", "iss": ISS}
        ).status_code
        == 409
    )
    assert not d.wire.tokens
    with d.hub.db() as db:
        assert not db.execute("SELECT 1 FROM services WHERE status='active'").fetchone()


def test_standard_client_idle_recovery(domain):
    d = domain
    user = Browser(d).login("alice", d.admin.invite())
    old = agent(d, "alice", ["memory"])().json()
    hid = old["binding"]
    user.change(hid, tools=["recall_memory", *READ])
    user.change(hid, kind="collection", target="个人", rights=["read"])
    other = agent(d, "alice", ["memory"])().json()
    with d.hub.db(True) as db:
        db.execute("UPDATE hosts SET expires=? WHERE owner=?", (now(), user.owner))
    flow = d.flow()
    params = query(d.http.get(flow.url()))
    page = d.http.get(
        "/oauth/oidc-callback", params={"state": params["state"], "code": "alice"}
    )
    assert "恢复闲置连接" in page.text and f'value="{hid}"' in page.text
    assert 'value="new" checked' in page.text
    assert agent(d, SUB, ["memory"], upgrade=hid).status_code == 403
    assert (
        agent(d, "alice", ["memory"], upgrade=hid, client="antigravity").status_code
        == 403
    )
    assert agent(d, "alice", ["memory"], upgrade=hid, choice="deny") == "access_denied"
    assert agent(d, "alice", ["memory"])().json()["binding"] != hid
    assert agent(d, "alice", ["memory", "query"], upgrade=hid).status_code == 400
    submit = agent(d, "alice", ["memory"], upgrade=hid)
    user.change(hid, tools=["recall_memory"])
    assert submit().status_code == 409
    first = agent(d, "alice", ["memory"], upgrade=hid)
    late = agent(d, "alice", ["memory"], upgrade=hid)
    fresh = first().json()
    assert fresh["restored"] and fresh["binding"] == hid
    assert listed(d, fresh["access_token"]) == {"recall_memory"}
    assert late().status_code == 400
    assert mcp(d.http, d.path, old["access_token"]).status_code == 401
    with pytest.raises(Fault):
        d.sessions.refresh("codex", old["refresh_token"], None)
    assert mcp(d.http, d.path, other["access_token"]).status_code == 401
    assert (
        user.post("revoke", target=other["binding"], confirm="yes").status_code == 303
    )
    assert agent(d, "alice", ["memory"], upgrade=other["binding"]).status_code == 403


def test_default_oauth_grant_and_refresh_boundary(domain):
    d = domain
    u = d.admin
    granted = "books:read updates:read"

    def wire(*args, **kw):
        status, headers, body = d.wire(*args, **kw)
        body.pop("scopes_supported", None)
        headers.pop("www-authenticate", None)
        if "form" in kw:
            body.update(scope=granted, expires_in=1)
        if kw.get("data", {}).get("method") == "tools/list":
            body["result"]["tools"][0]["requiredScopes"] = ["books:read"]
        return status, headers, body

    d.hub.remote.wire = wire

    def connect():
        page = u.link("oauth")
        assert "未列出候选范围" in page.text
        p = query(u.post("authorize", key=extract(page, "key"), agree="1"))
        assert "scope" not in p
        return u.http.get(
            "/oauth/service", params={"state": p["state"], "iss": ISS, "code": "ok"}
        )

    result = connect()
    assert result.status_code == 303
    sid = result.headers["location"].split("#s-")[1]
    assert "updates:read" in u.http.get("/console/services").text
    hid, key = u.key()
    u.change(hid, tools=READ)
    assert u.review(sid).status_code == 303
    u.assign(hid, sid, ["books"])
    op = operation(d, key)
    assert book(d, key, op)["result"]["status"] == "ok"
    granted = "books:read updates:read loans:read"
    assert book(d, key, op)["error"] == "scope_mismatch"
    assert not listed(d, key)
    for granted in (
        "books:read write",
        "admin:read",
        "*",
        "unrecognized",
        "books:read,write",
        "books:read\nwrite",
    ):
        assert connect().status_code == 403
    with d.hub.db() as db:
        assert db.execute("SELECT count(*) FROM remotes").fetchone()[0] == 1


def test_explicit_oauth_choice_is_a_ceiling(domain):
    d = domain
    u = d.admin

    def wire(*args, **kw):
        status, headers, body = d.wire(*args, **kw)
        if "form" in kw:
            body["scope"] = "read_a read_b"
        return status, headers, body

    d.hub.remote.wire = wire
    state = request_authorization(u, ["read_a"])
    response = u.http.get(
        "/oauth/service", params={"state": state["state"], "iss": ISS, "code": "ok"}
    )
    assert response.status_code == 403


@pytest.mark.parametrize(
    "stage", ["initialize", "notifications/initialized", "tools/list", "tools/call"]
)
def test_scope_rejection_by_stage(domain, stage):
    d = domain
    u = d.admin
    hid, key = u.key()
    u.change(hid, tools=READ)
    sid = u.link(credential="from-service-only").headers["location"].split("#s-")[1]
    for tool in ("books", "loans"):
        assert u.review(sid, tool).status_code == 303
    u.assign(hid, sid, ["books", "loans"])
    op = operation(d, key)

    def wire(*args, **kw):
        if kw["data"]["method"] == stage:
            return 403, {}, {}
        return d.wire(*args, **kw)

    d.hub.remote.wire = wire
    outcome = book(d, key, op)
    d.hub.remote.wire = d.wire
    if stage == "tools/call":
        assert outcome["error"] == "missing_scope"
        assert book(d, key, op)["error"] == "operation_unavailable"
        assert book(d, key, operation(d, key, "loans"))["result"]["status"] == "ok"
    else:
        assert outcome["error"] == "needs_reauth"
        assert not listed(d, key)
        assert "需重新连接" in u.http.get("/console/services").text


def test_read_metadata_and_conflicting_signals():
    item = {
        "name": "list_books",
        "inputSchema": {"type": "object"},
        "requiredScopes": ["updates:read"],
    }
    for desc in (
        "List books created this year",
        "Filter by created_at or updated_at; returns a set of posts without modifying data or extra fee",
        "Show the creator and status updates for blog posts.",
        "仅查询，不修改数据，不扣费，返回创建时间",
        "Filter records updated since Monday. Does not modify data.",
        "Sort by created_at or updated_at",
        "只查询，不修改记录，不扣费",
    ):
        assert not remote_mcp.inspect_tool({**item, "description": desc})["reason"]
    for desc in (
        "Create a book",
        "A new book is created.",
        "Does not modify data but charges the account",
        "Updates all records",
        "不修改记录，但会扣费",
        "Deletes a record",
        "Charges a fee",
    ):
        assert remote_mcp.inspect_tool({**item, "description": desc})["reason"]
    for name in ("list_creators", "get_status_updates", "list_by_created_at"):
        assert not remote_mcp.inspect_tool({**item, "name": name})["reason"]
    for name in (
        "createBook",
        "delete_book",
        "transfer",
        "writeRecords",
        "update_data",
    ):
        assert remote_mcp.inspect_tool({**item, "name": name})["reason"]
    for required in (["read", "write"], ["*"], ["readWrite"], ["admin"]):
        assert remote_mcp.inspect_tool({**item, "requiredScopes": required})["reason"]


@pytest.mark.parametrize(
    "field,risk,safe",
    [
        ("paid", True, False),
        ("cost", 3, 0),
        ("destructiveHint", True, False),
        ("write", True, False),
        ("readOnlyHint", False, True),
        ("requiredScopes", ["write"], ["read"]),
        ("requiredScopes", ["read_a"], ["read_b"]),
    ],
)
def test_conflicting_metadata_cannot_be_approved(domain, field, risk, safe):
    d = domain
    u = d.admin

    def wire(*args, **kw):
        status, headers, body = d.wire(*args, **kw)
        if kw["data"]["method"] == "tools/list":
            for t, first, second in zip(
                body["result"]["tools"], (risk, safe), (safe, risk)
            ):
                t[field] = first
                t["annotations"][field] = second
        return status, headers, body

    d.hub.remote.wire = wire
    sid = u.link(credential="from-service-only").headers["location"].split("#s-")[1]
    for tool in ("books", "loans"):
        assert u.review(sid, tool).status_code == 400


def test_account_switch_cannot_apply_previous_preview(domain):
    d = domain
    browser = Browser(d).login("alice", d.admin.invite())
    hid, key = browser.key()
    page = browser.post(
        "configure",
        tab="agents",
        host=hid,
        signature=browser.signature(hid),
        tools=["project.create"],
    )
    preview = extract(page, "key")
    assert browser.post("logout").status_code == 303
    browser.login("bob", d.admin.invite())
    assert browser.post("apply", key=preview).status_code == 401
    assert not listed(d, key)


def test_logto_event_revokes_only_the_target_user(domain):
    d = domain
    alice = Browser(d).login("alice", d.admin.invite())
    bob = Browser(d).login("bob", d.admin.invite())
    _, first = alice.key()
    _, second = bob.key()
    oauth_a = agent(d, "alice", ["memory"])().json()
    oauth_b = agent(d, "bob", ["memory"])().json()
    body = json.dumps(
        {
            "hookId": d.config["hook_id"],
            "event": "User.SuspensionStatus.Updated",
            "createdAt": datetime.now(UTC).isoformat(),
            "data": {"id": "alice", "isSuspended": True},
        }
    ).encode()
    signature = hmac.digest(d.config["hook_key"].encode(), body, "sha256").hex()
    response = d.http.post(
        "/oauth/logto-event",
        content=body,
        headers={"logto-signature-sha-256": signature},
    )
    assert response.status_code == 204
    assert alice.http.get("/console").status_code == 401
    assert bob.http.get("/console").status_code == 200
    for token in (first, oauth_a["access_token"]):
        assert mcp(d.http, d.path, token).status_code == 401
    for token in (second, oauth_b["access_token"]):
        assert mcp(d.http, d.path, token).status_code == 200


def test_idle_recovery_retains_only_authorized_service_tools(domain):
    d = domain
    u = d.admin
    ticket = agent(d, SUB, ["memory", "query"])().json()
    hid = ticket["binding"]
    u.change(hid, tools=["recall_memory", *READ])
    u.change(hid, kind="collection", target="个人", rights=["read"])
    sid = u.link(credential="from-service-only").headers["location"].split("#s-")[1]
    for tool in ("books", "loans"):
        assert u.review(sid, tool).status_code == 303
    u.assign(hid, sid, ["books"])
    with d.hub.db(True) as db:
        db.execute("UPDATE hosts SET expires=? WHERE id=?", (now(), hid))
    fresh = agent(d, SUB, ["memory", "query"], upgrade=hid)().json()
    token = fresh["access_token"]
    assert fresh["binding"] == hid
    assert listed(d, token) == {"recall_memory", *READ}
    assert [
        item["action"]
        for item in rpc(d.http, token, "search_services", {})["operations"]
    ] == ["books"]
    assert book(d, token, operation(d, token))["result"]["status"] == "ok"


@pytest.mark.parametrize("failure", ["sqlite", "tag", "archive"])
def test_signed_in_console_storage_error_preserves_diagnostics(
    domain, monkeypatch, failure
):
    import sqlite3

    from cryptography.exceptions import InvalidTag

    from personal_open_platform.hub import diagnostics, operations
    from personal_open_platform.hub.protected import ProtectionError

    errors = {
        "sqlite": sqlite3.DatabaseError,
        "tag": InvalidTag,
        "archive": ProtectionError,
    }
    calls = []

    def unavailable(*args, **kwargs):
        calls.append(True)
        raise errors[failure]("synthetic-private-error")

    hub = domain.hub
    with monkeypatch.context() as patch:
        patch.setattr(hub, "db", unavailable)
        response = domain.admin.http.get("/console/memory")
    assert response.status_code == 503 and len(calls) == 1
    ref = response.headers["X-Request-Id"]
    assert response.headers["cache-control"] == "no-store"
    assert response.json() == {"request_id": ref, "error": "integrity_failed"}
    (row,) = diagnostics.query_projection(
        diagnostics.path_for(hub),
        {"request_id": ref},
        identity=operations.instance(hub.path.parent),
    )
    assert row["stage"] == "storage" and row["error"] == "integrity_failed"
    assert "synthetic-private-error" not in str(row)
