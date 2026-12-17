"""No real home directory, DNS, signing credentials or browsers."""

import base64
import hashlib
import json
import os
import shutil
import subprocess
import tomllib
from html import unescape
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from fastapi.testclient import TestClient
from test_hub import OWNER
from test_personal_services import PERSONAL, SUB, sign  # noqa: F401

from personal_open_platform.hub import desktop, entry, oauth, services
from personal_open_platform.hub.admin import create_admin
from personal_open_platform.hub.store import Hub

ORIGIN = "http://127.0.0.1:8121"


def sample(tmp_path):
    profiles = {
        host: {
            name: {
                "url": f"https://{name}.example.invalid/mcp/",
                "issuer": "https://identity.example.invalid",
                "client_id": f"{host}-{name}",
            }
            for name in desktop.NAMES
        }
        for host in desktop.HOSTS
    }
    (tmp_path / "profiles.json").write_text(json.dumps(profiles))
    return tmp_path


@pytest.mark.parametrize("host", desktop.HOSTS)
def test_install_reversible(tmp_path, host):
    profile = sample(tmp_path) / "profiles.json"
    path = tmp_path / desktop.HOSTS[host]
    path.parent.mkdir(parents=True)
    toml = host == "codex"
    raw = (
        b'# keep me\n[mcp_servers.personal-kb]\ncommand = "/bin/false"\n'
        if toml
        else b'{"mcpServers":{"personal-kb":{"command":"keep"}},"unrelated":[1]}'
    )
    path.write_bytes(raw)

    def read():
        return (
            tomllib.loads(path.read_text()) if toml else json.loads(path.read_bytes())
        )

    original = read()

    def update(action):
        return desktop.update(tmp_path, profile, host, desktop.NAMES, action)

    assert update("preview") == list(desktop.NAMES)
    assert path.read_bytes() == raw
    assert update("install") == list(desktop.NAMES)
    first = path.read_bytes()
    assert not update("install") and first == path.read_bytes()
    entries = read()["mcp_servers" if toml else "mcpServers"]
    for n in desktop.NAMES:
        assert entries[n] == desktop.client_command(profile, host, n)
        assert desktop.load(profile, host, n)["url"].startswith("https://")
    if toml and shutil.which("codex"):
        for n in desktop.NAMES:
            result = subprocess.run(
                ["codex", "mcp", "get", n, "--json"],
                env={
                    "HOME": str(tmp_path),
                    "CODEX_HOME": str(path.parent),
                    "PATH": os.environ["PATH"],
                },
                cwd=tmp_path,
                check=True,
                capture_output=True,
            )
            assert json.loads(result.stdout)["transport"]["args"] == entries[n]["args"]
    path.write_bytes(first.replace(b'"serve"', b'"changed"', 1))
    changed = path.read_bytes()
    with pytest.raises(ValueError, match="Conflicting"):
        update("remove")
    assert path.read_bytes() == changed
    path.write_bytes(first)
    assert update("remove") == list(desktop.NAMES)
    assert read() == original
    if toml:
        assert path.read_bytes() == raw


def test_browser_pkce_and_independent_renewal(tmp_path, sign, monkeypatch):  # noqa: F811
    import re

    url = "https://kb.example.invalid/kb/mcp/"
    login = PERSONAL
    ep = services.Endpoint(
        "kb",
        "test",
        url,
        {"kb.search": services.obj({})},
        delegation={"issuer": login, "client_id": "relay", "subject": SUB},
    )
    hub = Hub(tmp_path, os.urandom(32))
    app = create_admin(
        hub,
        OWNER,
        "local-test-password",
        origin=ORIGIN,
        issuer="https://platform.invalid/oidc",
        endpoints={("kb", "test"): ep},
        complete=True,
    )
    form = {
        "op": "service",
        "tab": "services",
        "label": "link",
        "resource": "test",
        "actions": "kb.search",
        "provider": "kb",
    }

    def begin(c, fields):
        response = c.post("/", data=fields)
        match = re.search('href="([^"]+/auth\\?[^"]+)"', response.text)
        assert match
        query = parse_qs(urlsplit(unescape(match.group(1))).query)
        assert query["resource"] == [url] and query["code_challenge_method"] == ["S256"]
        assert query["scope"] == ["openid kb.wiki.read"]
        return query

    client_cls = httpx.Client
    good = sign(login, url, "kb.wiki.read", client="relay")
    tokens = iter(
        [
            sign(login, url, "kb.wiki.read", subject="wrong", client="relay"),
            good,
            good,
            good,
        ]
    )

    def token(request):
        fields = parse_qs(request.content.decode())
        assert fields["resource"] == [url] and fields["code"] == ["sample"]
        assert (
            base64.urlsafe_b64encode(
                hashlib.sha256(fields["code_verifier"][0].encode()).digest()
            )
            .decode()
            .rstrip("=")
            == query["code_challenge"][0]
        )
        return httpx.Response(200, json={"access_token": next(tokens)})

    monkeypatch.setattr(oauth, "TokenVerifier", entry.TokenVerifier)
    from types import SimpleNamespace

    monkeypatch.setattr(
        oauth,
        "httpx",
        SimpleNamespace(
            HTTPError=httpx.HTTPError,
            Client=lambda **kw: client_cls(transport=httpx.MockTransport(token), **kw),
        ),
    )
    with TestClient(app, base_url=ORIGIN, headers={"Origin": ORIGIN}) as c:
        c.post("/", data={"op": "login", "login": "local-test-password"})

        def callback():
            return c.get(
                "/oauth/callback", params={"state": query["state"][0], "code": "sample"}
            )

        query = begin(c, form)
        assert c.get("/oauth/callback?state=bad&code=sample").status_code == 403
        assert "check_account_and_permissions" in callback().text
        assert callback().status_code == 403
        query = begin(c, form)
        assert "link" in callback().text
        assert callback().status_code == 403
        with hub.db() as db:
            sid = db.execute("select id from services").fetchone()[0]
        renew = {"op": "renew", "tab": "services", "sid": sid}
        services.service_status(hub, OWNER, sid, "disabled")
        assert "forbidden" in c.post("/", data=renew).text
        services.service_status(hub, OWNER, sid, "active")
        query = begin(c, renew)
        assert "link" in callback().text
        query = begin(c, renew)
        services.service_status(hub, OWNER, sid, "removed")
        assert "delegation_changed" in callback().text
        with hub.db() as db:
            assert db.execute("select credential from services").fetchone()[0] is None
        assert good.encode() not in hub.path.read_bytes()


def test_local_callback_and_private_expiry(tmp_path, monkeypatch):
    import socket
    from concurrent.futures import ThreadPoolExecutor

    from personal_open_platform.hub.store import Fault, now

    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    item = {
        "issuer": PERSONAL,
        "url": "https://example.invalid/kb/mcp/",
        "client_id": "sample",
        "port": port,
    }
    callbacks = []
    with ThreadPoolExecutor(1) as pool:

        def browser(url):
            query = parse_qs(urlsplit(url).query)

            def send():
                with httpx.Client(trust_env=False, timeout=5) as c:
                    assert (
                        c.get(
                            query["redirect_uri"][0],
                            params={"state": "wrong", "code": "bad"},
                        ).status_code
                        == 400
                    )
                    assert (
                        c.get(
                            query["redirect_uri"][0],
                            params={"state": query["state"][0], "code": "one"},
                        ).status_code
                        == 200
                    )

            callbacks.append(pool.submit(send))
            return True

        def exchange(self, params):
            assert params == {"code": ["one"], "state": [self.state]}
            return "synthetic", now() + 10

        monkeypatch.setattr(desktop.webbrowser, "open", browser)
        monkeypatch.setattr(desktop.Login, "exchange", exchange)
        assert desktop.authorize(item, ["kb.wiki.read"])[0] == "synthetic"
        callbacks[0].result()
    path = desktop.session_file(tmp_path, item, "codex", "personal-knowledge")
    desktop.atomic(
        path, json.dumps({"expires": now() - 1, "access": "expired"}).encode(), None
    )
    assert path.stat().st_mode & 0o777 == 0o600
    with pytest.raises(ValueError, match="login_required"):
        desktop.forward(None, item["url"], path, {})
    assert path != desktop.session_file(
        tmp_path, item, "grok-build", "personal-knowledge"
    )
    with pytest.raises(Fault):
        desktop.Login.begin(
            PERSONAL, "client", item["url"], "http://127.0.0.1/callback", []
        )
