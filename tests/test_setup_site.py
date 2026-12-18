"""Installer → public client → synthetic identity → real hub → cross-client use."""

import hashlib
import http.client
import io
import json
import multiprocessing
import re
import socket
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import parse_qs, urlencode, urlsplit
from zipfile import ZipFile

import pytest
from build_agent_setup import build
from test_web_console import ROOT, Browser, query, web_domain

from personal_open_platform.hub import openalong_connect as bridge
from personal_open_platform.hub.setup_site import BRIDGE, CLIENTS, all_assets, connector


@pytest.fixture()
def site(tmp_path, monkeypatch):
    yield from web_domain(tmp_path, monkeypatch)


def test_hook_review_guidance_by_client(site, tmp_path):
    web = Browser(site).http
    with ZipFile(build(tmp_path, ROOT, site.resource)) as bundle:
        readme = bundle.read("README.md").decode()
        assert site.resource in readme
        assert b"PolyForm Noncommercial License 1.0.0" in bundle.read("LICENSE")
        for name in bundle.namelist():
            if name not in {"README.md", "SHA256SUMS", "LICENSE"}:
                assert bundle.read(name) == web.get(f"/downloads/{name}").content
    for zh in (False, True):
        page = web.get("/install?lang=zh" if zh else "/install", follow_redirects=True)
        assert page.status_code == 200
        assert ('lang="zh-CN"' if zh else 'lang="en"') in page.text.split("<head>")[0]
        path = "/install.md" if zh else "/install.en.md"
        prompt = page.text.split('id="prompt">')[1].split("</p>")[0]
        assert f"{ROOT}{path}" in prompt and f'href="{path}"' in page.text
        assert ("信任 Hooks" if zh else "trust hooks") in prompt
        assert ("复制给 Agent" if zh else "Copy prompt") in page.text
        assert ("豆包工作" if zh else "Doubao Work") in page.text
        assert ("千问办公" if zh else "QwenWork") in page.text
        codex = page.text.split('data-host="codex"')[1].split("<details>")[0]
        claude = page.text.split('data-host="claude"')[1].split("</section>")[0]
        assert "/hooks" in claude and "Review hooks" not in claude
        assert ("只读" if zh else "read-only") in claude
        guide = web.get(path)
        assert guide.status_code == 200
        assert guide.headers["content-type"].startswith("text/markdown")
        for text in [codex, guide.text] + ([readme] if zh else []):
            assert "Review hooks" in text
            assert ("设置 → Hooks" if zh else "Settings → Hooks") in text
            assert "Codex CLI" in text and "/hooks" in text
            assert "openalong@openalong-local" in text
            assert all(h in text for h in ("SessionStart", "PostToolUse", "Stop"))


def test_unsigned_instructions_match_published_packages(site, tmp_path):
    web = Browser(site).http
    assert "/install" in web.get("/").text
    page = web.get("/install")
    assert page.status_code == 200 and f"{ROOT}/install.en.md" in page.text
    assert "script-src 'self'" in page.headers["content-security-policy"]
    assert "openalong_connect.pyz" in page.text
    english = web.get("/install.en.md").text
    chinese_page = web.get("/install?lang=zh", follow_redirects=True).text
    chinese = web.get("/install.md").text
    for asset in ("setup.css", "setup.js"):
        assert web.get("/" + asset).status_code == 200
    assert web.get("/downloads/accounts.py").status_code == 404
    assert web.get("/downloads/openalong-unknown.zip").status_code == 404
    for text in (page.text, chinese_page, english, chinese):
        assert site.resource in text
    installer = web.get("/downloads/openalong.py").content
    assert site.resource.encode() in installer
    for host in CLIENTS:
        content = web.get(f"/downloads/openalong-{host}.zip").content
        with ZipFile(io.BytesIO(content)) as bundle:
            assert any(path.endswith("SKILL.md") for path in bundle.namelist())
            prefix = "" if host == "qwenwork" else "plugins/openalong/"
            settings = json.loads(bundle.read(prefix + ".mcp.json"))
            assert settings["mcpServers"]["openalong"]["url"] == site.resource
            assert bundle.read(prefix + "openalong.py") == installer
    for asset in ("openalong.py", BRIDGE):
        r = web.get(f"/downloads/{asset}")
        path = tmp_path / asset
        path.write_bytes(r.content)
        digest = hashlib.sha256(r.content).hexdigest()
        assert digest == r.headers["X-Checksum-SHA256"]
        assert all(
            digest in text for text in (page.text, chinese_page, english, chinese)
        )
        subprocess.run(
            [sys.executable, "-I", str(path), "--help"], capture_output=True, check=True
        )
    assert r.content == connector(site.resource)
    with ZipFile(tmp_path / BRIDGE) as z:
        assert site.resource.encode() in z.read("client/openalong_connect.py")
        assert all(
            name.endswith(".py") and "store" not in name for name in z.namelist()
        )


class Vault:
    value = None

    def load(self):
        return self.value

    def save(self, value):
        self.value = value


def auth_flow(d, monkeypatch, username):
    """Only substitute the network boundary and the upstream identity prompt."""
    monkeypatch.setattr(bridge, "ORIGIN", d.origin)
    monkeypatch.setattr(bridge, "RESOURCE", d.resource)

    def callback(port, url, state):
        request = parse_qs(urlsplit(url).query)
        assert request["state"] == [state]
        assert request["redirect_uri"] == [
            f"http://127.0.0.1:{port}/openalong/callback"
        ]
        assert request["code_challenge_method"] == ["S256"]
        assert d.http.get(url.replace(str(port), str(port + 1))).status_code == 400
        first = query(d.http.get(url))
        screen = d.http.get(
            "/oauth/oidc-callback", params={"state": first["state"], "code": username}
        )
        assert screen.status_code == 200
        assert "cap_" not in screen.text
        csrf = re.search('name="csrf" type="hidden" value="([^"]+)"', screen.text)[1]
        result = query(
            d.http.post(
                "/oauth/consent",
                data={"csrf": csrf, "choice": "allow"},
                headers={"Origin": d.origin},
            )
        )
        assert result["state"] == state and result["iss"] == d.origin
        return result["code"]

    def post(path, body, bearer=None):
        if path == "/oauth/token":
            result = d.http.post(path, data=body)
        else:
            assert path == "/mcp/"
            result = d.http.post(
                path,
                json=body,
                headers={
                    "Authorization": "Bearer " + bearer,
                    "Accept": "application/json, text/event-stream",
                },
            )
        if result.status_code == 401:
            raise bridge.Failure("login_required")
        assert result.status_code == 200, result.text[:200]
        return result.json()

    monkeypatch.setattr(bridge, "login_callback", callback)
    monkeypatch.setattr(bridge, "post", post)


def call(client, name, **fields):
    reply = client.send(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": name, "arguments": fields},
        }
    )
    assert not reply["result"].get("isError"), reply
    return reply["result"]["structuredContent"]


def test_connected_clients_and_revocation(site, tmp_path, monkeypatch):
    user = Browser(site).login("reader", site.admin.invite())
    auth_flow(site, monkeypatch, "reader")
    a, b = [
        bridge.Bridge(h, tmp_path / "sessions", Vault()) for h in ("codex", "claude")
    ]
    a.login()
    pid = call(a, "project_create", title="Exhibition", idempotency_key="project-one")[
        "project_id"
    ]
    b.login()
    assert a.vault.value["binding"] != b.vault.value["binding"]
    assert call(b, "project_list")["projects"][0]["id"] == pid
    for i in range(3):
        record = call(
            a,
            "project_append",
            mode="requested",
            project_id=pid,
            kind="observation",
            topic="city",
            text=f"city {i}",
            idempotency_key=f"pass-{i}",
        )
        result = call(b, "project_context", project_id=pid, topic="city")
        assert record["record_id"] in json.dumps(result)
        a, b = b, a
    old = b.vault.value["refresh"]
    b.vault.value["expires"] = 0
    assert call(b, "project_list")["projects"]
    assert b.vault.value["refresh"] != old
    assert (
        user.post("revoke", target=b.vault.value["binding"], confirm="yes").status_code
        == 303
    )
    with pytest.raises(bridge.Failure, match="login_required"):
        call(b, "project_list")
    assert call(a, "project_list")["projects"][0]["id"] == pid
    previous = b.vault.value["binding"]
    b.login()
    assert b.vault.value["binding"] != previous
    assert call(b, "project_list")["projects"][0]["id"] == pid
    renewed = b.vault.value["binding"]
    b.login()
    assert b.vault.value["binding"] == renewed
    Browser(site).login("other", site.admin.invite())
    auth_flow(site, monkeypatch, "other")
    b.login(new_connection=True)
    assert b.vault.value["binding"] != renewed
    assert not call(b, "project_list")["projects"]
    assert call(a, "project_list")["projects"][0]["id"] == pid


def test_browser_return_rejects_unrelated_requests(monkeypatch):
    monkeypatch.setattr(bridge, "ORIGIN", "https://remote.invalid")
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]

    def visit():
        for state, issuer, expected in (
            ("unrelated", bridge.ORIGIN, 400),
            ("fixture", "https://example.invalid", 400),
            ("fixture", bridge.ORIGIN, 200),
        ):
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                query = urlencode({"state": state, "iss": issuer, "code": "sample"})
                connection.request("GET", "/openalong/callback?" + query)
                reply = connection.getresponse()
                assert reply.status == expected
                assert b"sample" not in reply.read()
            finally:
                connection.close()

    with ThreadPoolExecutor(1) as pool:
        visits = []

        def launch(url):
            visits.append(pool.submit(visit))
            return True

        monkeypatch.setattr(bridge.webbrowser, "open", launch)
        assert (
            bridge.login_callback(port, "https://example.invalid", "fixture")
            == "sample"
        )
        visits[0].result()


def test_uncertain_refresh_cannot_replay(tmp_path, monkeypatch):
    vault = Vault()
    vault.value = {"refresh": "fixture", "expires": 0}
    client = bridge.Bridge("codex", tmp_path / "private", vault)
    monkeypatch.setattr(
        bridge, "post", lambda *a: (_ for _ in ()).throw(TimeoutError())
    )
    with pytest.raises(TimeoutError):
        client.access()
    with pytest.raises(bridge.Failure, match="login_required"):
        client.access()


def concurrent_access(folder, ready):
    # File fixture only. Production uses the local OS keychain.
    class Synthetic:
        def load(self):
            return json.loads((folder / "mock").read_text())

        def save(self, value):
            (folder / "mock").write_text(json.dumps(value))

    def rotate(fields):
        with (folder / "calls").open("a") as log:
            log.write("1")
        time.sleep(0.15)
        return {
            "access": "rotated",
            "refresh": "new",
            "expires": int(time.time()) + 500,
        }, {}

    client = bridge.Bridge("claude", folder / "locks", Synthetic())
    client.token = rotate
    ready.wait(15)
    assert client.access() == "rotated"


def test_concurrent_process_refresh(tmp_path):
    (tmp_path / "mock").write_text('{"refresh":"initial","expires":0}')
    ctx = multiprocessing.get_context("spawn")
    ready = ctx.Barrier(2)
    processes = [
        ctx.Process(target=concurrent_access, args=(tmp_path, ready)) for _ in range(2)
    ]
    for p in processes:
        p.start()
    for p in processes:
        p.join(30)
        if p.is_alive():
            p.kill()
        assert p.exitcode == 0
    assert (tmp_path / "calls").read_text() == "1"


@pytest.mark.parametrize(
    "url",
    [
        "",
        "http://example.invalid/mcp/",
        "https://example.invalid/",
        "https://user@example.invalid/mcp/",
        "https://example.invalid/mcp/?x=1",
    ],
)
def test_packages_require_https_resource(url):
    with pytest.raises(ValueError):
        all_assets("https://site.invalid", url, "")


def test_keychain_accounts_isolate_resources_and_clients(monkeypatch):
    accounts = set()
    for url in ("https://one.invalid/mcp/", "https://two.invalid/mcp/"):
        monkeypatch.setattr(bridge, "RESOURCE", url)
        for host in bridge.HOSTS:
            accounts.add(bridge.keychain_account(host))
    assert len(accounts) == 2 * len(bridge.HOSTS)
    monkeypatch.setattr(bridge, "RESOURCE", "")
    with pytest.raises(bridge.Failure):
        bridge.keychain_account("codex")


def test_bilingual_upgrade_prompt_is_separate_and_keeps_original(site):
    web = Browser(site).http
    for lang, guide, label in [
        ("zh", "install.md", "升级本地插件"),
        ("en", "install.en.md", "Update the local plugin"),
    ]:
        html = web.get("/install?lang=" + lang, follow_redirects=True).text
        prompt = html.split('id="upgrade">')[1].split("</p>")[0]
        assert label in html and f"{ROOT}/{guide}" in prompt
        assert ("请勿安装" if lang == "zh" else "Skip installation") in prompt
        assert (
            html.count('data-copy="upgrade"') == html.count('data-copy="prompt"') == 1
        )
        assert "/upgrade" not in html and "/update" not in html
        assert "update --host HOST --source " + ROOT in web.get("/" + guide).text
    assert web.get("/downloads/trust.json").status_code == 404
