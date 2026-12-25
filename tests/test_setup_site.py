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
from html import unescape
from urllib.parse import parse_qs, urlencode, urlsplit
from zipfile import ZipFile

import build_agent_setup
import pytest
import test_plugin_update
from build_agent_setup import build
from fastapi import FastAPI
from fastapi.testclient import TestClient
from test_plugin_update import RESOURCE, WEB
from test_web_console import ROOT, Browser, query, web_domain

from personal_open_platform.hub import (
    agent_setup,
    daily_rules,
    entry,
    setup_site,
    website,
)
from personal_open_platform.hub import openalong_connect as bridge
from personal_open_platform.hub.release_info import PRODUCT_VERSION
from personal_open_platform.hub.setup_site import BRIDGE, CLIENTS, all_assets, connector

keys = test_plugin_update.keys
sources = test_plugin_update.sources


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
        assert ("复制安装提示词" if zh else "Copy setup prompt") in page.text
        assert ("豆包工作" if zh else "Doubao Work") in page.text
        assert ("千问办公" if zh else "QwenWork") in page.text
        codex = page.text.split('data-host="codex"')[1].split("<details>")[0]
        claude = page.text.split('data-host="claude"')[1].split("</section>")[0]
        assert "/hooks" in claude and "Review hooks" not in claude
        assert "openalong-hooks@openalong-local" not in claude
        assert ("只读" if zh else "read-only") in claude
        guide = web.get(path)
        assert guide.status_code == 200
        assert guide.headers["content-type"].startswith("text/markdown")
        for text in [codex, guide.text] + ([readme] if zh else []):
            assert "Review hooks" in text
            assert ("设置 → Hooks" if zh else "Settings → Hooks") in text
            assert "Codex CLI" in text and "/hooks" in text
            assert "openalong@openalong-local" in text
            assert "openalong-hooks@openalong-local" in text
            assert '-I "${CLAUDE_PLUGIN_ROOT}/hook.py"' in unescape(text)
            assert "openalong.py hook --host codex" not in text
            assert all(h in text for h in ("SessionStart", "PostToolUse", "Stop"))
        for text in [guide.text] + ([readme] if zh else []):
            assert "Codex ZIP" in text
            assert "update --host codex --approve-changes" in text
            assert "update --host HOST --approve-changes" not in text
            assert ("恢复" if zh else "recovery instructions") in text
            assert ("分别移除" if zh else "remove both") in text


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
    assert "仅支持手动安装" in chinese and "Manual installation only" in english
    assert "--policy auto" not in chinese + english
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
    expected = agent_setup.build_hook_program(ROOT, site.resource, "")
    values = agent_setup.source_values((tmp_path / "openalong.py").read_bytes())
    assert values["HOOK_CODE"] == expected
    assert values["CONNECTOR_SHA256"] == hashlib.sha256(r.content).hexdigest()
    assert r.content == connector(
        site.resource, codex_hook_sha256=hashlib.sha256(expected.encode()).hexdigest()
    )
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


def test_same_setup_prompt_for_new_existing_and_remote_clients(site):
    web = Browser(site).http
    for lang, guide, legacy in [
        ("zh", "install.md", "只升级插件"),
        ("en", "install.en.md", "Plugin updates only"),
    ]:
        html = web.get("/install?lang=" + lang, follow_redirects=True).text
        prompt = html.split('id="prompt">')[1].split("</p>")[0]
        assert f"{ROOT}/{guide}" in prompt
        if lang == "zh":
            assert prompt == (
                f"请阅读 {ROOT}/install.md ，为当前 Agent 安装或更新 OpenAlong，配置个人记忆和项目进展的主动读取与记录。"
                "保留已有配置，完成后验证是否生效，需要我操作的地方告诉我。"
            )
        else:
            assert "install or update" in prompt and "this agent" in prompt
        assert all(name not in prompt for name, *_ in setup_site.DAILY_CLIENTS.values())
        assert (
            html.count('data-copy="prompt"') == html.count('class="prompt-card"') == 1
        )
        assert 'data-copy="upgrade"' not in html
        assert "/upgrade" not in html and "/update" not in html
        instructions = web.get("/" + guide).text
        assert legacy in instructions
        assert "update --host HOST --source " + ROOT in instructions
        assert "openalong.py detect" not in instructions + html
        assert "--plan-digest" in instructions and "--adopt" in instructions
        assert "rules --host HOST" in instructions
    assert web.get("/downloads/trust.json").status_code == 404


def test_one_source_for_six_client_fields_and_offline_guide(site, tmp_path):
    web = Browser(site).http
    with ZipFile(build(tmp_path, ROOT, site.resource)) as bundle:
        readme = bundle.read("README.md").decode()
    assert setup_site.setup_prompt(ROOT, True) in readme
    assert "openalong.py detect" not in readme
    assert "openalong.py rules --host HOST" in readme
    assert set(re.findall(r"https://([a-zA-Z0-9.-]+)", readme)) <= {
        urlsplit(ROOT).hostname,
        urlsplit(site.resource).hostname,
        "app.example.org",
        "mcp.example.org",
        "learn.chatgpt.com",
        "code.claude.com",
    }
    for zh in (True, False):
        html = web.get(
            "/install?lang=" + ("zh" if zh else "en"), follow_redirects=True
        ).text
        guide = web.get("/install.md" if zh else "/install.en.md").text
        for text in (guide, readme) if zh else (guide,):
            for marker in (
                "-32603",
                "internal_error",
                "HTTP",
                "request_id",
                "status=recorded",
                "record_id",
            ):
                assert marker in text
            assert ("候选记录号" if zh else "find candidates") in text
            assert ("查空仍待核对" if zh else "remain inconclusive") in text
            assert ("标明未知" if zh else "as unknown") in text
            assert ("不换连接" if zh else "Do not switch connections") in text
            assert ("客户端审批" if zh else "client approval") in text
            assert ("主动开关" if zh else "proactive recording settings") in text
            assert ("不得代批或降低审批要求" if zh else "Never approve on") in text
            assert ("不重发" if zh else "or resend") in text
        for text in (readme, guide, unescape(html)):
            assert site.resource in text and ROOT in text
            assert daily_rules.DAILY_VERSION in text
            assert daily_rules.DAILY_TEXT.strip() in text
            assert "oa_key_" not in text and "Authorization: Bearer" not in text
        for host in (*daily_rules.DAILY_HOSTS, "grok-bot", "muse"):
            assert html.count(f'data-host="{host}"') == 1
            card = html.split(f'data-host="{host}"')[1].split("</section>")[0]
            fields = [
                unescape(s)
                for s in re.findall(
                    r'<pre id="field-[^"]+">(.+?)</pre>', card, re.DOTALL
                )
            ]
            assert card.count('data-copy="field-') == len(fields)
            assert sum(daily_rules.DAILY_TEXT in value for value in fields) == 1
            if host in daily_rules.DAILY_HOSTS:
                expected = daily_rules.daily_template(host)
                assert expected in fields and expected in readme
                assert f"rules --host {host}" in card
            else:
                assert "openalong.py" not in card
                expected = f"OpenAlong · v{PRODUCT_VERSION}\n{daily_rules.DAILY_TEXT}"
                assert expected in fields
                assert expected.rstrip() in guide and expected.rstrip() in readme
            if host not in agent_setup.NATIVE:
                assert fields[0] == site.resource
                assert "doctor --host" not in card
            if host == "grok-build":
                assert "Cursor" in card and "alwaysApply" in card
            if host == "grok-bot":
                assert ("主 Bot" if zh else "main bot") in card
            if host == "muse":
                assert (
                    "主聊和新旁聊" if zh else "main chat and a new side chat"
                ) in card
                tools = fields[-1]
                assert (
                    "topic, before_id" in tools
                    and "commit, repository_id, occurred_at" in tools
                )
                for name in (
                    "project.append",
                    "project.context",
                    "project.search",
                    "save_memory",
                    "recall_memory",
                ):
                    schema = entry.TOOLS[name][1]
                    signature = tools.split(name.replace(".", "_") + "(")[1].split(")")[
                        0
                    ]
                    for param in schema["required"]:
                        assert param in signature.split(", ")
                assert "include_policy=true" in tools
                assert "include_policy" in entry.TOOLS["recall_memory"][1]["properties"]
                assert "mode=automatic|requested" in tools
                assert "mode" in entry.TOOLS["save_memory"][1]["properties"]
                assert "backfill → occurred_at" in tools


def installation_client():
    app = FastAPI()

    @app.middleware("http")
    async def language(request, call_next):
        request.state.zh = request.query_params.get("lang") != "en"
        return await call_next(request)

    setup_site.mount_install(app, website.env, WEB, RESOURCE)
    return TestClient(app, base_url=WEB)


def test_signed_guides_and_offline_bundle_show_one_release(
    sources, tmp_path, monkeypatch
):
    monkeypatch.setenv("OPENALONG_RELEASE_DIR", str(tmp_path / "first"))
    web = installation_client()
    label = f"OpenAlong {PRODUCT_VERSION}"
    for lang, path, title in (
        ("zh", "/install.md", "# 安装或更新"),
        ("en", "/install.en.md", "# Set up"),
    ):
        page = web.get(f"/install?lang={lang}").text
        assert f"<small>{label}</small>" in page
        guide = web.get(path).text
        assert guide.splitlines()[0] == f"{title} {label}"
        assert sources[2] in guide and sources[2] in page
        assert "settings --host HOST --policy auto" in guide
        assert f"update --host codex --approve-changes --source {WEB}" in guide
        assert "openalong-hooks@openalong-local" in page
        assert "0.1.0" in guide and "doctor" in guide
        assert ("桥接占用" if lang == "zh" else "busy bridge") in guide
    bundle = build(tmp_path, WEB, RESOURCE)
    assert bundle.name == f"OpenAlong-{PRODUCT_VERSION}.zip"
    with ZipFile(bundle) as archive:
        readme = archive.read("README.md").decode()
        assert readme.splitlines()[2] == label
        assert "复用 24 小时" not in readme
        assert "0.3.5" not in readme and "0.3.6" not in readme


@pytest.mark.parametrize(
    "product, package",
    [
        ("0.3.9", "0.3.6"),
        ("0.3.9", PRODUCT_VERSION),
        (PRODUCT_VERSION, "0.3.6"),
    ],
)
def test_mismatched_release_blocks_instructions_downloads_and_offline_build(
    product, package, tmp_path, monkeypatch
):
    previous = {
        "origin": WEB,
        "resource": RESOURCE,
        "product": product,
        "package": package,
    }
    old = {"openalong.py": b"# old installer", BRIDGE: b"old bridge"}

    def old_distribution(_):
        return previous, {"root.pem": b"test", "release.json": b"test"}, old

    monkeypatch.setenv("OPENALONG_RELEASE_DIR", str(tmp_path))
    monkeypatch.setattr(setup_site, "distribution", old_distribution)
    monkeypatch.setattr(build_agent_setup, "distribution", old_distribution)
    web = installation_client()
    for path in ("/install", "/install?lang=en", "/install.md", "/install.en.md"):
        text = web.get(path).text
        assert product in text and package in text and PRODUCT_VERSION in text
        assert RESOURCE in text
        assert "openalong.py" not in text and "--policy auto" not in text
        assert "data-copy" not in text and "/downloads/" not in text
        assert "不匹配" in text or "does not match" in text
    for name in ("release.json", "openalong.py", f"{package}/openalong.py"):
        assert web.get(f"/downloads/{name}").status_code == 404
    with pytest.raises(ValueError, match="installer_guide_version_mismatch"):
        build(tmp_path, WEB, RESOURCE)
