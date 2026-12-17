"""Install only the selected MCP entries. Authorization runs separately from stdio."""

import argparse
import json
import os
import re
import sys
import tempfile
import tomllib
import webbrowser
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import httpx

from .desktop_review import ReviewForms
from .keychain import KeychainUnavailable
from .mcp import trusted_url
from .oauth import Login
from .renewal import Client, ConsentFlow, locked, rejected_before_execution
from .store import Fault, digest, encode, now

HOSTS = {
    "codex": ".codex/config.toml",
    "antigravity": ".gemini/config/mcp_config.json",
    "grok-build": ".cursor/mcp.json",
}
NAMES = ("openalong", "personal-knowledge", "personal-wardrobe", "personal-ledger")


def atomic(path, data, before):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as file:
        tmp = Path(file.name)
        file.write(data)
    try:
        if (
            path.is_symlink()
            or (path.read_bytes() if path.exists() else None) != before
        ):
            raise ValueError("File changed during update")
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def client_command(profile, host, name):
    return {
        "command": sys.executable,
        "args": [
            "-I",
            "-m",
            "personal_open_platform.hub.desktop",
            "serve",
            "--profiles",
            str(profile.resolve()),
            "--host",
            host,
            "--name",
            name,
        ],
    }


def update(home, profile, host, names, action):
    """Preflight the whole selection before an atomic per-file update."""
    path = home / HOSTS[host]
    if path.is_symlink():
        raise ValueError("Refusing symlink")
    before = path.read_bytes() if path.exists() else None
    raw = (before or b"").decode()
    toml = host == "codex"
    config = (tomllib.loads(raw) if toml else json.loads(raw)) if raw.strip() else {}
    entries = config.setdefault("mcp_servers" if toml else "mcpServers", {})
    if not isinstance(entries, dict):
        raise TypeError("Invalid MCP config")
    changes = []
    for name in dict.fromkeys(names):
        command = client_command(profile, host, name)
        if name in entries and entries[name] != command:
            raise ValueError(f"Conflicting MCP entry: {name}")
        remove = action == "remove"
        if (name in entries) != remove:
            continue
        changes.append(name)
        if toml:
            block = f"\n[mcp_servers.{name}]\ncommand = {json.dumps(command['command'], ensure_ascii=False)}\nargs = {json.dumps(command['args'], ensure_ascii=False)}\n"
            if remove:
                if raw.count(block) != 1:
                    raise ValueError("Edited managed block")
                raw = raw.replace(block, "", 1)
            else:
                raw += block
        if remove:
            del entries[name]
        else:
            entries[name] = command
    if toml and changes and tomllib.loads(raw).get("mcp_servers", {}) != entries:
        raise ValueError("Check TOML tables")
    if action != "preview" and changes:
        atomic(
            path,
            (
                raw if toml else json.dumps(config, indent=2, ensure_ascii=False) + "\n"
            ).encode(),
            before,
        )
    return changes


def load(path, host, name):
    profiles = json.loads(path.read_bytes())
    item = profiles[host][name]
    if "continuous" in item and type(item["continuous"]) is not bool:
        raise ValueError("Invalid authorization profile")
    for k in ("url", "issuer"):
        trusted_url(item[k])
    if item["client_id"].startswith("REPLACE_") or not re.fullmatch(
        r"[\w.-]{1,128}", item["client_id"]
    ):
        raise ValueError("Register this client before login")
    if (
        sum(
            p["client_id"] == item["client_id"] and p["issuer"] == item["issuer"]
            for h in profiles.values()
            for p in h.values()
        )
        != 1
    ):
        raise ValueError("Each client needs its own registration")
    return item


def authorize(item, scopes, previous=None):
    port = item["port"]
    address = f"127.0.0.1:{port}"
    flow = (
        ConsentFlow(
            Client(item["issuer"], item["url"], item["client_id"]),
            f"http://{address}/callback",
            scopes,
            previous,
        )
        if item.get("continuous") is True
        else Login.begin(
            item["issuer"],
            item["client_id"],
            item["url"],
            f"http://{address}/callback",
            scopes,
        )
    )
    answer = {}

    class Callback(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            path = urlsplit(self.path)
            params = parse_qs(path.query)
            if (
                self.headers.get("Host") != address
                or path.path != "/callback"
                or params.get("state") != [flow.state]
            ):
                self.send_error(400)
                return
            answer.update(params)
            self.send_response(200)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.end_headers()
            self.wfile.write(b"Return to the terminal to check the sign-in result.")

    with HTTPServer(("127.0.0.1", port), Callback) as server:
        server.timeout = 1
        if not webbrowser.open(flow.url()):
            raise ValueError("Browser unavailable")
        while not answer and now() < flow.expires:
            server.handle_request()
    return flow.exchange(answer)


def session_file(home, item, host, name):
    folder = home / ".openalong" / "sessions"
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    if (
        folder.is_symlink()
        or folder.stat().st_mode & 0o077
        or folder.stat().st_uid != os.getuid()
    ):
        raise ValueError("Private session directory required")
    identity = (
        {key: item[key] for key in ("issuer", "client_id", "url", "continuous")}
        if item.get("continuous")
        else item
    )
    return folder / (host + "-" + name + "-" + digest(encode(identity))[:16])


def forward(client, url, session, message):
    if isinstance(session, DesktopSession):
        return session.send(client, message)
    if session.is_symlink() or not session.is_file() or session.stat().st_mode & 0o077:
        raise ValueError("login_required")
    auth = json.loads(session.read_bytes())
    if auth["expires"] <= now():
        raise ValueError("login_required")
    headers = {
        "Authorization": "Bearer " + auth["access"],
        "Accept": "application/json, text/event-stream",
    }
    response = client.post(url, headers=headers, json=message)
    if response.status_code in (401, 403):
        raise ValueError("access_denied")
    return parse_reply(response, message)


def parse_reply(response, message):
    response.raise_for_status()
    if "id" not in message:
        return
    reply = response.json()
    if reply.get("id") != message["id"] or reply.get("jsonrpc") != "2.0":
        raise ValueError("unexpected_response")
    return reply


def safe_read(message):
    if message.get("method") != "tools/call":
        return False
    from .services import READ

    name = message.get("params", {}).get("name")
    return name in {
        "recall_memory",
        "project_list",
        "project_context",
        "project_search",
        "project_read",
        "execute_read_tool",
        "search_services",
        "service_task",
    } or any(name in group for group in READ.values())


class DesktopSession:
    def __init__(self, item, path, vault):
        self.client = Client(item["issuer"], item["url"], item["client_id"])
        self.path, self.vault = path, vault

    def send(self, http, message):
        rejected = None
        for attempt in range(2):
            with locked(self.path):
                access = self.client.refresh(
                    http, self.vault.load, self.vault.save, rejected
                )
            response = http.post(
                self.client.resource,
                json=message,
                headers={
                    "Authorization": "Bearer " + access,
                    "Accept": "application/json, text/event-stream",
                },
            )
            if (
                not attempt
                and rejected_before_execution(response)
                and safe_read(message)
            ):
                rejected = access
                continue
            if response.status_code == 403:
                raise Fault("permission_denied")
            if response.status_code == 401:
                raise Fault(
                    "access_expired"
                    if rejected_before_execution(response)
                    else "login_required",
                    401,
                )
            return parse_reply(response, message)


def serve(item, session):
    # Our upstream is stateless JSON. Never let tool input select a URL or headers.
    aliases = {}
    forms = ReviewForms()
    with httpx.Client(trust_env=False, timeout=45, follow_redirects=False) as client:

        def send(message):
            return forward(client, item["url"], session, message)

        for line in sys.stdin:
            msg = {}
            try:
                msg = json.loads(line)
                if not isinstance(msg, dict):
                    continue
                for overdue in forms.expired():
                    print(encode(overdue), flush=True)
                if msg.get("method") == "tools/call":
                    params = msg["params"]
                    params["name"] = aliases.get(params["name"], params["name"])
                reply = forms.handle(msg, send)
                if reply is None:
                    continue
                if msg.get("method") == "tools/list":
                    for tool in reply.get("result", {}).get("tools", []):
                        name = tool["name"]
                        tool["name"] = name.replace(".", "_")
                        aliases[tool["name"]] = name
            except (
                Fault,
                ValueError,
                KeyError,
                TypeError,
                AttributeError,
                httpx.HTTPError,
                OSError,
            ) as exc:
                if not isinstance(msg, dict) or "id" not in msg:
                    continue
                reason = (
                    "keychain_unavailable"
                    if isinstance(exc, KeychainUnavailable)
                    else str(exc)
                )
                msg_text = {
                    "keychain_unavailable": KeychainUnavailable.hint,
                    "login_required": "此连接已闲置到期、被撤销或尚未登录，请在本端重新授权。",
                    "access_denied": "请检查本端授权。",
                    "permission_denied": "当前操作未获授权，其他权限仍可使用。",
                    "authorization_unavailable": "授权服务暂不可用，已保留原连接。",
                    "refresh_uncertain": "换票结果未确认，请重新授权当前连接。",
                    "access_expired": "请求在执行前失效，未自动重试。",
                }.get(reason, "服务结果未核验，请查询原任务，勿重复提交")
                reply = {
                    "jsonrpc": "2.0",
                    "id": msg["id"],
                    "error": {"code": -32000, "message": msg_text},
                }
            print(encode(reply), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "action",
        choices=["preview", "install", "remove", "login", "logout", "serve"],
        nargs="?",
        default="preview",
    )
    parser.add_argument("--profiles", type=Path, required=True)
    parser.add_argument("--host", choices=HOSTS, required=True)
    parser.add_argument("--name", choices=NAMES, action="append")
    parser.add_argument("--scope", action="append")
    parser.add_argument("--home", type=Path)
    args = parser.parse_args()
    names = args.name or ["openalong"]
    home = args.home or Path.home()
    try:
        if args.action in {"preview", "install", "remove"}:
            for name in names:
                if args.action == "install":
                    load(args.profiles, args.host, name)
            changed = update(home, args.profiles, args.host, names, args.action)
            print(
                encode(
                    {
                        "config": str(home / HOSTS[args.host]),
                        "action": args.action,
                        "changes": changed,
                    }
                )
            )
            return
        if len(names) != 1 or args.home:
            parser.error("Login and stdio use the current home and one resource")
        name = names[0]
        item = load(args.profiles, args.host, name)
        path = session_file(home, item, args.host, name)
        session = path
        if item.get("continuous") is True:
            from .keychain import LocalKeychain, check

            vault = LocalKeychain(path.name)
            session = DesktopSession(item, path.with_suffix(".lock"), vault)
            if args.action == "serve":
                check(vault.api.SecKeychainSetUserInteractionAllowed(False))
            if args.action == "logout":
                with locked(session.path):
                    vault.clear()
                print("已清除本机凭据，服务端撤权请到对应控制台。")
                return
        if args.action == "serve":
            return serve(item, session)
        if args.action == "logout":
            path.unlink(missing_ok=True)
            print("已清除本机凭据，服务端撤权请到对应控制台。")
            return
        scopes = args.scope or item["default_scopes"]
        if not set(scopes) <= set(item["scopes"]):
            raise ValueError("Unknown scope")
        if name == "openalong" and "platform.use" not in scopes:
            scopes.append("platform.use")
        if isinstance(session, DesktopSession):
            with locked(session.path):
                state, _ = authorize(item, scopes, vault.load())
                vault.save(json.loads(state))
            print(
                f"当前端已授权，凭据已保存到本机钥匙串。请在服务控制台核对连接 {json.loads(state)['binding'][:8]} 的业务权限。"
            )
            return
        if path.is_symlink():
            raise ValueError("Refusing symlink")
        before = path.read_bytes() if path.exists() else None
        access, expires = authorize(item, scopes)
        atomic(path, encode({"access": access, "expires": expires}).encode(), before)
        print("已取得当前端短期凭据。业务权限仍由服务控制台决定。")
    except KeychainUnavailable:
        parser.error(KeychainUnavailable.hint)
    except (Fault, ValueError, KeyError, TypeError, OSError) as exc:
        parser.error(
            exc.code
            if isinstance(exc, Fault)
            else "Check client registration, local files and authorization ("
            + type(exc).__name__
            + ")"
        )


if __name__ == "__main__":
    main()
