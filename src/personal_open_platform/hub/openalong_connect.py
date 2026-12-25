# PolyForm Noncommercial 1.0.0 · https://polyformproject.org/licenses/noncommercial/1.0.0
"""OpenAlong local MCP transport. Distributed with its dependencies as a Python zipapp."""

import argparse
import base64
import hashlib
import http.client
import json
import os
import secrets
import subprocess
import sys
import time
import webbrowser
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

from .desktop_review import ReviewForms
from .keychain import LocalKeychain
from .wire_values import encode, now

RESOURCE = ""
ORIGIN = RESOURCE.removesuffix("/mcp/")
PACKAGE_VERSION = "development"
CODEX_HOOK_SHA256 = ""
SCOPES = ("platform.use", "memory.write", "project.append", "service.request")
HOSTS = {"codex": ("Codex", 49673), "claude": ("Claude Code", 49674)}


def client_id(host):
    return "openalong-local-" + host


def keychain_account(host):
    if not RESOURCE:
        raise Failure("instance_package_required")
    return (
        "openalong-setup-v2:"
        + hashlib.sha256(RESOURCE.encode()).hexdigest()
        + ":"
        + host
    )


def registrations():
    return {
        client_id(host): {
            "name": "OpenAlong · " + label,
            "redirect_uri": f"http://127.0.0.1:{port}/openalong/callback",
            "scopes": list(SCOPES),
        }
        for host, (label, port) in HOSTS.items()
    }


class Failure(Exception):
    """Only constant, non-sensitive identifiers may be returned to the host."""


@contextmanager
def process_lock(folder, host, *, shared=False):
    import fcntl

    if folder.parent.is_symlink():
        raise Failure("private_directory_required")
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    if (
        folder.is_symlink()
        or folder.stat().st_uid != os.getuid()
        or folder.stat().st_mode & 0o077
    ):
        raise Failure("private_directory_required")
    with os.fdopen(
        os.open(
            folder / (host + ".lock"), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600
        ),
        "rb+",
    ) as lock:
        fcntl.flock(lock, fcntl.LOCK_SH if shared else fcntl.LOCK_EX)
        yield


class MCPReply(dict):
    """Only the HTTP response header can carry the optional release hint."""

    sequence = 0


def post(path, body, bearer=None):
    """Fixed upstream, no redirects, cookies or environment-selected proxies."""
    if bearer is None:
        raw = urlencode(body).encode()
        headers = {"Content-Type": "application/x-www-form-urlencoded"}
    else:
        raw = encode(body).encode()
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "Authorization": "Bearer " + bearer,
        }
    conn = http.client.HTTPSConnection(urlsplit(ORIGIN).netloc, timeout=45)
    try:
        conn.request("POST", path, raw, headers)
        r = conn.getresponse()
        if r.status == 401:
            raise Failure("login_required")
        if r.status == 403:
            raise Failure("access_denied")
        if r.status not in (200, 202, 204):
            raise Failure("upstream_failed")
        data = r.read()
        body = json.loads(data) if data else None
        if path == "/mcp/" and isinstance(body, dict):
            body = MCPReply(body)
            signal = r.getheader("OpenAlong-Release", "")
            if signal.isascii() and signal.isdigit() and len(signal) <= 19:
                body.sequence = int(signal)
        return body
    finally:
        conn.close()


def login_callback(port, url, state):
    """Bind before opening the browser. Never echo or log the authorization URL."""
    result = {}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def setup(self):
            self.request.settimeout(3)
            super().setup()

        def do_GET(self):
            path = urlsplit(self.path)
            params = parse_qs(path.query, keep_blank_values=True)
            valid = (
                self.headers.get("Host") == f"127.0.0.1:{port}"
                and path.path == "/openalong/callback"
                and params.get("state") == [state]
                and params.get("iss") == [ORIGIN]
            )
            if valid:
                result.update(params)
            self.send_response(200 if valid else 400)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.end_headers()
            self.wfile.write(
                (
                    "请回到 Agent 查看连接结果，可以关闭此窗口。"
                    if valid
                    else "无效的回调。"
                ).encode()
            )

    with HTTPServer(("127.0.0.1", port), Handler) as http:
        http.timeout = 1
        until = time.monotonic() + 300
        if not webbrowser.open(url):
            raise Failure("browser_unavailable")
        while not result and time.monotonic() < until:
            http.handle_request()
    if "error" in result or len(result.get("code", [])) != 1 or not result["code"][0]:
        raise Failure("login_cancelled_or_expired")
    return result["code"][0]


class Bridge:
    def __init__(self, host, folder, vault):
        self.host, self.folder, self.vault = host, folder, vault
        self.hint = self.checked = 0
        self.worker = None

    def check_version(self, hint, *, idle=False):
        if PACKAGE_VERSION == "development":
            return
        current = now()
        if not idle and self.worker is not None and hint <= self.hint:
            # Only a successful signed check can consume the hint. A failed
            # or skipped attempt must not hide the first request after recovery.
            status = self.worker.poll()
            if status is None or (status == 0 and current - self.checked < 300):
                return
        folder = Path.home() / ".openalong/setup" / self.host
        split = self.host == "codex" and bool(CODEX_HOOK_SHA256)
        installer = (
            "plugins/openalong-hooks/hook.py"
            if split
            else "plugins/openalong/openalong.py"
        )
        script = folder / installer
        try:
            receipt = json.loads((folder / "receipt.json").read_bytes())
            if (
                receipt.get("resource") != RESOURCE
                or not receipt.get("publisher")
                or receipt.get("version") != PACKAGE_VERSION
                or receipt.get("connection") != "bridge"
                or folder.is_symlink()
                or script.is_symlink()
                or (
                    split
                    and (
                        script.parent.is_symlink()
                        or script.parent.parent.is_symlink()
                        or receipt["files"][installer] != CODEX_HOOK_SHA256
                    )
                )
                or hashlib.sha256(script.read_bytes()).hexdigest()
                != receipt["files"][installer]
            ):
                return
            self.worker = subprocess.Popen(
                [
                    sys.executable,
                    "-I",
                    str(script),
                    *([] if split else ["background", "--host", self.host]),
                    "--event",
                    "idle" if idle else "bridge",
                    "--hint",
                    str(hint),
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            self.hint, self.checked = hint, current
        except (
            OSError,
            ValueError,
            TypeError,
            KeyError,
            AttributeError,
            subprocess.SubprocessError,
        ):
            # A local update failure must never discard or replay the business reply.
            return

    def token(self, fields):
        start = now()
        reply = post(
            "/oauth/token",
            {
                **fields,
                "client_id": client_id(self.host),
                "resource": RESOURCE,
            },
        )
        if not (
            isinstance(reply, dict)
            and reply.get("token_type") == "Bearer"
            and reply.get("resource") == RESOURCE
            and set(reply.get("scope", "").split()) == set(SCOPES)
            and type(reply.get("expires_in")) is int
            and 0 < reply["expires_in"] <= 600
            and all(
                isinstance(reply.get(k), str) and reply[k]
                for k in ("access_token", "refresh_token")
            )
        ):
            raise Failure("invalid_token_response")
        return {
            "access": reply["access_token"],
            "refresh": reply["refresh_token"],
            "expires": start + reply["expires_in"],
        }, reply

    def login(self, *, new_connection=False):
        state, verifier = secrets.token_urlsafe(32), secrets.token_urlsafe(48)
        client = client_id(self.host)
        redirect = registrations()[client]["redirect_uri"]
        challenge = (
            base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
            .decode()
            .rstrip("=")
        )
        with process_lock(self.folder, self.host):
            previous = {} if new_connection else self.vault.load() or {}
            binding = (
                {"binding": previous["binding"]} if previous.get("binding") else {}
            )
            url = (
                ORIGIN
                + "/oauth/authorize?"
                + urlencode(
                    {
                        "client_id": client,
                        "response_type": "code",
                        "redirect_uri": redirect,
                        "resource": RESOURCE,
                        "state": state,
                        "scope": " ".join(SCOPES),
                        "code_challenge": challenge,
                        "code_challenge_method": "S256",
                        **binding,
                    }
                )
            )
            code = login_callback(HOSTS[self.host][1], url, state)
            saved, reply = self.token(
                {
                    "grant_type": "authorization_code",
                    "code": code,
                    "code_verifier": verifier,
                    "redirect_uri": redirect,
                    **({"installation": previous["installation"]} if binding else {}),
                }
            )
            if reply.get("subject") is not None or not all(
                isinstance(reply.get(k), str) and reply[k]
                for k in ("binding", "installation")
            ):
                raise Failure("invalid_binding")
            self.vault.save(
                {
                    **saved,
                    "binding": reply["binding"],
                    "installation": reply["installation"],
                }
            )

    def access(self):
        with process_lock(self.folder, self.host):
            value = self.vault.load()
            if not value or value.get("pending"):
                raise Failure("login_required")
            if value["expires"] > now() + 60:
                return value["access"]
            # A lost response must not cause another process to replay a rotated token.
            self.vault.save({**value, "pending": True})
            renewed, _ = self.token(
                {"grant_type": "refresh_token", "refresh_token": value["refresh"]}
            )
            self.vault.save({**value, **renewed})
            return renewed["access"]

    def send(self, message):
        reply = post("/mcp/", message, self.access())
        if isinstance(reply, MCPReply):
            self.check_version(reply.sequence)
        if "id" not in message:
            return
        if (
            not isinstance(reply, dict)
            or reply.get("id") != message["id"]
            or reply.get("jsonrpc") != "2.0"
        ):
            raise Failure("unexpected_reply")
        return reply

    def serve(self):
        forms = ReviewForms()
        for line in sys.stdin:
            message = None
            try:
                message = json.loads(line)
                if not isinstance(message, dict):
                    continue
                for expired in forms.expired():
                    print(encode(expired), flush=True)
                reply = forms.handle(message, self.send)
                if reply is not None:
                    print(encode(reply), flush=True)
            except (
                Failure,
                ValueError,
                KeyError,
                TypeError,
                AttributeError,
                OSError,
                http.client.HTTPException,
            ) as e:
                if isinstance(message, dict) and "id" in message:
                    print(
                        encode(
                            {
                                "jsonrpc": "2.0",
                                "id": message["id"],
                                "error": {
                                    "code": -32000,
                                    "message": str(e)
                                    if isinstance(e, Failure)
                                    else "connection_failed_check_receipt",
                                },
                            }
                        ),
                        flush=True,
                    )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=["login", "serve", "doctor"])
    parser.add_argument("--host", choices=list(HOSTS), required=True)
    parser.add_argument("--new-connection", action="store_true")
    args = parser.parse_args()
    if args.new_connection and args.command != "login":
        parser.error("--new-connection is only available for login")
    try:
        if sys.platform != "darwin":
            raise Failure("requires_macos_keychain_or_existing_mcp")
        vault = LocalKeychain(keychain_account(args.host))
        bridge = Bridge(args.host, Path.home() / ".openalong" / "sessions", vault)
        if args.command == "serve":
            # Keep the on-disk pairing stable through all outstanding approvals.
            with process_lock(
                Path.home() / ".openalong/updates" / args.host, "bridge", shared=True
            ):
                bridge.serve()
            # Only a clean EOF offers an idle window. The installer rechecks
            # the policy, staged release and lock in case another session lives.
            bridge.check_version(0, idle=True)
            return 0
        if args.command == "login":
            bridge.login(new_connection=args.new_connection)
            status = "authorized"
        else:
            # No refresh, network request or token rotation during diagnosis.
            value = vault.load()
            if not value or value.get("pending"):
                raise Failure("login_required")
            status = "local_credential_present"
        print(
            encode(
                {"status": status, "host": args.host, "verified_business_call": False}
            )
        )
        return 0
    except (
        Failure,
        ValueError,
        OSError,
        KeyError,
        TypeError,
        AttributeError,
        http.client.HTTPException,
    ) as e:
        print(
            encode(
                {
                    "status": str(e) if isinstance(e, Failure) else "connection_failed",
                    "host": args.host,
                }
            ),
            file=sys.stderr,
        )
        return 1
