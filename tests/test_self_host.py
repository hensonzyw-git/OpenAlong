"""Exercise the single-owner CLI and two independent clients over loopback."""

import os
import re
import secrets
import socket
import subprocess
import sys
import time
from contextlib import contextmanager

import httpx
import pytest
from test_hub import auth, rpc


@contextmanager
def running(root):
    # Reserve both ports together so the OS cannot pick the same one twice.
    with socket.socket() as api, socket.socket() as admin:
        for sock in (api, admin):
            sock.bind(("127.0.0.1", 0))
        port, ui = api.getsockname()[1], admin.getsockname()[1]
    origin = f"http://127.0.0.1:{ui}"
    password = secrets.token_urlsafe(32)
    login = root / "owner.secret"
    login.touch(mode=0o600)
    login.write_text(password)
    with (
        subprocess.Popen(
            [
                sys.executable,
                "-m",
                "personal_open_platform.hub.self_host",
                "--login-file",
                str(login),
                "--home",
                str(root),
                "--port",
                str(port),
                "--admin-port",
                str(ui),
            ],
            cwd=root,
            env={
                "HOME": str(root),
                "PATH": os.defpath,
                "POP_ISSUER": "https://ignore.example.invalid",
            },
        ) as process,
        httpx.Client(
            base_url=origin, headers={"Origin": origin}, trust_env=False
        ) as web,
        httpx.Client(base_url=f"http://127.0.0.1:{port}", trust_env=False) as mcp,
    ):
        try:
            for _ in range(150):
                if process.poll() is not None:
                    pytest.fail("CLI exited during startup")
                try:
                    if (
                        web.get("/").status_code == 200
                        and mcp.get("/").status_code == 404
                    ):
                        break
                except httpx.ConnectError:
                    pass
                time.sleep(0.1)
            else:
                pytest.fail("CLI did not start both listeners")

            def submit(op, **fields):
                reply = web.post("/", data={"op": op, **fields})
                assert reply.status_code == (200 if op == "connect" else 303)
                return reply.text

            assert web.post("/", data={"op": "connect"}).status_code == 401
            assert mcp.post("/mcp/", json={}).status_code == 401
            submit("login", login=password)
            assert f"http://127.0.0.1:{port}/mcp/" in web.get("/").text
            yield web, submit, mcp
        finally:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                raise


def connect(submit, name):
    page = submit("connect", name=name, audience="hub", days=1)
    # Extract the connection ID from this client's own permissions form.
    panel = page.split(f"<summary>{name}", 1)[1].split("</details>", 1)[0]
    host = re.search(r'name="host" value="([a-f0-9]+)"', panel)[1]
    token = re.search(r"<code>(pop_host_[\w-]+)</code>", page)[1]
    return host, token


def test_self_host(tmp_path):
    memo = {"topic": "书会", "value": "按章节整理"}
    with running(tmp_path) as (web, submit, mcp):
        submit("project", tab="projects", title="书会", goal="选书", stage="筹备")
        page = web.get("/?tab=projects").text
        pid = re.search(r'name="project" value="([a-f0-9]+)"', page)[1]
        first, writer = connect(submit, "Writer")
        second, reader = connect(submit, "Reader")
        if "pop_host_" in web.get("/").text:
            pytest.fail("A one-time credential appeared on a later page")
        denied = rpc(mcp, writer, "save_memory", memo)
        assert denied["error"] == "forbidden"
        submit(
            "grant",
            host=first,
            kind="collection",
            target="个人",
            rights=["read", "update", "auto"],
        )
        submit(
            "grant", host=first, kind="project", target=pid, rights=["read", "append"]
        )
        saved = rpc(mcp, writer, "save_memory", memo)
        recorded = rpc(
            mcp,
            writer,
            "project.append",
            {
                "project_id": pid,
                "kind": "observation",
                "text": "候选书已整理",
                "idempotency_key": "shortlist",
            },
        )
        assert recorded["status"] == "recorded"
        hidden = rpc(mcp, reader, "project.list", {})
        assert hidden["projects"] == []
        submit("grant", host=second, kind="collection", target="个人", rights=["read"])
        submit("grant", host=second, kind="project", target=pid, rights=["read"])

    key = tmp_path / "hub.key"
    assert key.stat().st_mode & 0o077 == 0
    original = key.read_bytes()
    with running(tmp_path) as (_, submit, mcp):
        if original != key.read_bytes():
            pytest.fail("Restart changed the encryption key")
        submit("revoke", host=first)
        denied = mcp.post("/mcp/", headers=auth(writer), json={})
        assert denied.status_code == 403
        result = rpc(mcp, reader, "recall_memory", {"query": "书会"})
        (match,) = result["matches"]
        assert (match["id"], match["value"]) == (saved["id"], memo["value"])
        context = rpc(mcp, reader, "project.context", {"project_id": pid})
        assert not context["can_append"]
        (entry,) = context["recent_records"]
        assert (entry["id"], entry["text"]) == (recorded["record_id"], "候选书已整理")


def test_instance_key_protection(tmp_path):
    from personal_open_platform.hub.self_host import instance_key

    root = tmp_path / "server"
    instance_key(root)
    key = root / "hub.key"
    key.chmod(0o644)
    with pytest.raises(ValueError, match="private"):
        instance_key(root)
    key.unlink()
    (root / "hub.sqlite3").touch()
    with pytest.raises(ValueError, match="Missing hub.key"):
        instance_key(root)
    assert not key.exists()
