"""Exercise the single-owner CLI and two independent clients over loopback."""

import base64
import json
import os
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

import httpx
import pytest
from test_hub import auth, rpc


def command(root):
    launcher = Path(sys.executable).with_name("openalong")
    executable = (
        [launcher]
        if sys.flags.isolated and launcher.is_file()
        else [sys.executable, "-m", "personal_open_platform.hub.self_host"]
    )
    return executable + [
        "--home",
        root,
        "--key-file",
        root.parent / "hub.key",
        "--recovery-directory",
        root.parent / "recovery",
    ]


def environment(root):
    return {
        "HOME": str(root),
        "PATH": os.defpath,
        "PYTHONPATH": ""
        if sys.flags.isolated
        else str(Path(__file__).resolve().parents[1] / "src"),
        "TMPDIR": tempfile.gettempdir(),
        "POP_ISSUER": "https://ignore.example.invalid",
        "POP_HUB_KEY": "ignored",
        "POP_CONTENT_KEY": "ignored",
    }


def provision(root):
    root.mkdir(mode=0o700)
    (root.parent / "recovery").mkdir(mode=0o700)
    key = root.parent / "hub.key"
    key.touch(mode=0o600, exist_ok=False)
    key.write_bytes(base64.b64encode(secrets.token_bytes(32)))


def run(root, *args, authorized=False):
    env = environment(root)
    if authorized:
        for name in (
            "OPENALONG_OPS_SOCKET",
            "OPENALONG_OPS_PUBLIC",
            "OPENALONG_OPS_CREDENTIAL",
        ):
            env[name] = os.environ[name]
    return subprocess.run(
        command(root) + list(args),
        check=False,
        env=env,
        cwd=root,
        timeout=15,
        capture_output=True,
        text=True,
    )


@contextmanager
def maintenance(root):
    from test_operations import authority

    with (
        tempfile.TemporaryDirectory() as assets,
        pytest.MonkeyPatch.context() as patch,
        authority(root, patch, assets=Path(assets)) as audit,
    ):
        audit.issue("maintenance")

        def perform(action, *args, success=True):
            flags = ["--backup"] if action == "backup" else ["--maintenance", action]
            result = run(root, *flags, *args, authorized=True)
            assert (result.returncode == 0) == success, result.stderr
            event = audit.events[-1]
            assert event["action"] == ("migrate" if action == "resume" else action)
            assert event["status"] == ("ok" if success else "failed")
            return result

        yield perform


def initialize(root):
    provision(root)
    with maintenance(root) as perform:
        perform("initialize")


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
            command(root)
            + [
                "--login-file",
                str(login),
                "--port",
                str(port),
                "--admin-port",
                str(ui),
            ],
            cwd=root,
            env=environment(root),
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
    root = tmp_path / "data"
    initialize(root)
    memo = {"topic": "书会", "value": "按章节整理"}
    with running(root) as (web, submit, mcp):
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
                "mode": "requested",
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
    with running(root) as (_, submit, mcp):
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


def test_explicit_initialization_and_private_keys(tmp_path):
    root = tmp_path / "data"
    provision(root)
    key = tmp_path / "hub.key"
    original = key.read_bytes()
    db = root / "hub.sqlite3"
    login = root / "login"
    login.touch(mode=0o600)
    login.write_text(secrets.token_urlsafe(32))
    args = ["--login-file", login]
    assert "explicit_initialization_required" in run(root, *args).stderr
    assert "operations_unavailable" in run(root, "--maintenance", "initialize").stderr
    assert not db.exists()
    with maintenance(root) as perform:
        perform("initialize")
        saved = db.read_bytes()
        assert not saved.startswith(b"SQLite")
        perform("initialize", success=False)
        assert db.read_bytes() == saved
        assert not (root / ".local-storage.key").exists()
        key.chmod(0o644)
        assert run(root, *args).returncode and key.read_bytes() == original
        key.unlink()
        assert run(root, *args).returncode and not key.exists()
        key.touch(mode=0o600)
        key.write_bytes(base64.b64encode(secrets.token_bytes(32)))
        assert "protection_key_or_data_invalid" in run(root, *args).stderr
        assert db.read_bytes() == saved
        key.write_bytes(original)
        point = tmp_path / "backup"
        perform("backup", point)
        assert (
            original not in point.read_bytes()
            and base64.b64decode(original) not in point.read_bytes()
        )
    recovery = tmp_path / "recovery"
    recovery.rename(tmp_path / "missing")
    recovery.mkdir(mode=0o700)
    assert run(root, *args).returncode and db.read_bytes() == saved


def test_restore_after_revocation_requires_new_connection(tmp_path):
    root = tmp_path / "data"
    initialize(root)
    with running(root) as (_, submit, mcp):
        first, token = connect(submit, "First")
        _, second = connect(submit, "Second")
        submit(
            "grant",
            host=first,
            kind="collection",
            target="个人",
            rights=["read", "update", "auto"],
        )
        record = rpc(mcp, token, "save_memory", {"topic": "计划", "value": "上周记录"})
    point = tmp_path / "backup"
    with maintenance(root) as perform:
        perform("backup", point)
    with running(root) as (_, submit, mcp):
        rpc(
            mcp,
            token,
            "save_memory",
            {
                "topic": "计划",
                "value": "本周记录",
                "memory_id": record["id"],
                "version": 1,
            },
        )
        submit("revoke", host=first)
    recovered = tmp_path / "fresh"
    recovered.mkdir(mode=0o700)
    with maintenance(recovered) as perform:
        preview = perform("restore", "--point", point, "--verify-only")
        assert json.loads(preview.stdout)["activated"] is False
        assert not (recovered / "hub.sqlite3").exists()
        perform("restore", "--point", point)
    with running(recovered) as (_, submit, mcp):
        for revoked in (token, second):
            assert mcp.post("/mcp/", headers=auth(revoked), json={}).status_code == 403
        owner, current = connect(submit, "New")
        submit("grant", host=owner, kind="collection", target="个人", rights=["read"])
        (match,) = rpc(mcp, current, "recall_memory", {"query": "计划"})["matches"]
        assert match["value"] == "本周记录" and match["id"] == record["id"]
    assert run(root, "--login-file", root / "owner.secret").returncode


def test_two_fresh_instances_do_not_share_tokens_or_keys(tmp_path):
    one, two = tmp_path / "one/data", tmp_path / "two/data"
    for root in one, two:
        root.parent.mkdir(mode=0o700)
        initialize(root)
    assert (one.parent / "hub.key").read_bytes() != (
        two.parent / "hub.key"
    ).read_bytes()
    with (
        running(one) as (_, left_submit, left),
        running(two) as (_, right_submit, right),
    ):
        assert left.base_url != right.base_url
        for submit, local, other, value in (
            (left_submit, left, right, "第一章"),
            (right_submit, right, left, "第二章"),
        ):
            host, token = connect(submit, "Owner")
            submit(
                "grant",
                host=host,
                kind="collection",
                target="个人",
                rights=["read", "update", "auto"],
            )
            denied = other.post("/mcp/", headers=auth(token), json={})
            assert denied.status_code == 401
            assert (
                rpc(local, token, "recall_memory", {"query": "计划"})["matches"] == []
            )
            assert (
                rpc(local, token, "save_memory", {"topic": "计划", "value": value})[
                    "status"
                ]
                == "saved"
            )
            (match,) = rpc(local, token, "recall_memory", {"query": "计划"})["matches"]
            assert match["value"] == value
