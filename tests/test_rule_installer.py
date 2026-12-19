"""Exercise the exact download in isolated homes without any global client settings."""

import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from personal_open_platform.hub import agent_setup as setup
from personal_open_platform.hub import daily_rules

WEB = "https://example.org"
MCP = "https://mcp.example.org/mcp/"


@pytest.fixture
def cli(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    script = tmp_path / "openalong.py"
    script.write_bytes(setup.installer_bytes(WEB, MCP, ""))

    def run(*args, code=0, **env):
        result = subprocess.run(
            [sys.executable, "-I", str(script), "rules", *args],
            env={"HOME": str(home), "PATH": os.defpath, **env},
            cwd=tmp_path,
            capture_output=True,
            check=False,
            text=True,
            timeout=10,
        )
        assert result.returncode == code, (result.stdout, result.stderr)
        return json.loads(result.stdout) if result.stdout else {}

    return home, run


@pytest.mark.parametrize("host", daily_rules.DAILY_HOSTS)
def test_standalone_current_client_preview(cli, host):
    home, run = cli
    plan = run("--host", host)
    assert plan["host"] == host and plan["status"] == "unmanaged"
    assert plan["available_version"] == daily_rules.DAILY_VERSION
    assert daily_rules.DAILY_TEXT in plan["candidate"]
    assert not plan["loaded_version"]
    status = run("--host", host, "--operation", "status")
    assert "candidate" not in status and status["plan_digest"] == plan["plan_digest"]
    assert str(home) not in str(plan)
    assert run("--host", host, "--operation", "apply", code=1)["reason"] == (
        "preview_and_confirm_rules_first"
    )
    assert run("--host", host, SSH_CONNECTION="remote", code=1)["reason"] == (
        "local_rule_session_required"
    )
    assert not list(home.iterdir())


def test_no_guessing_or_path_input(cli):
    home, run = cli
    assert run(code=1)["reason"] == "select_current_rule_host"
    run("--host", "codex", "--host", "claude", code=2)
    run("--host", "codex", "--path", str(home / "test"), code=2)
    run("--host", "codex", "--automatic", code=2)
    assert not list(home.iterdir())


def test_manual_apply_requires_current_signed_publisher(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    for key in (
        "CODESPACES",
        "SSH_CONNECTION",
        "REMOTE_CONTAINERS",
        "CODEX_CLOUD_ENVIRONMENT",
    ):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setattr(setup, "WEB", WEB)
    monkeypatch.setattr(setup, "URL", MCP)
    monkeypatch.setattr(setup, "ROOT_PEM", "synthetic publisher")
    monkeypatch.setattr(setup.updates, "fingerprint", lambda key: "verified")
    args = SimpleNamespace(
        host="antigravity",
        operation="preview",
        source=WEB,
        trust_root="wrong",
        confirm=False,
        adopt=False,
        plan_digest=None,
    )
    args.plan_digest = setup.manual_rules(args)["plan_digest"]
    args.confirm, args.operation = True, "apply"
    with pytest.raises(ValueError, match="confirm_root_fingerprint"):
        setup.manual_rules(args)

    def stale(host, receipt):
        assert host == "antigravity" and not receipt
        raise ValueError("component_checksum_mismatch")

    args.trust_root = "verified"
    monkeypatch.setattr(setup, "trusted_candidate", stale)
    with pytest.raises(ValueError, match="component_checksum_mismatch"):
        setup.manual_rules(args)
    assert not (Path.home() / ".gemini").exists()
    assert not (Path.home() / ".openalong/rules").exists()
