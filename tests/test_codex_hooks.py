"""Codex component tests use only ephemeral profiles and synthetic signed assets."""

import json
import os
import subprocess
import sys
from types import SimpleNamespace

import pytest
from test_plugin_update import (
    codex_upgrade,  # noqa: F401
    getter,
    keys,  # noqa: F401
    load_installer,
    profile,  # noqa: F401
    sources,  # noqa: F401
)


@pytest.fixture
def component(codex_upgrade, monkeypatch):  # noqa: F811
    state = codex_upgrade
    source = state.cache / "openalong-hooks" / state.old.HOOK_REVISION / "hook.py"
    monkeypatch.setattr(sys, "dont_write_bytecode", True)
    module = load_installer(source, monkeypatch)
    return SimpleNamespace(state=state, source=source, hook=module)


def test_event_and_identity(component, tmp_path, monkeypatch):
    h = component.hook
    state = component.state
    jobs = []
    real = subprocess.Popen

    def spawn(command, **options):
        if command[0] == "git":
            return real(command, **options)
        jobs.append(command)

    monkeypatch.setattr(subprocess, "Popen", spawn)
    assert not hasattr(h, "SKILL") and not hasattr(h, "DAILY_VERSION")
    assert not hasattr(h, "VERSION")
    intro = h.codex_event(
        {
            "hook_event_name": "SessionStart",
            "session_id": "synthetic",
            "cwd": str(tmp_path),
        }
    )
    assert "project_list" in str(intro)
    assert jobs == [
        [sys.executable, "-I", str(component.source.resolve()), "--event", "start"]
    ]
    status = state.old.lifecycle("settings", "codex")
    assert status["hook_started_at"] and not status["hook_read_at"]
    assert status["loaded_version"] is None
    data = {
        "hook_event_name": "PostToolUse",
        "tool_name": "mcp__openalong__project_list",
        "tool_response": {"structuredContent": {"projects": []}},
    }
    h.codex_event({**data, "tool_response": {"isError": True}})
    assert not state.old.lifecycle("settings", "codex")["hook_read_at"]
    h.codex_event(data)
    status = state.old.lifecycle("settings", "codex")
    assert status["hook_read_at"] and status["verified_version"] is None
    assert not (h.instance_home("codex") / "observed.json").exists()


def test_managed_hook_process_and_tamper(component, tmp_path):
    state = component.state

    def send():
        message = {
            "hook_event_name": "PostToolUse",
            "tool_name": "mcp__openalong__project_list",
            "tool_response": {"structuredContent": {"projects": []}},
            "session_id": "test",
            "cwd": str(tmp_path),
        }
        return json.loads(
            subprocess.check_output(
                [sys.executable, "-I", str(component.source)],
                cwd=tmp_path,
                input=json.dumps(message),
                text=True,
                timeout=10,
                env={k: os.environ[k] for k in ("HOME", "CODEX_HOME", "PATH")},
            )
        )

    assert send() == {}
    assert state.old.lifecycle("settings", "codex")["hook_read_at"]
    path = state.registry / "plugins/openalong/openalong.py"
    path.write_text("raise RuntimeError('do not execute')\n")
    assert "systemMessage" in send()


def test_optional_failures_preserve_project_result(component, monkeypatch):
    h = component.hook
    notice = {"systemMessage": "project reminder", "hookSpecificOutput": {"ok": True}}
    monkeypatch.setattr(h, "hook", lambda *args: dict(notice))
    launches = []

    def unavailable(*args, **kwargs):
        launches.append(args)
        raise OSError("cannot start")

    monkeypatch.setattr(subprocess, "Popen", unavailable)
    folder = h.instance_home("codex")
    with (
        h.update_lock(folder / "hook-observation.lock"),
        h.update_lock(folder / "notice.lock"),
    ):
        assert h.codex_event({"hook_event_name": "SessionStart"}) == notice
    assert len(launches) == 1
    assert not (folder / "hook-observed.json").exists()
    assert h.codex_event({"hook_event_name": "SessionStart"}) == notice
    assert h.read_update_file(folder / "hook-observed.json")["started_at"]


def test_migration_ignores_legacy_evidence_and_separates_trust(component):
    h, state = component.hook, component.state
    folder = h.instance_home("codex")
    legacy = {"version": "0.1.0", "verified": "0.1.0", "at": 1}
    h.atomic_json(folder / "observed.json", legacy)
    h.atomic_json(folder / "hook-observed.json", {"digest": "other", "started_at": 2})
    state.old.observe_hook("codex", {"hook_event_name": "SessionStart"})
    assert h.read_update_file(folder / "observed.json") == legacy
    report = state.old.lifecycle("doctor", "codex")
    assert report["local_status"] == "pending_verification"
    assert report["hook_state"] == "enabled"
    assert report["hook_trust"] == "pending_verification"
    assert report["hook_started_at"] is report["loaded_version"] is None
    assert "--approve-changes" in state.old.recovery_step("codex")


def test_rollback_has_private_hook_files(component):
    state = component.state
    state.new.lifecycle("update", "codex", automatic=True)
    for name in ("hook.py", "hooks/hooks.json", ".codex-plugin/plugin.json"):
        live = state.registry / "plugins/openalong-hooks" / name
        old = (
            state.registry.with_name("codex.previous")
            / "plugins/openalong-hooks"
            / name
        )
        assert live.read_bytes() == old.read_bytes()
        assert not live.samefile(old)


def test_background_runs_only_authenticated_candidate(component, sources, monkeypatch):  # noqa: F811
    h = component.hook
    _, second, _, _ = sources
    monkeypatch.setattr(h, "update_get", getter(second, []))
    run = subprocess.run
    launched = []

    def observe(command, **kw):
        if command[0] == sys.executable:
            launched.append(command)
            return SimpleNamespace(returncode=0)
        return run(command, **kw)

    monkeypatch.setattr(subprocess, "run", observe)
    assert h.codex_background("start", 0)
    assert len(launched) == 1 and launched[0][3:] == [
        "update",
        "--host",
        "codex",
        "--automatic",
    ]
    assert launched[0][2].startswith(str(h.instance_home("codex")))
    with pytest.raises(ValueError, match="inactive_hook_component"):
        component.state.config.write_text(
            component.state.config.read_text().replace("enabled=true", "enabled=false")
        )
        h.codex_background("start", 0)
    assert len(launched) == 1


def test_bridge_defers_while_in_use_and_rechecks(component, sources, monkeypatch):  # noqa: F811
    h = component.hook
    monkeypatch.setattr(h, "update_get", getter(sources[1], []))
    state = component.state
    receipt = json.loads(state.receipt.read_bytes())
    receipt["connection"] = "bridge"
    h.atomic_json(state.receipt, receipt)
    with h.update_lock(h.update_home("codex") / "bridge.lock", shared=True):
        assert h.codex_background("start", 0)
        status = h.read_update_file(h.instance_home("codex") / "last.json")
        assert status["bridge_active"] and status["staged"]
    # Withdrawing auto-install while pending must cancel on idle.
    h.atomic_json(h.instance_home("codex") / "policy.json", {"policy": "remind"})
    assert not h.codex_background("idle", 0)
