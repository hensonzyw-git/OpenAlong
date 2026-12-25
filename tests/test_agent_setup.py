"""The portable installer only sees temporary client profiles and synthetic repositories."""

import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from personal_open_platform.hub import agent_setup as setup
from personal_open_platform.hub.setup_site import all_assets


def release(resource):
    return all_assets("https://site.invalid", resource, "")


def simulate_update(monkeypatch):
    major, minor, patch = setup.updates.version_tuple(setup.VERSION)
    monkeypatch.setattr(setup, "VERSION", f"{major}.{minor}.{patch + 1}")


@pytest.fixture(autouse=True)
def private_home(tmp_path, monkeypatch):
    monkeypatch.setattr(setup, "URL", "https://mcp.example.invalid/mcp/")
    monkeypatch.chdir(tmp_path)
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("CODEX_HOME", str(home / ".codex"))
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(home / ".claude"))
    for key in (
        "CODEX_THREAD_ID",
        "CODEX_CI",
        "CLAUDECODE",
        "CLAUDE_CODE_ENTRYPOINT",
        "SSH_CONNECTION",
        "REMOTE_CONTAINERS",
        "CODESPACES",
        "CODEX_CLOUD_ENVIRONMENT",
    ):
        monkeypatch.delenv(key, raising=False)
    return home


def git(root, *args):
    return subprocess.check_output(
        [
            "git",
            "-c",
            "user.email=example@example.invalid",
            "-c",
            "user.name=Example",
            "-c",
            "commit.gpgSign=false",
            *args,
        ],
        text=True,
        cwd=root,
        stderr=subprocess.PIPE,
        env={
            "HOME": str(Path.home()),
            "PATH": os.environ["PATH"],
            "GIT_CONFIG_NOSYSTEM": "1",
        },
    ).strip()


def commit(root):
    git(root, "commit", "--allow-empty", "-qm", "private fixture body")
    return git(root, "rev-parse", "HEAD")


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "projects" / "Sample Project"
    root.mkdir(parents=True)
    git(root, "init", "-q")
    git(
        root,
        "remote",
        "add",
        "origin",
        "https://alice:redacted@example.invalid/org/repo.git?a=TEST",
    )
    commit(root)
    return root


def test_project_ids_resolve_local_roots_without_reading_threads(repo):
    cfg = setup.config_dir("codex") / ".codex-global-state.json"
    cfg.parent.mkdir()
    other = repo.parent / "plain"
    other.mkdir()
    extra = repo.parent / "extra"
    extra.mkdir()
    cfg.write_text(
        json.dumps(
            {
                "project-order": ["id-2", "unmapped", "id-1"],
                "local-projects": {
                    "id-1": {"name": "private", "rootPaths": [str(repo), str(other)]},
                    "id-2": {"rootPaths": [str(other)]},
                    "id-3": {"rootPaths": [str(extra)]},
                },
                "electron-saved-workspace-roots": [str(repo)],
                "thread-project-assignments": {"private": "unused"},
            }
        )
    )
    result = setup.discover("codex", None)
    assert [row["title"] for row in result["candidates"]] == [
        other.name,
        repo.name,
        extra.name,
    ]
    assert "private" not in str(result)
    assert not result["uploaded"]
    assert setup.codex_roots({"project-order": [str(other)]}) == [str(other)]
    with pytest.raises(ValueError, match="workspace_paths_unavailable"):
        setup.codex_roots({"project-order": ["unmapped"]})


def test_discover_local_only(repo, private_home):
    worktree = repo.parent / "worktree"
    git(repo, "worktree", "add", "--detach", str(worktree))
    plain = repo.parent / "plain"
    plain.mkdir()
    cfg = setup.config_dir("codex") / ".codex-global-state.json"
    cfg.parent.mkdir()
    cfg.write_text(
        json.dumps(
            {
                "electron-saved-workspace-roots": list(
                    map(
                        str,
                        (
                            private_home,
                            repo.parent,
                            repo,
                            worktree,
                            plain,
                            plain / "missing",
                        ),
                    )
                )
            }
        )
    )
    result = setup.discover("codex", None)
    assert result["coverage"] == "saved_workspaces"
    assert result["uploaded"] is False
    assert result["skipped_or_duplicate"] == [1, 2, 4, 6]
    remote, local = result["candidates"]
    assert remote["repository_id"] == setup.remote_identity(
        "git@EXAMPLE.invalid:org/repo.git"
    )
    assert remote["repository_id"] == setup.remote_identity(
        "ssh://user@example.invalid:22/org/repo"
    )
    assert remote["repository_id"] != setup.remote_identity(
        "git@example.invalid:fork/repo"
    )
    assert local["repository_id"].startswith("workspace:")
    assert remote["last_activity"] == int(git(repo, "log", "-1", "--format=%ct"))
    assert all(
        term not in str(result)
        for term in ("redacted", "?a=", "example.invalid", str(repo.parent))
    )
    assert not (private_home / ".openalong").exists()
    git(repo, "remote", "remove", "origin")
    assert setup.repository(worktree)[1] == setup.repository(repo)[1]
    assert setup.repository(repo)[2] == "local_git"


def test_selection_and_history(repo, monkeypatch):
    assert setup.discover(None, [repo])["coverage"] == "selected"
    monkeypatch.chdir(repo)
    assert setup.discover("codex", None)["coverage"] == "current_only"
    first = git(repo, "rev-parse", "HEAD")
    latest = commit(repo)
    result = setup.history(repo, 1, None)
    assert result["more"] and result["commits"][0]["commit"] == latest
    assert "event_id" not in str(result) and "private fixture" not in str(result)
    result = setup.history(repo, 1, latest)
    assert not result["more"] and result["commits"][0]["commit"] == first
    with pytest.raises(ValueError):
        setup.history(repo, 5, "--output=other")


@pytest.mark.parametrize("host", setup.EXPORT)
def test_plugin_packages(host):
    data = setup.plugin_zip(host)
    assert data == setup.plugin_zip(host)
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        prefix = "" if host == "qwenwork" else "plugins/openalong/"
        assert (
            json.loads(z.read(prefix + ".mcp.json"))["mcpServers"]["openalong"]["url"]
            == setup.URL
        )
        assert (
            "project_context" in z.read(prefix + "skills/openalong/SKILL.md").decode()
        )
        assert all(
            str(Path.home()).encode() not in z.read(name) for name in z.namelist()
        )
        if host in setup.NATIVE:
            if host == "codex":
                assert prefix + "hooks/hooks.json" not in z.namelist()
                index = json.loads(z.read(".agents/plugins/marketplace.json"))
                assert [item["name"] for item in index["plugins"]] == [
                    "openalong",
                    "openalong-hooks",
                ]
                prefix = "plugins/openalong-hooks/"
                assert {
                    p.removeprefix(prefix) for p in z.namelist() if p.startswith(prefix)
                } == {
                    ".codex-plugin/plugin.json",
                    "hook.py",
                    "hooks/hooks.json",
                }
                manifest = json.loads(z.read(prefix + ".codex-plugin/plugin.json"))
                assert manifest["name"] == "openalong-hooks"
                assert "mcpServers" not in manifest and "skills" not in manifest
                assert (
                    index["plugins"][1]["source"]["path"] == "./plugins/openalong-hooks"
                )
                assert index["plugins"][1]["version"] == manifest["version"]
            assert set(json.loads(z.read(prefix + "hooks/hooks.json"))["hooks"]) == {
                "SessionStart",
                "PostToolUse",
                "Stop",
            }
        elif host == "workbuddy":
            assert ".codebuddy-plugin/marketplace.json" in z.namelist()
        else:
            assert ".claude-plugin/plugin.json" in z.namelist()


def test_standalone_cli(tmp_path):
    script = tmp_path / "openalong.py"
    script.write_bytes(setup.installer_bytes())

    def run(*args):
        return subprocess.run(
            [sys.executable, "-I", str(script), *args], check=False, capture_output=True
        )

    args = ("export", "--host", "qwenwork", "--output", "kit.zip")
    assert json.loads(run(*args).stdout)["reason"] == "instance_package_required"
    assert not Path("kit.zip").exists()
    script.write_bytes(release(setup.URL)["openalong.py"])
    detected = json.loads(run("detect").stdout)
    assert detected["status"] == "choose_host" and detected["resource"] == setup.URL
    assert json.loads(run("install").stdout)["status"] == "incomplete"
    invalid = run("history", "--limit", "0")
    assert (
        json.loads(invalid.stdout)["reason"] == "select_git_project_and_limit_1_to_200"
    )
    assert json.loads(run(*args).stdout)["status"] == "manual_import_required"
    assert run(*args).returncode != 0
    assert not (Path.home() / ".openalong").exists()


def test_remote_or_ambiguous_requires_explicit_target(monkeypatch):
    monkeypatch.setenv("CODEX_THREAD_ID", "thread")
    assert setup.detect()["host"] == "codex"
    monkeypatch.setenv("SSH_CONNECTION", "sample")
    assert setup.detect()["host"] is None
    monkeypatch.delenv("SSH_CONNECTION")
    monkeypatch.setenv("CLAUDECODE", "1")
    assert setup.detect()["host"] is None


def test_foreign_hook_plugin_blocks_duplicate_install(monkeypatch, private_home):
    config = setup.config_dir("codex") / "config.toml"
    config.parent.mkdir()
    original = (
        f'[mcp_servers.openalong]\nurl="{setup.URL}"\n'
        '[plugins."openalong-hooks@another-market"]\nenabled=true\n'
    )
    config.write_text(original)
    monkeypatch.setattr(
        setup, "invoke", lambda *args: pytest.fail("native registration")
    )
    with pytest.raises(ValueError, match="other_openalong_plugin_preserved"):
        setup.lifecycle("install", "codex")
    assert config.read_text() == original
    assert not (private_home / ".openalong/setup/codex").exists()


def test_never_adopt_conflicting_or_edited_install(monkeypatch, private_home):
    config = setup.config_dir("codex") / "config.toml"
    config.parent.mkdir()
    original = '[mcp_servers.openalong]\ncommand="another"\n'
    config.write_text(original)
    with pytest.raises(ValueError, match="conflict"):
        setup.lifecycle("install", "codex")
    assert config.read_text() == original
    config.write_text(f'[mcp_servers.openalong]\nurl="{setup.URL}"\n')
    assert setup.existing_mcp("codex")
    root = private_home / ".openalong" / "setup" / "codex"
    root.parent.mkdir(parents=True)
    with setup.write_bundle(root, "codex", "existing", root / setup.CONNECTOR):
        assert not (root / "plugins/openalong/.mcp.json").exists()
    old = (root / "receipt.json").read_bytes()
    simulate_update(monkeypatch)
    with (
        pytest.raises(RuntimeError),
        setup.write_bundle(root, "codex", "existing", root / setup.CONNECTOR),
    ):
        raise RuntimeError
    assert (root / "receipt.json").read_bytes() == old
    extra = root / "personal"
    extra.write_text("preserve")
    with pytest.raises(ValueError, match="edited"):
        setup.lifecycle("uninstall", "codex")
    assert extra.read_text() == "preserve"


@pytest.fixture
def run_hook(repo):
    rid = setup.repository(repo)[1]

    def send(
        evt,
        *,
        session="one",
        can_append=True,
        proactive=True,
        pid="project-id",
        result=None,
        host="codex",
        **kw,
    ):
        data = {
            "hook_event_name": evt,
            "session_id": session,
            "cwd": str(repo),
            "transcript_path": "never-read",
        }
        if evt in ("list", "context", "append", "search"):
            data.update(
                hook_event_name="PostToolUse",
                tool_name=(
                    "mcp__openalong__project_"
                    if host == "codex"
                    else "mcp__plugin_openalong_openalong__project_"
                )
                + evt,
            )
            if evt == "list" and result is None:
                result = {
                    "projects": [
                        {
                            "id": pid,
                            "bindings": [
                                {"repository_id": rid, "alias": "private name"}
                            ],
                            "can_append": can_append,
                        }
                    ],
                    "proactive": proactive,
                }
            data["tool_response"] = {"structuredContent": result}
        return setup.hook(host, {**data, **kw})

    return rid, send


@pytest.mark.parametrize("host", setup.NATIVE)
def test_missing_append_one_retry_and_resume(repo, run_hook, host):
    rid, send = run_hook
    assert rid in str(send("SessionStart", host=host))
    assert not send("list", host=host)
    sha = commit(repo)
    assert not send("Stop", host=host, stop_hook_active=True)
    answer = send("Stop", host=host)
    assert answer["decision"] == "block"
    event_id = "hook:" + hashlib.sha256((rid + "\n" + sha).encode()).hexdigest()[:24]
    assert (
        event_id in answer["reason"]
        and str(git(repo, "log", "-1", "--format=%ct")) in answer["reason"]
    )
    assert not send("Stop", host=host)
    # Offline. A failed query isn't a receipt. Recheck after a fresh authorized read.
    assert not send("list", host=host, result={"error": "offline"})
    send("SessionStart", host=host, session="two")
    assert event_id in str(send("list", host=host, session="two"))
    assert not send("list", host=host, session="two")
    assert not send(
        "append",
        host=host,
        session="two",
        tool_input={
            "project_id": "project-id",
            "repository_id": rid,
            "commit": sha,
            "mode": "automatic",
            "text": "super private",
        },
        result={"record_id": "ref", "status": "recorded"},
    )
    assert not send("Stop", host=host, session="two")
    assert not send("list", host=host, session="three")
    checkpoint = (
        Path.home()
        / ".openalong"
        / "checks"
        / f"{host}-{setup.digest(setup.URL)}.sqlite"
    )
    assert checkpoint.stat().st_mode & 0o777 == 0o600
    assert all(
        text not in checkpoint.read_bytes()
        for text in (
            b"private name",
            b"never-read",
            b"super private",
            b"private fixture",
            b"project-id",
            str(repo).encode(),
        )
    )
    next_sha = commit(repo)
    assert next_sha in send("Stop", host=host, session="two")["reason"]


@pytest.mark.parametrize("missing", ["proactive", "can_append"])
def test_disabled_permissions_and_rebinding(repo, run_hook, missing):
    rid, send = run_hook
    send("SessionStart")
    send("list")
    commit(repo)
    assert not send("list", **{missing: False})
    assert not send("Stop")
    assert not send("list")
    assert not send("Stop")
    commit(repo)
    assert not send("list", pid="different")
    assert not send("Stop")
    assert rid in str(send("SessionStart", session="new"))


def test_offer_import_once_for_a_new_repository(run_hook):
    _, send = run_hook
    send("SessionStart")
    assert not send("list", result={"error": "unavailable"})
    empty = {"projects": [], "proactive": False}
    assert "预览迁入" in str(send("list", result=empty))
    send("SessionStart", session="second")
    assert not send("list", result=empty, session="second")
    assert not send("Stop", session="second")


def test_interrupted_and_already_recorded(repo, run_hook):
    rid, send = run_hook
    send("SessionStart")
    send("list")
    sha = commit(repo)
    send("SessionStart", session="new")
    assert sha in str(send("list", session="new"))
    send(
        "search",
        session="new",
        tool_input={"project_id": "project-id"},
        result={"records": [{"repository_id": rid, "commit": sha}]},
    )
    assert not send("list", session="resume")
    assert not send("Stop", session="resume")


@pytest.mark.parametrize("interrupted", [setup.PLUGIN, setup.HOOK_PLUGIN])
def test_resume_native_failure_and_preserve_mcp(private_home, monkeypatch, interrupted):
    config = setup.config_dir("codex") / "config.toml"
    config.parent.mkdir()
    manual = f'[mcp_servers.openalong]\nurl="{setup.URL}"\n[mcp_servers.other]\ncommand="keep"\n'
    config.write_text(manual)
    folder = private_home / ".openalong" / "setup" / "codex"
    source = f"[marketplaces.{setup.MARKET}]\nsource={json.dumps(str(folder))}\n"
    installed = set()
    commands = []

    def invoke(host, *args):
        assert host == "codex"
        commands.append(args)
        if args[:2] == ("marketplace", "remove"):
            assert not installed
            config.write_text(manual)
            return
        if args[0] in ("add", "remove"):
            plugin = args[1]
            name = plugin.split("@")[0]
            cache = config.parent / "plugins/cache" / setup.MARKET / name
            if args[0] == "remove":
                installed.remove(plugin)
                shutil.rmtree(cache)
            else:
                if plugin == interrupted and commands.count(("add", plugin)) == 1:
                    raise ValueError("interrupted")
                installed.add(plugin)
                src = folder / "plugins" / name
                version = json.loads((src / ".codex-plugin/plugin.json").read_text())[
                    "version"
                ]
                shutil.copytree(src, cache / version)
        config.write_text(
            manual
            + source
            + "".join(f'[plugins."{key}"]\nenabled=true\n' for key in sorted(installed))
        )

    monkeypatch.setattr(setup, "invoke", invoke)
    monkeypatch.setattr(setup.shutil, "which", lambda name: name)
    with pytest.raises(ValueError, match="interrupted"):
        setup.lifecycle("install", "codex")
    report = setup.lifecycle("doctor", "codex")
    marker = setup.update_home("codex") / "transaction.json"
    assert marker.exists() and report["local_status"] == "needs_attention"
    if interrupted == setup.PLUGIN:
        assert report["status"] == "incomplete"
    else:
        assert setup.codex_hook_state() == "missing"
    recovered = setup.lifecycle("install", "codex")
    assert recovered["status"] == "recovered" and recovered["connection"] == "existing"
    assert not marker.exists()
    assert not (folder / "plugins/openalong/.mcp.json").exists()
    assert setup.lifecycle("install", "codex")["status"] == "already_installed"
    assert setup.lifecycle("login", "codex")["status"] == "existing_connection"
    assert setup.lifecycle("doctor", "codex")["status"] == "installed"
    assert commands == [
        ("marketplace", "add", str(folder)),
        ("add", setup.PLUGIN),
        ("add", interrupted),
        ("add", setup.HOOK_PLUGIN),
    ]
    simulate_update(monkeypatch)
    with pytest.raises(ValueError, match="review_changes"):
        setup.lifecycle("install", "codex")
    assert setup.lifecycle("update", "codex")["status"] == "updated"
    assert commands[4:] == [("add", setup.PLUGIN)]
    assert setup.lifecycle("uninstall", "codex")["status"] == "uninstalled"
    assert set(commands[5:7]) == {
        ("remove", setup.PLUGIN),
        ("remove", setup.HOOK_PLUGIN),
    }
    assert commands[7:] == [("marketplace", "remove", setup.MARKET)]
    assert setup.lifecycle("uninstall", "codex")["status"] == "not_installed"
    assert config.read_text() == manual
    assert not folder.exists()


def test_claude_user_install_ignores_project_overrides(monkeypatch, tmp_path):
    state = setup.config_dir("claude") / ".claude.json"
    state.parent.mkdir()
    project = {"mcpServers": {"openalong": {"url": setup.URL}}}
    local = {"projects": {str(Path.cwd()): project}}
    state.write_text(json.dumps(local))
    config = Path(".mcp.json")
    config.write_text(json.dumps(project))
    assert not setup.existing_mcp("claude")
    config.write_text('{"mcpServers":{"openalong":{"command":"unrelated"}}}')
    state.write_text(json.dumps({**project, **local}))
    assert setup.existing_mcp("claude")
    assert "unrelated" in config.read_text()
    monkeypatch.chdir(tmp_path / "home")
    assert setup.existing_mcp("claude")


def test_legacy_mcp_and_unsafe_target(private_home):
    config = setup.config_dir("codex") / "config.toml"
    config.parent.mkdir()
    config.write_text(
        '[mcp_servers.openalong]\ncommand="python3"\n'
        'args=["-I","-m","personal_open_platform.hub.desktop","serve","--profiles","file",'
        '"--host","codex","--name","openalong"]\n'
    )
    with pytest.raises(ValueError, match="conflict"):
        setup.existing_mcp("codex")
    previous = config.read_text()
    config.write_text(previous.replace('"file"', "123"))
    with pytest.raises(ValueError, match="conflict"):
        setup.existing_mcp("codex")
    config.write_text(previous)
    profile = private_home / "profiles.json"
    config.write_text(config.read_text().replace('"file"', json.dumps(str(profile))))
    for url in ("https://elsewhere.invalid/mcp/", setup.URL):
        profile.write_text(json.dumps({"codex": {"openalong": {"url": url}}}))
        if url == setup.URL:
            assert setup.existing_mcp("codex")
        else:
            with pytest.raises(ValueError, match="conflict"):
                setup.existing_mcp("codex")
    (private_home / ".openalong").symlink_to(
        private_home / ".codex", target_is_directory=True
    )
    with pytest.raises(ValueError, match="unsafe_setup_path"):
        setup.lifecycle("install", "codex")


def test_hook_rechecks_only_after_known_binding(repo, run_hook):
    rid, send = run_hook
    send("SessionStart")
    commit(repo)
    assert not send("Stop")
    payload = {
        "projects": [
            {
                "id": "project-id",
                "bindings": [{"repository_id": rid}],
                "can_append": True,
            }
        ],
        "proactive": False,
    }
    send(
        "list",
        tool_response={
            "structuredContent": None,
            "content": [{"type": "text", "text": json.dumps(payload)}],
        },
    )
    assert not send("Stop")
    send("list")
    sha = commit(repo)
    send(
        "append",
        tool_input={"project_id": "project-id", "repository_id": rid, "commit": sha},
        result={"status": "recorded", "record_id": "valid"},
    )
    assert not send("Stop")
    next_sha = commit(repo)
    send(
        "append",
        tool_input={
            "project_id": "project-id",
            "repository_id": rid,
            "commit": next_sha,
        },
        tool_response={
            "isError": True,
            "structuredContent": {"status": "recorded", "record_id": "bad"},
        },
    )
    assert not send("Stop")  # Failed receipt invalidated the session, not the commit.
    prompt = send("list")["hookSpecificOutput"]["additionalContext"]
    assert sha not in prompt and next_sha in prompt
    assert "拒绝" in prompt and "缺 mode" in prompt
    assert not send("Stop")


@pytest.mark.parametrize("host", setup.NATIVE)
def test_no_commit_hints_are_conditional_and_do_not_store_text(run_hook, host):
    rid, send = run_hook
    args = {"project_id": "project-id"}
    data = {"id": "project-id", "proactive": True, "can_append": True}
    private = "private plan text"

    def read(**fields):
        return send(
            "context",
            host=host,
            tool_input=args | fields,
            result=data | {"recent_records": [{"text": private}]},
        )

    send("SessionStart", host=host)
    assert not read()
    other = dict(data, id="other", bindings=[])
    bound = dict(data, bindings=[{"repository_id": rid}])
    assert not send(
        "list", host=host, result={"projects": [other, bound], "proactive": True}
    )
    assert not read(before_id="older")
    assert read() == setup.context("PostToolUse", setup.CHECK_SCOPE)
    assert "拒绝" in setup.CHECK_SCOPE and "无变化不写" in setup.CHECK_SCOPE
    for mode in ("requested", "backfill", "automatic"):
        reply = send(
            "append",
            host=host,
            tool_input=dict(args, mode=mode, kind="proposal", text=private),
            result={"status": "recorded", "record_id": "one"},
        )
        if mode == "automatic":
            assert "只核实本条" in str(reply) and setup.CHECK_SCOPE in str(reply)
            assert private not in str(reply)
        else:
            assert not reply
    assert not send("Stop", host=host)
    db = (
        Path.home()
        / ".openalong"
        / "checks"
        / f"{host}-{setup.digest(setup.URL)}.sqlite"
    )
    assert private.encode() not in db.read_bytes()
    assert not send(
        "list",
        host=host,
        result={
            "projects": [bound, dict(other, bindings=bound["bindings"])],
            "proactive": True,
        },
    )
    assert not read()


@pytest.mark.parametrize(
    ("tool", "result"),
    [
        ("context", {"id": "other", "proactive": True, "can_append": True}),
        ("context", {"id": "project-id", "proactive": False, "can_append": True}),
        ("context", {"id": "project-id", "proactive": True, "can_append": False}),
        ("append", {"status": "recorded"}),
        ("append", {"status": "recorded", "record_id": True}),
        ("append", {"error": "missing_project_append_mode"}),
        ("search", {"records": [None]}),
        ("list", {"projects": [None]}),
        ("list", {"projects": [{"id": "  ", "bindings": []}]}),
    ],
)
def test_inconclusive_result_requires_fresh_list(run_hook, tool, result):
    _, send = run_hook
    args = {"project_id": "project-id", "mode": "automatic"}
    receipt = {"status": "recorded", "record_id": "valid"}
    send("SessionStart")
    send("list")
    assert not send(tool, tool_input=args, result=result)
    assert not send("append", tool_input=args, result=receipt)
    send("list")
    assert send("append", tool_input=args, result=receipt)
    assert not send("append", tool_input=dict(args, project_id="other"), result=receipt)
    assert not send("append", tool_input=args, result=receipt)


def test_nested_failure_is_not_a_receipt_for_git_or_discussion(repo, run_hook):
    rid, send = run_hook
    send("SessionStart")
    send("list")
    args = {"project_id": "project-id", "mode": "automatic"}
    failure = {"error": "forbidden"}
    receipt = {"status": "recorded", "record_id": "saved"}
    conflicting = {
        "structuredContent": failure,
        "content": [{"type": "text", "text": json.dumps(receipt)}],
    }
    for response in (
        [{"type": "text", "text": json.dumps(failure)}],
        json.dumps({"content": [{"type": "text", "text": json.dumps(failure)}]}),
        conflicting,
    ):
        assert not send("append", tool_input=args, tool_response=response)
        assert not send("append", tool_input=args, result=receipt)
        send("list")
    sha = commit(repo)
    git_args = dict(args, repository_id=rid, commit=sha)
    assert not send("append", tool_input=git_args, tool_response=conflicting)
    assert sha in str(send("list"))
    assert not send("append", tool_input=git_args, result=receipt)
    assert not send("list", session="another")
    assert not send("Stop", session="another")


@pytest.mark.parametrize(
    ("host", "prefix", "shape"),
    [
        ("codex", "mcp__openalong__", "rpc"),
        ("codex", "mcp__openalong_cloud__", "rpc"),
        ("codex", "mcp__codex_apps__openalong__", "blocks"),
        ("codex", "mcp__codex_apps__openalong_", "rpc"),
        ("codex", "mcp__codex_apps__openalong.", "blocks"),
        ("claude", "mcp__plugin_openalong_openalong__", "text"),
    ],
)
def test_plugin_hook_protocol(repo, run_hook, host, prefix, shape):
    """Use the public host payloads, including scoped and plugin MCP names."""
    import re
    import shlex

    rid, send = run_hook
    bundle = setup.plugin_files(host)
    if host == "codex":
        assert "hooks/hooks.json" not in bundle
        hooks_bundle = setup.marketplace(host)
        hooks = json.loads(hooks_bundle["plugins/openalong-hooks/hooks/hooks.json"])[
            "hooks"
        ]
    else:
        hooks = json.loads(bundle["hooks/hooks.json"])["hooks"]
    matcher = hooks["PostToolUse"][0]["matcher"]
    assert (
        setup.daily_rules.PROJECT_RULES in bundle["skills/openalong/SKILL.md"].decode()
    )
    for name in ("project_list", "project_context", "project_append", "project_search"):
        assert re.fullmatch(matcher, prefix + name)
    assert bool(re.fullmatch(matcher, "mcp__openalong_cloud__project_list")) == (
        host == "codex"
    )
    assert not re.fullmatch(matcher, "mcp__openalong_cloud_test__project_list")
    assert not re.fullmatch(matcher, "mcp__openalong_cloud__project_list_extra")
    assert not re.fullmatch(matcher, "mcp__openalong_cloud__project_create")
    assert not re.fullmatch(matcher, "mcp__other_openalong__project_list")
    assert not re.fullmatch(matcher, "mcp__openalong_project_list")
    assert not re.fullmatch(matcher, "mcp__codex_apps__openalong_project_context_extra")
    assert not re.fullmatch(matcher, "mcp__codex_apps__openalongXproject_context")
    if host == "codex":
        assert (
            json.loads(bundle[".codex-plugin/plugin.json"])["mcpServers"]
            == "./.mcp.json"
        )
    # The plugin path can contain spaces. Never use cwd as the package root.
    root = repo.parent / "plugin cache"
    root.mkdir()
    if host == "codex":
        (root / "hook.py").write_bytes(hooks_bundle["plugins/openalong-hooks/hook.py"])
        for event in ("SessionStart", "PostToolUse", "Stop"):
            command = hooks[event][0]["hooks"][0]["command"]
            assert shlex.split(command)[1:] == ["-I", "${CLAUDE_PLUGIN_ROOT}/hook.py"]
    else:
        (root / "openalong.py").write_bytes(bundle["openalong.py"])
    command = hooks["SessionStart"][0]["hooks"][0]["command"]
    parts = [
        s.replace("${CLAUDE_PLUGIN_ROOT}", str(root)) for s in shlex.split(command)
    ]
    parts[0] = sys.executable
    reply = subprocess.check_output(
        parts,
        input=json.dumps(
            {"hook_event_name": "SessionStart", "cwd": str(repo), "session_id": "one"}
        ),
        cwd=repo,
        text=True,
    )
    assert rid in json.loads(reply)["hookSpecificOutput"]["additionalContext"]
    result = {
        "projects": [
            {
                "id": "project-id",
                "bindings": [{"repository_id": rid}],
                "can_append": True,
            }
        ],
        "proactive": True,
    }
    responses = {
        "rpc": {
            "jsonrpc": "2.0",
            "result": {"isError": False, "structuredContent": result},
        },
        "blocks": [{"type": "text", "text": json.dumps(result)}],
        "text": json.dumps({"content": [{"type": "text", "text": json.dumps(result)}]}),
    }
    assert not send(
        "list",
        host=host,
        tool_name=prefix + "project_list",
        tool_response=responses[shape],
    )
    sha = commit(repo)
    assert sha in send("Stop", host=host)["reason"]


CLOUD = "mcp__openalong_cloud__project_"


@pytest.mark.parametrize(
    "other",
    [
        "mcp__openalong__project_",
        "mcp__codex_apps__openalong__project_",
        "mcp__plugin_openalong_openalong__project_",
        "mcp__plugin:openalong:openalong__project_",
    ],
)
def test_codex_receipts_require_current_connection(repo, run_hook, other):
    rid, send = run_hook
    args = {"project_id": "project-id"}
    response = {"id": "project-id", "proactive": True, "can_append": True}

    def call(prefix, op, result=None, **extra):
        return send(op, tool_name=prefix + op, result=result, tool_input=args | extra)

    send("SessionStart")
    assert not call(CLOUD, "list")
    assert not call(other, "context", response)
    assert call(CLOUD, "context", response)
    sha = commit(repo)
    receipt = {"status": "recorded", "record_id": "ok"}
    record = {"commit": sha, "repository_id": rid}
    assert not call(other, "append", receipt, **record)
    assert not call(other, "search", {"records": [record]})
    assert sha in send("Stop")["reason"]
    assert not send("Stop")
    assert sha in str(call(other, "list"))
    assert not call(CLOUD, "context", response)
    assert call(other, "context", response)
    assert not call(other, "search", {"records": [record]})
    assert not send("Stop")
    assert sha in str(call(CLOUD, "list"))
    assert not call(CLOUD, "append", receipt, **record)
    assert not send("Stop")
    assert not call(other, "list")
    assert not call(CLOUD, "list")


def test_cloud_scope_fails_closed(repo, run_hook):
    _, send = run_hook
    args = {"project_id": "project-id"}
    ok = {"id": "project-id", "proactive": True, "can_append": True}

    def read(**changes):
        return send(
            "context", tool_name=CLOUD + "context", tool_input=args, result=ok | changes
        )

    send("SessionStart")
    send("list")
    sha = commit(repo)
    for options in (
        {"can_append": False},
        {"proactive": False},
        {"result": {"error": "offline"}},
    ):
        assert not send("list", tool_name=CLOUD + "list", **options)
        assert not read()
        assert not send("Stop")
    for bad in (
        {"id": "other"},
        {"can_append": False},
        {"proactive": False},
        {"error": "offline"},
    ):
        send("list", tool_name=CLOUD + "list")
        assert read()
        assert not read(**bad)
        assert not read()
    send("list", tool_name=CLOUD + "list")
    send("SessionStart")
    assert not read()
    assert sha in str(send("list"))
    assert not send("list", tool_name=CLOUD + "list", host="claude")
    assert not send(
        "context",
        tool_name=CLOUD + "context",
        host="claude",
        tool_input=args,
        result=ok,
    )


def test_cloud_does_not_adopt_pre_split_sessions(repo, run_hook):
    from contextlib import closing

    rid, send = run_hook
    tree = setup.digest(str(repo.resolve()) + "\n" + rid)
    owner = setup.digest("project-id\n" + rid)
    send("SessionStart")
    with closing(setup.checkpoint("codex")) as db, db:
        db.execute("UPDATE points SET owner=? WHERE worktree=?", (owner, tree))
        db.execute(
            "INSERT INTO sessions VALUES(?,?,NULL)",
            (setup.digest(tree + "\none"), owner),
        )
        db.execute("INSERT INTO pending VALUES(?,?,?)", (owner, "a" * 40, 1))
    assert not send("Stop")
    assert not send("list", tool_name=CLOUD + "list")
    assert "a" * 40 in str(send("list"))


def test_unbound_checkpoint_never_creates_local_state(private_home, monkeypatch):
    monkeypatch.setattr(setup, "URL", "")
    with pytest.raises(ValueError, match="instance_package_required"):
        setup.checkpoint("codex")
    assert not (private_home / ".openalong").exists()


def test_preserve_other_instance_and_isolate_hook_data(private_home, monkeypatch):
    root = private_home / ".openalong" / "setup" / "codex"
    root.parent.mkdir(parents=True)
    with setup.write_bundle(root, "codex", "existing", root / setup.CONNECTOR):
        pass
    initial = (root / "receipt.json").read_bytes()
    with setup.checkpoint("codex") as db:
        db.execute("INSERT INTO seen VALUES('prior')")
    db.close()
    monkeypatch.setattr(setup, "URL", "https://second.invalid/mcp/")
    for action in ("install", "login", "update", "doctor", "uninstall"):
        with pytest.raises(ValueError, match="different_instance_preserved"):
            setup.lifecycle(action, "codex")
    assert initial == (root / "receipt.json").read_bytes()
    with setup.checkpoint("codex") as db:
        assert db.execute("SELECT * FROM seen").fetchall() == []
    db.close()


def test_bridge_must_match_installer(private_home, monkeypatch):
    artifacts = release(setup.URL)
    script = private_home / "openalong.py"
    script.write_bytes(artifacts["openalong.py"])
    wrong = release("https://another.invalid/mcp/")[setup.CONNECTOR]
    monkeypatch.setattr(setup, "__file__", str(script))
    monkeypatch.setattr(setup, "__package__", "")
    monkeypatch.setattr(
        setup,
        "CONNECTOR_SHA256",
        hashlib.sha256(artifacts[setup.CONNECTOR]).hexdigest(),
    )
    source = private_home / setup.CONNECTOR
    source.write_bytes(wrong)
    root = private_home / "destination"
    with (
        pytest.raises(ValueError, match="download_matching"),
        setup.write_bundle(root, "codex", "bridge", root / setup.CONNECTOR),
    ):
        pytest.fail("wrong instance")
    assert not root.exists()
    source.write_bytes(artifacts[setup.CONNECTOR])
    with setup.write_bundle(root, "codex", "bridge", root / setup.CONNECTOR):
        assert (root / setup.CONNECTOR).read_bytes() == source.read_bytes()
