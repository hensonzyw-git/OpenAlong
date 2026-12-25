"""Offline publisher and real standalone installers. No user data or network."""

import importlib.util
import json
import shutil
import sys
import time
import tomllib
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest
import sign_agent_release as publisher
from cryptography.hazmat.primitives.asymmetric import rsa
from sign_agent_release import make_release, sign, trust_set, write_set

from personal_open_platform.hub import (
    agent_setup,
    daily_rules,
    openalong_connect,
)
from personal_open_platform.hub import (
    plugin_update as u,
)
from personal_open_platform.hub.release_info import (
    PRODUCT_VERSION,
    distribution,
    release_info,
)
from personal_open_platform.hub.setup_site import all_assets

WEB = "https://site.invalid"
RESOURCE = "https://mcp.example.invalid/mcp/"


def next_patch(version):
    major, minor, patch = u.version_tuple(version)
    return f"{major}.{minor}.{patch + 1}"


PACKAGE = agent_setup.VERSION
NEXT_PACKAGE = next_patch(PACKAGE)


def set_build_version(patch, version):
    patch.setattr(publisher, "PRODUCT_VERSION", version)
    patch.setattr(agent_setup, "VERSION", version)
    patch.setattr(daily_rules, "DAILY_VERSION", version)


@pytest.fixture(scope="module")
def keys():
    return [
        rsa.generate_private_key(public_exponent=65537, key_size=3072) for _ in range(3)
    ]


@pytest.fixture()
def sources(keys, monkeypatch, tmp_path):
    root, key, _replacement = keys
    now = int(time.time()) - 30
    trust = trust_set(root, WEB, RESOURCE, [key.public_key()], [], 1, now, now + 86400)
    pin = u.sha256_hex(trust["root.pem"])
    first = make_release(trust, pin, key, 1, now, now + 3600)
    write_set(tmp_path / "first", first)
    with monkeypatch.context() as patch:
        set_build_version(patch, NEXT_PACKAGE)
        second = make_release(
            trust, pin, key, 2, now + 1, now + 3600, prior=tmp_path / "first"
        )
        write_set(tmp_path / "second", second)
    return first, second, pin, now


def load_installer(path, monkeypatch):
    name = "isolated_" + path.parent.name.replace(".", "_")
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, name, mod)
    spec.loader.exec_module(mod)
    return mod


def getter(data, calls, expected_origin=WEB):
    def get(origin, name, limit):
        assert origin == expected_origin
        calls.append(name)
        assert 0 < len(data[name]) <= limit
        return data[name]

    return get


def test_runtime_and_distribution(sources, tmp_path, monkeypatch):
    root = Path(__file__).resolve().parents[1]
    pyproject = tomllib.loads((root / "pyproject.toml").read_text())["project"]
    locked = tomllib.loads((root / "uv.lock").read_text())["package"]
    assert (
        next(x["version"] for x in locked if x["name"] == pyproject["name"])
        == PRODUCT_VERSION
        == pyproject["version"]
    )
    directory = tmp_path / "first"
    monkeypatch.delenv("OPENALONG_RELEASE_DIR", raising=False)
    assert not release_info()["released"]
    monkeypatch.setenv("OPENALONG_RELEASE_DIR", str(directory))
    assert release_info()["released"] and release_info()["sequence"] == 1
    item, meta, assets = distribution(str(directory))
    assert assets == all_assets(WEB, RESOURCE, meta["root.pem"].decode())
    assert item["package"] == agent_setup.VERSION
    assert WEB.encode() in assets["openalong.py"]
    wrong = tmp_path / "broken"
    shutil.copytree(directory, wrong)
    (wrong / agent_setup.VERSION / "openalong.py").write_bytes(b"wrong")
    with pytest.raises(ValueError, match="invalid_release_assets"):
        distribution(str(wrong))


def test_independent_trust_rotation_replay_and_revocation(
    sources, keys, monkeypatch, tmp_path
):
    first, _second, pin, now = sources
    root, key, replacement = keys
    ledger = tmp_path / "ledger"
    data = dict(first)
    monkeypatch.setattr(u, "update_get", getter(data, []))

    def latest():
        return u.latest_release(WEB, RESOURCE, data["root.pem"].decode(), ledger)

    assert latest()["sequence"] == 1
    rotated = trust_set(
        root,
        WEB,
        RESOURCE,
        [replacement.public_key()],
        [u.unique_json(first["release.json"])["key_id"]],
        2,
        now,
        now + 4000,
        prior=tmp_path / "first",
    )
    data.update(rotated)
    with pytest.raises(ValueError, match="untrusted_release_key"):
        latest()
    assert u.read_update_file(ledger)["trust_version"] == [
        2,
        u.sha256_hex(rotated["trust.json"]),
    ]
    for invalid in (
        first,
        trust_set(
            root,
            WEB,
            RESOURCE,
            [key.public_key()],
            [],
            2,
            now,
            now + 4500,
            prior=tmp_path / "first",
        ),
    ):
        data.update(invalid)
        with pytest.raises(ValueError, match="rollback_or_equivocation"):
            latest()
    data.update(
        make_release(
            rotated, pin, replacement, 2, now + 1, now + 3500, prior=tmp_path / "first"
        )
    )
    assert latest()["sequence"] == 2
    data["release.json"] += b" "
    with pytest.raises(ValueError, match="signature"):
        latest()
    data["trust.sig"] = bytes(384)
    with pytest.raises(ValueError, match="signature"):
        latest()


def test_release_rollback_foreign_source_and_changed_package(
    sources, keys, monkeypatch, tmp_path
):
    first, second, _pin, now = sources
    root, key, _ = keys
    data = dict(second)
    monkeypatch.setattr(u, "update_get", getter(data, []))
    ledger = tmp_path / "ledger"

    def latest():
        return u.latest_release(WEB, RESOURCE, first["root.pem"].decode(), ledger)

    assert latest()["package"] == NEXT_PACKAGE
    data.update(first)
    with pytest.raises(ValueError, match="rollback"):
        latest()
    changed = u.unique_json(second["release.json"])
    changed["files"]["openalong.py"]["size"] += 1
    changed.update(sequence=3, bundle=u.sha256_hex(u.canonical(changed["files"])))
    data["release.json"], data["release.sig"] = sign(key, changed)
    with pytest.raises(ValueError, match="same_version_different_bundle"):
        latest()
    changed.update(origin="https://other.invalid")
    data["release.json"], data["release.sig"] = sign(key, changed)
    with pytest.raises(ValueError, match="wrong_release_instance"):
        latest()
    data.update(
        trust_set(root, WEB, RESOURCE, [key.public_key()], [], 1, now, now + 4500)
    )
    monkeypatch.setattr(u, "SYSTEM_OPENSSL", tmp_path / "missing")
    with pytest.raises(ValueError, match="verifier_unavailable"):
        latest()


@pytest.fixture
def profile(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    for name in (
        "CODESPACES",
        "SSH_CONNECTION",
        "REMOTE_CONTAINERS",
        "CODEX_CLOUD_ENVIRONMENT",
    ):
        monkeypatch.delenv(name, raising=False)
    for env, path in (("CODEX_HOME", ".codex"), ("CLAUDE_CONFIG_DIR", ".claude")):
        (home / path).mkdir()
        monkeypatch.setenv(env, str(home / path))
    monkeypatch.setattr(shutil, "which", lambda name: name)
    return home


def native(host, home, mode):
    calls = []
    registry = home / ".openalong/setup" / host
    codex = home / ".codex/config.toml"
    config = home / ".claude"
    config.joinpath("plugins").mkdir(exist_ok=True)

    cache = home / ".codex/plugins/cache" / agent_setup.MARKET
    plugins = {}

    def save_codex(registered=True):
        text = (
            f'[marketplaces.openalong-local]\nsource="{registry}"\n'
            if registered
            else ""
        )
        if mode == "existing":
            text += f'[mcp_servers.openalong]\nurl="{RESOURCE}"\n'
        for name, enabled in plugins.items():
            text += f'[plugins."{name}"]\nenabled={str(enabled).lower()}\n'
        codex.write_text(text)

    def write(active, enabled=True):
        if host == "codex":
            if active:
                plugins[agent_setup.PLUGIN] = enabled
            else:
                plugins.pop(agent_setup.PLUGIN, None)
            save_codex()
        else:
            (config / "plugins/known_marketplaces.json").write_text(
                json.dumps({"openalong-local": {"source": {"path": str(registry)}}})
            )
            (config / "plugins/installed_plugins.json").write_text(
                json.dumps(
                    {
                        "plugins": {agent_setup.PLUGIN: [{"scope": "user"}]}
                        if active
                        else {}
                    }
                )
            )
            (config / "settings.json").write_text(
                json.dumps(
                    {"enabledPlugins": {agent_setup.PLUGIN: enabled} if active else {}}
                )
            )

    if mode == "existing":
        if host == "codex":
            codex.write_text(f'[mcp_servers.openalong]\nurl="{RESOURCE}"\n')
        else:
            (config / ".claude.json").write_text(
                json.dumps({"mcpServers": {"openalong": {"url": RESOURCE}}})
            )

    def hook(name, *args):
        assert host == name
        calls.append(args)
        if host == "claude":
            write(args[0] != "marketplace")
            return
        if args[0] == "marketplace":
            if args[1] == "remove":
                assert not plugins
            save_codex(registered=args[1] == "add")
            return
        action, plugin = args
        assert plugin in (agent_setup.PLUGIN, agent_setup.HOOK_PLUGIN)
        package = plugin.split("@")[0]
        target = cache / package
        if action == "add":
            src = registry / "plugins" / package
            manifest = json.loads((src / ".codex-plugin/plugin.json").read_text())
            assert manifest["name"] == package
            if target.exists():
                shutil.rmtree(target)
            shutil.copytree(src, target / manifest["version"])
            plugins[plugin] = True
        else:
            assert action == "remove"
            del plugins[plugin]
            if target.exists():
                shutil.rmtree(target)
        save_codex()

    return registry, calls, hook, write


@pytest.mark.parametrize("host", ["codex", "claude"])
@pytest.mark.parametrize("automatic", [False, True])
def test_pre_rules_upgrade_leaves_personal_instructions_alone(
    host, automatic, keys, profile, monkeypatch, tmp_path
):
    """Recreate the 0.3.0 signed receipt and absence of any rule management consent."""
    root, key, _ = keys
    now = int(time.time()) - 30
    trust = trust_set(root, WEB, RESOURCE, [key.public_key()], [], 1, now, now + 86400)
    pin = u.sha256_hex(trust["root.pem"])
    with monkeypatch.context() as patch:
        set_build_version(patch, "0.3.0")
        previous = make_release(trust, pin, key, 1, now, now + 3600)
    write_set(tmp_path / "previous", previous)
    current = make_release(
        trust, pin, key, 2, now + 1, now + 3600, prior=tmp_path / "previous"
    )
    write_set(tmp_path / "current", current)
    old = load_installer(tmp_path / "previous/0.3.0/openalong.py", monkeypatch)
    new = load_installer(tmp_path / "current" / PACKAGE / "openalong.py", monkeypatch)
    registry, _, hook, _ = native(host, profile, "existing")
    for mod, data in ((old, previous), (new, current)):
        monkeypatch.setattr(mod, "invoke", hook)
        monkeypatch.setattr(mod, "update_get", getter(data, []))
        monkeypatch.setattr(
            mod.daily_rules,
            "_daily_confirm",
            lambda *a, **kw: pytest.fail("unexpected rule consent request"),
        )
    codex = profile / ".codex/AGENTS.md"
    claude = profile / ".claude/CLAUDE.md"
    codex.write_text("Personal instructions.\n")
    old.lifecycle("install", host, trust_root=pin)
    old.lifecycle("settings", host, policy="auto")
    receipt = u.read_update_file(registry / "receipt.json")
    assert receipt["version"] == "0.3.0"
    assert old.compatible_update(receipt, u.unique_json(current["release.json"]))
    assert new.lifecycle("update", host, automatic=automatic)["status"] == "updated"
    report = new.lifecycle("doctor", host)
    assert report["installed_version"] == PACKAGE and report["update_policy"] == "auto"
    assert report["daily_rules"]["installed_version"] is None
    assert codex.read_text() == "Personal instructions.\n" and not claude.exists()


def signed_rule_update(sources, keys, monkeypatch, tmp_path, text, *, expanded=False):
    first, _, pin, now = sources
    # Modify the candidate source before signing. The manifest schema, permissions,
    # hooks and targets stay unchanged, even for a change in rule behavior.
    generation = daily_rules.DAILY_GENERATION + int(expanded)
    module = tmp_path / "candidate_rules.py"
    module.write_text(
        Path(daily_rules.__file__).read_text()
        + f"\nDAILY_GENERATION = {generation}\n"
        + f"DAILY_TEXT += {text!r} + '\\n'\n"
    )
    with monkeypatch.context() as patch:
        set_build_version(patch, NEXT_PACKAGE)
        patch.setattr(daily_rules, "__file__", str(module))
        return make_release(
            first, pin, keys[1], 2, now + 1, now + 3600, prior=tmp_path / "first"
        )


@pytest.mark.parametrize(
    "host,relative",
    [
        ("antigravity", ".gemini/config/rules/openalong-daily.md"),
        ("grok-build", ".cursor/rules/openalong-daily.mdc"),
    ],
)
def test_signed_standalone_rules_apply_then_recover_offline(
    host, relative, sources, keys, profile, tmp_path, monkeypatch
):
    first, _, pin, _ = sources
    upgraded = signed_rule_update(sources, keys, monkeypatch, tmp_path, "New wording.")
    write_set(tmp_path / "upgrade", upgraded)
    target = profile / relative
    confirmations = []

    def accept(view, operation, origin, signed, adopt):
        assert view["host"] == host and origin == WEB and signed and not adopt
        confirmations.append(operation)
        return True

    def run(installer, operation, trust=pin):
        args = SimpleNamespace(
            host=host,
            operation="preview",
            source=WEB,
            trust_root=trust,
            confirm=False,
            adopt=False,
            plan_digest=None,
        )
        args.plan_digest = installer.manual_rules(args)["plan_digest"]
        args.operation, args.confirm = operation, True
        return installer.manual_rules(args)

    for directory, files, version in (
        ("first", first, daily_rules.DAILY_VERSION),
        ("upgrade", upgraded, next_patch(daily_rules.DAILY_VERSION)),
    ):
        release = u.unique_json(files["release.json"])
        package = tmp_path / directory / release["package"]
        installer = load_installer(package / "openalong.py", monkeypatch)
        assert installer.VERSION == release["package"]
        assert installer.daily_rules.DAILY_VERSION == version
        calls = []
        monkeypatch.setattr(installer, "update_get", getter(files, calls))
        monkeypatch.setattr(installer.daily_rules, "_daily_confirm", accept)
        with pytest.raises(ValueError, match="confirm_root_fingerprint"):
            run(installer, "apply", "invalid")
        assert not calls
        applied = run(installer, "apply")
        assert set(calls) == {"trust.json", "trust.sig", "release.json", "release.sig"}
        assert (
            applied["status"] == "applied" and applied["installed_version"] == version
        )
        assert target.read_text() == installer.daily_rules.daily_template(
            host, managed=True
        )
        if directory == "first":
            original = target.read_bytes()

    assert target.read_bytes() != original and b"New wording." in target.read_bytes()
    (package / installer.CONNECTOR).unlink()
    monkeypatch.setattr(
        installer, "update_get", lambda *a: pytest.fail("unexpected network access")
    )
    for action in ("rollback", "remove"):
        with pytest.raises(ValueError, match="confirm_root_fingerprint"):
            run(installer, action, "invalid")
        result = run(installer, action)
        if action == "rollback":
            assert result["status"] == "rolled_back" and result["paused"]
            assert result["installed_version"] == daily_rules.DAILY_VERSION
            assert target.read_bytes() == original
        else:
            assert result["status"] == "removed" and not target.exists()
    assert confirmations == ["apply", "apply", "rollback", "remove"]
    assert not (profile / ".openalong/setup").exists()


@pytest.mark.parametrize(
    "host,automatic,expanded",
    [("codex", True, False), ("claude", True, True), ("codex", False, False)],
)
def test_signed_update_honors_rule_generation_and_plugin_only_request(
    host, automatic, expanded, sources, keys, profile, tmp_path, monkeypatch
):
    first, _, pin, _ = sources
    old = load_installer(tmp_path / "first" / PACKAGE / "openalong.py", monkeypatch)
    registry, _, hook, _ = native(host, profile, "existing")
    monkeypatch.setattr(old, "invoke", hook)
    monkeypatch.setattr(old, "update_get", getter(first, []))
    old.lifecycle("install", host, trust_root=pin)
    old.lifecycle("settings", host, policy="auto")
    target = profile / (".codex/AGENTS.md" if host == "codex" else ".claude/CLAUDE.md")
    target.write_text("My own instructions.\n")
    binding = {"origin": WEB, "resource": RESOURCE, "publisher": old.ROOT_PEM}
    rules = old.daily_rules
    monkeypatch.setattr(rules, "_daily_confirm", lambda *args, **kwargs: True)
    preview = rules.manage_rules(host, "preview", **binding)
    rules.manage_rules(
        host, "apply", **binding, plan_digest=preview["plan_digest"], confirm=True
    )
    original = target.read_bytes()
    assert rules.DAILY_TEXT.encode() in original

    version = next_patch(rules.DAILY_VERSION)
    generation = rules.DAILY_GENERATION + int(expanded)
    text = "Automatically save new categories." if expanded else "Clarified guidance."
    signed = signed_rule_update(
        sources, keys, monkeypatch, tmp_path, text, expanded=expanded
    )
    monkeypatch.setattr(old, "update_get", getter(signed, []))
    receipt = u.read_update_file(registry / "receipt.json")
    staged = old.check_updates(host, receipt, event="start", hint=2)
    new = load_installer(Path(staged["candidate"]), monkeypatch)
    monkeypatch.setattr(new, "invoke", hook)
    monkeypatch.setattr(new, "update_get", getter(signed, []))
    monkeypatch.setattr(
        new.daily_rules,
        "_daily_confirm",
        lambda *a, **kw: pytest.fail("unexpected prompt"),
    )
    result = new.lifecycle("update", host, automatic=automatic)
    assert result["status"] == "updated"
    report = new.lifecycle("doctor", host)
    assert report["installed_version"] == NEXT_PACKAGE
    status = report["daily_rules"]
    assert status["available_version"] == version
    assert status["available_generation"] == generation
    if automatic and not expanded:
        assert status["installed_version"] == version
        assert text in target.read_text()
        assert target.read_text().startswith("My own instructions.\n")
    else:
        assert status["installed_version"] == rules.DAILY_VERSION
        assert target.read_bytes() == original
    if expanded:
        assert result["daily_rules"]["status"] == status["status"] == "review_required"
        assert status["installed_generation"] == rules.DAILY_GENERATION
        assert report["local_status"] == "needs_attention"
        assert "待你确认" in new.notify_update(host)
        new.run_background(host, "start")
        assert not new.notify_update(host) and target.read_bytes() == original
        monkeypatch.setattr(new, "_daily_confirm", lambda *args: True)
        new.manage_rules(
            host, "apply", **binding, plan_digest=status["plan_digest"], confirm=True
        )
        assert new.rule_report(host)["installed_version"] == NEXT_PACKAGE
        assert not new.notify_update(host)


@pytest.mark.parametrize("host", ["codex", "claude"])
@pytest.mark.parametrize("mode", ["existing", "bridge"])
def test_upgrade_from_legacy_and_next_release(
    host, mode, profile, sources, tmp_path, monkeypatch
):
    first, second, pin, _ = sources
    registry, calls, hook, write = native(host, profile, mode)
    a = load_installer(tmp_path / "first" / PACKAGE / "openalong.py", monkeypatch)
    b = load_installer(tmp_path / "second" / NEXT_PACKAGE / "openalong.py", monkeypatch)
    traffic = []
    server = dict(first)
    for mod in (a, b):
        monkeypatch.setattr(mod, "invoke", hook)
        monkeypatch.setattr(mod, "update_get", getter(server, traffic))
    monkeypatch.setattr(sys, "platform", "darwin")
    assert a.lifecycle("update", host)["status"] in ("remote_only", "not_installed")
    assert not calls
    # Test both 0.1.0 receipt variants without importing old code.
    registry.mkdir(parents=True)
    registry.parent.chmod(0o700)
    plugin = registry / "plugins/openalong"
    plugin.mkdir(parents=True)
    (plugin / "openalong.py").write_text(
        'VERSION = "0.1.0"\nURL = '
        + repr(RESOURCE)
        + '\nraise RuntimeError("never import")'
    )
    if mode == "bridge":
        with zipfile.ZipFile(registry / agent_setup.CONNECTOR, "w") as archive:
            archive.writestr(
                "client/openalong_connect.py",
                (
                    "RESOURCE = "
                    + repr(RESOURCE)
                    + '\nORIGIN = RESOURCE.removesuffix("/mcp/")'
                    if host == "claude"
                    else 'ORIGIN = "https://mcp.example.invalid"'
                ),
            )
        (plugin / ".mcp.json").write_text(
            json.dumps(
                {
                    "mcpServers": {
                        "openalong": {
                            "args": [
                                "-I",
                                str(registry / agent_setup.CONNECTOR),
                                "serve",
                                "--host",
                                host,
                            ]
                        }
                    }
                }
            )
        )
    receipt = registry / "receipt.json"
    receipt.write_text(
        json.dumps(
            {
                "version": "0.1.0",
                **({"resource": RESOURCE} if host == "claude" else {}),
                "host": host,
                "connection": mode,
                "files": a.hashes(registry),
            }
        )
    )
    write(True)
    with pytest.raises(ValueError, match="confirm_original_source"):
        a.lifecycle("update", host, approve_changes=True)
    with pytest.raises(ValueError, match="confirm_root"):
        a.lifecycle(
            "update", host, source=WEB, trust_root="unknown", approve_changes=True
        )
    assert not calls
    options = {"source": WEB, "trust_root": pin}
    if host == "codex":
        with pytest.raises(ValueError, match="review_changed_permissions_and_hooks"):
            a.lifecycle("update", host, **options)
        assert not calls and json.loads(receipt.read_text())["version"] == "0.1.0"
        options["approve_changes"] = True
    assert a.lifecycle("update", host, **options)["status"] == "updated"
    migration = (
        [("add", a.PLUGIN), ("add", a.HOOK_PLUGIN)]
        if host == "codex"
        else [("update", a.PLUGIN)]
    )
    assert calls == migration
    assert a.lifecycle("update", host)["status"] == "already_installed"
    old = json.loads(receipt.read_text())
    assert old["origin"] == WEB and old["resource"] == RESOURCE and old["publisher"]
    assert old["connection"] == mode and old["files"] == a.hashes(registry)
    assert a.lifecycle("check", host)["result"] == "current"
    assert a.lifecycle("settings", host)["update_policy"] == "remind"
    traffic.clear()
    server.update(second)
    assert a.check_updates(host, old, event="start")["result"] == "available"
    assert len(traffic) == 4
    assert a.check_updates(host, old, event="bridge", hint=2)["result"] == "available"
    assert a.notify_update(host) and not a.notify_update(host)
    traffic.clear()
    a.check_updates(host, old, event="bridge", hint=2)
    assert not traffic
    a.lifecycle("settings", host, policy="auto")
    assert "candidate" not in a.lifecycle("check", host)
    assert calls == migration
    with pytest.raises(ValueError, match="automatic_updates_disabled"):
        a.lifecycle("settings", host, policy="remind")
        b.lifecycle("update", host, automatic=True)
    a.lifecycle("settings", host, policy="auto")
    last = a.instance_home(host) / "last.json"
    last.unlink()
    staged = a.check_updates(host, old, event="bridge")
    assert staged["staged"] and "candidate" not in staged
    assert calls == migration
    ready = a.check_updates(host, old, event="start")
    candidate = load_installer(Path(ready["candidate"]), monkeypatch)
    monkeypatch.setattr(candidate, "update_get", getter(server, traffic))
    monkeypatch.setattr(candidate, "invoke", hook)
    if mode == "bridge":
        with (
            a.update_lock(a.update_home(host) / "bridge.lock", shared=True),
            pytest.raises(ValueError, match="update_busy"),
        ):
            candidate.lifecycle("update", host, automatic=True)
    assert candidate.lifecycle("update", host, automatic=True)["status"] == "updated"
    assert (
        candidate.lifecycle("update", host, automatic=True)["status"]
        == "already_installed"
    )
    expected = migration + [("add" if host == "codex" else "update", a.PLUGIN)]
    assert calls == expected
    assert candidate.lifecycle("settings", host)["loaded_version"] is None
    with pytest.raises(ValueError, match="plugin_downgrade"):
        a.lifecycle("update", host)
    write(True, False)
    assert candidate.lifecycle("update", host)["status"] == "disabled"
    assert calls == expected


@pytest.fixture
def codex_upgrade(sources, profile, monkeypatch, tmp_path):
    first, second, pin, _ = sources
    registry, calls, invoke, _ = native("codex", profile, "existing")
    old = load_installer(tmp_path / "first" / PACKAGE / "openalong.py", monkeypatch)
    new = load_installer(
        tmp_path / "second" / NEXT_PACKAGE / "openalong.py", monkeypatch
    )
    for installer, release in ((old, first), (new, second)):
        monkeypatch.setattr(installer, "invoke", invoke)
        monkeypatch.setattr(installer, "update_get", getter(release, []))
    old.lifecycle("install", "codex", trust_root=pin)
    old.lifecycle("settings", "codex", policy="auto")
    assert calls == [
        ("marketplace", "add", str(registry)),
        ("add", old.PLUGIN),
        ("add", old.HOOK_PLUGIN),
    ]
    calls.clear()
    return SimpleNamespace(
        old=old,
        new=new,
        calls=calls,
        invoke=invoke,
        registry=registry,
        receipt=registry / "receipt.json",
        cache=profile / ".codex/plugins/cache" / old.MARKET,
        config=profile / ".codex/config.toml",
        marker=old.update_home("codex") / "transaction.json",
    )


def test_codex_disabled_component_stays_disabled(codex_upgrade, monkeypatch):
    state = codex_upgrade
    old, new = state.old, state.new
    contents = state.config.read_text()
    section = f'[plugins."{old.HOOK_PLUGIN}"]\nenabled='
    assert section + "true" in contents
    disabled = contents.replace(section + "true", section + "false")
    state.config.write_text(disabled)
    before = state.receipt.read_bytes()
    assert (
        new.lifecycle("update", "codex", approve_changes=True)["status"] == "disabled"
    )
    monkeypatch.setattr(old, "update_get", lambda *a: pytest.fail("disabled check"))
    old.run_background("codex", "start")
    assert state.config.read_text() == disabled
    assert state.receipt.read_bytes() == before
    assert not state.calls and not state.marker.exists()


def test_codex_update_does_not_replace_edited_cache_or_restore_removed_hook(
    codex_upgrade,
):
    state = codex_upgrade
    receipt = u.read_update_file(state.receipt)
    script = state.cache / "openalong-hooks" / receipt["hook_revision"] / "hook.py"
    script.write_text("local edit")
    for automatic in (False, True):
        with pytest.raises(ValueError, match="edited_plugin_cache"):
            state.new.lifecycle("update", "codex", automatic=automatic)
        assert script.read_text() == "local edit" and not state.calls
    state.invoke("codex", "remove", state.old.HOOK_PLUGIN)
    with pytest.raises(ValueError, match="hook_component_missing"):
        state.new.lifecycle("update", "codex", approve_changes=True)
    assert state.calls == [("remove", state.old.HOOK_PLUGIN)]
    assert u.read_update_file(state.receipt) == receipt and not state.marker.exists()


def test_codex_two_automatic_updates_preserve_hook_package(
    codex_upgrade, sources, keys, tmp_path, monkeypatch
):
    state = codex_upgrade
    old, new = state.old, state.new
    _, second, pin, now = sources
    receipt = u.read_update_file(state.receipt)
    hooks = state.cache / "openalong-hooks" / receipt["hook_revision"]
    source_hooks = state.registry / "plugins/openalong-hooks"
    originals = old.hashes(hooks)
    assert set(originals) == {
        ".codex-plugin/plugin.json",
        "hooks/hooks.json",
        "hook.py",
    }
    assert originals == old.hashes(source_hooks)

    def hook_files():
        # A byte-for-byte rewrite would still replace or touch trusted files.
        snapshot = {}
        for root in (source_hooks, hooks):
            for name in originals:
                path = root / name
                stat = path.stat()
                snapshot[path] = (stat.st_ino, stat.st_mtime_ns)
        return snapshot

    original_files = hook_files()
    assert receipt["hook_digest"] and receipt["hook_revision"] == old.HOOK_REVISION
    initial_config = state.config.read_bytes()
    # Release 2 increments the product version. Release 3 also updates the skill.
    version = next_patch(NEXT_PACKAGE)
    with monkeypatch.context() as patch:
        set_build_version(patch, version)
        module = tmp_path / "updated_agent_setup.py"
        source = Path(agent_setup.__file__).read_text()
        text = "Synthetic business feature."
        module.write_text(
            source.replace(
                "def digest(value):", f"SKILL += {text!r}\n\ndef digest(value):"
            )
        )
        patch.setattr(agent_setup, "__file__", str(module))
        patch.setattr(agent_setup, "SKILL", agent_setup.SKILL + text)
        third = make_release(
            second, pin, keys[1], 3, now + 2, now + 3600, prior=tmp_path / "second"
        )
    write_set(tmp_path / "third", third)
    latest = load_installer(tmp_path / "third" / version / "openalong.py", monkeypatch)
    monkeypatch.setattr(latest, "invoke", state.invoke)
    for previous, installer, release in ((old, new, second), (new, latest, third)):
        for mod in (previous, installer):
            monkeypatch.setattr(mod, "update_get", getter(release, []))
        current = u.read_update_file(state.receipt)
        found = previous.check_updates("codex", current, event="start")
        assert (
            Path(found["candidate"]).read_bytes()
            == Path(installer.__file__).read_bytes()
        )
        assert (
            installer.lifecycle("update", "codex", automatic=True)["status"]
            == "updated"
        )
        updated = u.read_update_file(state.receipt)
        assert updated["version"] == installer.VERSION
        assert updated["hook_revision"] == receipt["hook_revision"]
        assert updated["hook_digest"] == receipt["hook_digest"]
        assert old.hashes(source_hooks) == old.hashes(hooks) == originals
        assert hook_files() == original_files
        backup = state.registry.with_name("codex.previous") / "plugins/openalong-hooks"
        assert old.hashes(backup) == originals
        assert all(
            not (backup / name).samefile(source_hooks / name) for name in originals
        )
        assert state.config.read_bytes() == initial_config
    assert state.calls == [("add", old.PLUGIN)] * 2
    skill = state.cache / "openalong" / version / "skills/openalong/SKILL.md"
    assert text in skill.read_text()


def test_codex_command_change_requires_consent_even_at_same_revision(
    codex_upgrade, monkeypatch
):
    state = codex_upgrade
    old, new = state.old, state.new
    previous = u.read_update_file(state.receipt)
    hook_path = "plugins/openalong-hooks/hooks/hooks.json"
    # Selecting a different interpreter changes the executable command.
    monkeypatch.setattr(sys, "executable", str(Path.home() / "other python"))
    for options in (
        {},
        {"automatic": True},
        {"automatic": True, "approve_changes": True},
    ):
        with pytest.raises(ValueError, match="review_changed_permissions_and_hooks"):
            new.lifecycle("update", "codex", **options)
        assert not state.calls and not state.marker.exists()
        assert u.read_update_file(state.receipt) == previous
    assert new.lifecycle("update", "codex", approve_changes=True)["status"] == "updated"
    current = u.read_update_file(state.receipt)
    assert current["hook_revision"] == previous["hook_revision"]
    assert current["hook_digest"] != previous["hook_digest"]
    assert current["files"][hook_path] != previous["files"][hook_path]
    assert state.calls == [("add", old.PLUGIN), ("add", old.HOOK_PLUGIN)]


@pytest.mark.parametrize("revision", ["unchanged", "next", "rollback"])
def test_codex_signed_hook_change_blocks_automatic_installation(
    codex_upgrade, sources, keys, tmp_path, monkeypatch, revision
):
    state = codex_upgrade
    old = state.old
    first, _, pin, now = sources
    previous = u.read_update_file(state.receipt)
    target = {
        "unchanged": old.HOOK_REVISION,
        "next": next_patch(old.HOOK_REVISION),
        "rollback": "0.0.1",
    }[revision]
    # A signed change to the hook program, with the same host events and permissions.
    with monkeypatch.context() as patch:
        set_build_version(patch, NEXT_PACKAGE)
        patch.setattr(agent_setup, "HOOK_REVISION", target)
        patch.setattr(
            agent_setup, "CHECK_SCOPE", agent_setup.CHECK_SCOPE + " New check."
        )
        signed = make_release(
            first, pin, keys[1], 2, now + 1, now + 3600, prior=tmp_path / "first"
        )
    write_set(tmp_path / "alternate", signed)
    candidate = load_installer(
        tmp_path / "alternate" / NEXT_PACKAGE / "openalong.py", monkeypatch
    )
    monkeypatch.setattr(candidate, "invoke", state.invoke)
    for mod in (old, candidate):
        monkeypatch.setattr(mod, "update_get", getter(signed, []))
    assert old.HOOK_CODE != candidate.HOOK_CODE
    for event in ("bridge", "start"):
        result = old.check_updates("codex", previous, event=event)
        assert result["result"] == "review_required"
        assert not result["staged"] and "candidate" not in result
    for automatic in (True, False):
        with pytest.raises(ValueError, match="review_changed_permissions_and_hooks"):
            candidate.lifecycle("update", "codex", automatic=automatic)
    assert state.calls == [] and u.read_update_file(state.receipt) == previous
    if revision == "rollback":
        with pytest.raises(ValueError, match="hook_downgrade"):
            candidate.lifecycle("update", "codex", approve_changes=True)
        assert state.calls == [] and u.read_update_file(state.receipt) == previous
        return
    result = candidate.lifecycle("update", "codex", approve_changes=True)
    assert result["status"] == "updated"
    assert state.calls == [("add", old.PLUGIN), ("add", old.HOOK_PLUGIN)]
    updated = u.read_update_file(state.receipt)
    assert updated["hook_revision"] == target
    assert updated["hook_digest"] != previous["hook_digest"]
    assert (
        state.cache / "openalong-hooks" / target / "hook.py"
    ).read_text() == candidate.HOOK_CODE


@pytest.fixture
def legacy_codex(codex_upgrade):
    state = codex_upgrade
    old = state.old
    # Recreate a signed-source installation with the pre-split directory layout.
    state.invoke("codex", "remove", old.HOOK_PLUGIN)
    root = state.registry / "plugins"
    plugin = root / "openalong"
    (plugin / "hooks").mkdir()
    (plugin / "hooks/hooks.json").write_bytes(
        old.plugin_files("claude")["hooks/hooks.json"].replace(
            b"--host claude", b"--host codex"
        )
    )
    shutil.rmtree(root / "openalong-hooks")
    market = state.registry / ".agents/plugins/marketplace.json"
    index = u.read_update_file(market)
    index["plugins"] = index["plugins"][:1]
    u.atomic_json(market, index)
    legacy = u.read_update_file(state.receipt)
    del legacy["hook_revision"], legacy["hook_digest"]
    legacy["files"] = old.hashes(state.registry)
    u.atomic_json(state.receipt, legacy)
    state.invoke("codex", "add", old.PLUGIN)
    state.calls.clear()
    return state, legacy


@pytest.mark.parametrize("relative", ["openalong.py", "hooks/hooks.json"])
def test_codex_migration_keeps_local_edits_in_legacy_cache(legacy_codex, relative):
    state, legacy = legacy_codex
    cached = state.cache / "openalong" / legacy["version"] / relative
    source = state.registry / "plugins/openalong" / relative
    assert cached.read_bytes() == source.read_bytes()
    cached.write_text("user's local changes")
    with pytest.raises(ValueError, match="edited_plugin_cache"):
        state.new.lifecycle("update", "codex", approve_changes=True)
    assert not state.calls and not state.marker.exists()
    assert cached.read_text() == "user's local changes"
    assert u.read_update_file(state.receipt) == legacy
    assert state.old.hashes(state.registry) == legacy["files"]


def test_codex_legacy_migration_interrupted_after_main_activation(
    legacy_codex, profile, monkeypatch
):
    state, legacy = legacy_codex
    old, new = state.old, state.new
    checkpoint = profile / ".openalong/checks/codex.sqlite"
    checkpoint.parent.mkdir(exist_ok=True)
    checkpoint.write_bytes(b"synthetic checkpoint")
    instructions = profile / ".codex/AGENTS.md"
    instructions.write_text("Keep my instructions.")
    for options in (
        {},
        {"automatic": True},
        {"automatic": True, "approve_changes": True},
    ):
        with pytest.raises(ValueError, match="review_changed_permissions_and_hooks"):
            new.lifecycle("update", "codex", **options)
        assert u.read_update_file(state.receipt) == legacy
        assert not state.calls and not state.marker.exists()

    def interrupt(host, *args):
        if args == ("add", new.HOOK_PLUGIN):
            assert not list(state.cache.rglob("hooks.json"))
            raise OSError("interrupted between components")
        state.invoke(host, *args)

    with monkeypatch.context() as patch:
        patch.setattr(new, "invoke", interrupt)
        with pytest.raises(OSError, match="between components"):
            new.lifecycle("update", "codex", approve_changes=True)
    assert state.marker.exists() and state.calls == [("add", old.PLUGIN)]
    assert (
        u.read_update_file(state.registry.parent / "codex.previous/receipt.json")
        == legacy
    )
    with pytest.raises(ValueError, match="check_native_plugin_before_recovery"):
        new.lifecycle("update", "codex", automatic=True)
    with pytest.raises(ValueError, match="review_changed_permissions_and_hooks"):
        new.lifecycle("update", "codex")
    assert state.marker.exists() and state.calls == [("add", old.PLUGIN)]
    result = new.lifecycle("update", "codex", approve_changes=True)
    assert result["status"] == "recovered"
    assert not state.marker.exists()
    assert state.calls == [("add", old.PLUGIN), ("add", old.HOOK_PLUGIN)]
    assert new.lifecycle("settings", "codex")["update_policy"] == "auto"
    assert u.read_update_file(state.receipt)["version"] == NEXT_PACKAGE
    assert len(list(state.cache.rglob("hooks.json"))) == 1
    assert checkpoint.read_bytes() == b"synthetic checkpoint"
    assert instructions.read_text() == "Keep my instructions."


def test_automatic_checks_offline_privacy_and_scope(
    sources, keys, monkeypatch, tmp_path, profile
):
    _first, second, _pin, _now = sources
    key = keys[1]
    a = load_installer(tmp_path / "first" / PACKAGE / "openalong.py", monkeypatch)
    data = dict(second)
    changed = u.unique_json(second["release.json"])
    changed.update(permissions=["extra-scope"], security=True)
    data["release.json"], data["release.sig"] = sign(key, changed)
    calls = []
    monkeypatch.setattr(a, "update_get", getter(data, calls))
    receipt = {
        "publisher": a.ROOT_PEM,
        "origin": WEB,
        "resource": RESOURCE,
        "host": "codex",
        "connection": "existing",
        "version": PACKAGE,
    }
    u.atomic_json(a.instance_home("codex") / "policy.json", {"policy": "auto"})
    result = a.check_updates("codex", receipt, event="start")
    assert result["result"] == "review_required" and not result["staged"]
    assert set(calls) == {"trust.json", "trust.sig", "release.json", "release.sig"}
    calls.clear()

    def offline(*args):
        calls.append(args)
        raise OSError("offline")

    monkeypatch.setattr(a, "update_get", offline)
    with pytest.raises(OSError):
        a.check_updates("codex", receipt)
    assert a.check_updates("codex", receipt, event="start")["result"] == "unknown"
    assert len(calls) == 2
    with (
        a.update_lock(a.update_home("codex") / "check.lock"),
        pytest.raises(ValueError, match="busy"),
        a.update_lock(a.update_home("codex") / "check.lock"),
    ):
        pass


def test_header_only_hint(monkeypatch, tmp_path):
    client = openalong_connect.Bridge("codex", tmp_path, None)
    received = []
    monkeypatch.setattr(client, "access", lambda: "fake")
    monkeypatch.setattr(client, "check_version", received.append)
    reply = openalong_connect.MCPReply(
        id=1, jsonrpc="2.0", result={"OpenAlong-Release": "evil"}
    )
    monkeypatch.setattr(openalong_connect, "post", lambda *_: reply)
    client.send({"id": 1})
    reply.sequence = 7
    client.send({"id": 1})
    assert received == [0, 7]


def test_no_install_on_duplicate_or_tampered_files(
    sources, profile, monkeypatch, tmp_path
):
    first, second, pin, _ = sources
    registry, calls, hook, _ = native("codex", profile, "existing")
    a = load_installer(tmp_path / "first" / PACKAGE / "openalong.py", monkeypatch)
    b = load_installer(tmp_path / "second" / NEXT_PACKAGE / "openalong.py", monkeypatch)
    for mod, data in ((a, first), (b, second)):
        monkeypatch.setattr(mod, "invoke", hook)
        monkeypatch.setattr(mod, "update_get", getter(data, []))
    assert a.lifecycle("install", "codex", trust_root=pin)["status"] == "installed"
    assert a.lifecycle("install", "codex")["status"] == "already_installed"
    assert calls == [
        ("marketplace", "add", str(registry)),
        ("add", a.PLUGIN),
        ("add", a.HOOK_PLUGIN),
    ]
    local = tmp_path / ".codex/config.toml"
    local.parent.mkdir()
    local.write_text('[mcp_servers.openalong]\nurl="https://second.invalid/mcp/"\n')
    with pytest.raises(ValueError, match="duplicate_openalong_connection"):
        b.lifecycle("update", "codex")
    local.unlink()
    old = registry / "plugins/openalong/openalong.py"
    backup = old.read_bytes()
    old.write_text("user edited")
    with pytest.raises(ValueError, match="edited"):
        b.lifecycle("update", "codex")
    assert old.read_text() == "user edited"
    old.write_bytes(backup)
    installer = tmp_path / "second" / NEXT_PACKAGE / "openalong.py"
    installer.write_bytes(installer.read_bytes() + b"\n")
    with pytest.raises(ValueError, match="checksum"):
        b.lifecycle("update", "codex")
    assert len(calls) == 3 and old.read_bytes() == backup


def test_claude_update_recovery_and_loaded_evidence(
    sources, profile, monkeypatch, tmp_path
):
    first, second, pin, _ = sources
    registry, calls, hook, _ = native("claude", profile, "existing")
    a = load_installer(tmp_path / "first" / PACKAGE / "openalong.py", monkeypatch)
    b = load_installer(tmp_path / "second" / NEXT_PACKAGE / "openalong.py", monkeypatch)
    for mod, data in ((a, first), (b, second)):
        monkeypatch.setattr(mod, "invoke", hook)
        monkeypatch.setattr(mod, "update_get", getter(data, []))
    a.lifecycle("install", "claude", trust_root=pin)
    marker = a.update_home("claude") / "transaction.json"
    old = json.loads((registry / "receipt.json").read_text())
    a.atomic_json(marker, {"old": old, "phase": "prepared", "new": {}})
    registry.rename(registry.parent / "claude.previous")
    a.recover_update(registry, "claude")
    assert old == json.loads((registry / "receipt.json").read_text())

    def interrupt(*args):
        raise RuntimeError("crash during native activation")

    monkeypatch.setattr(b, "invoke", interrupt)
    with pytest.raises(RuntimeError):
        b.lifecycle("update", "claude")
    assert b.lifecycle("settings", "claude")["pending"]
    assert b.lifecycle("doctor", "claude")["local_status"] == "needs_attention"
    assert "更新中断" in b.notify_update("claude") and not b.notify_update("claude")
    with pytest.raises(ValueError, match="check_native_plugin"):
        b.lifecycle("update", "claude")
    assert old == json.loads(
        (registry.parent / "claude.previous/receipt.json").read_text()
    )
    assert len(calls) == 2
    with monkeypatch.context() as patch:
        started = []
        patch.setattr(
            b.subprocess, "Popen", lambda command, **kwargs: started.append(command)
        )
        b.observe_hook("claude", {"hook_event_name": "SessionStart"})
        assert started[0][-2:] == ["--event", "start"]
    assert b.lifecycle("doctor", "claude")["loaded_version"] == NEXT_PACKAGE
    assert b.lifecycle("doctor", "claude")["verified_version"] is None
    b.observe_hook(
        "claude",
        {
            "hook_event_name": "PostToolUse",
            "tool_name": "mcp__openalong__project_list",
            "tool_response": {"structuredContent": {"projects": []}},
        },
    )
    assert b.lifecycle("doctor", "claude")["verified_version"] == NEXT_PACKAGE
    assert b.lifecycle("update", "claude")["status"] == "already_installed"
    assert not marker.exists() and len(calls) == 2


@pytest.mark.parametrize("phase", ["prepared", "activating"])
def test_interrupted_upgrade_preserves_retry_or_explicit_removal(
    sources, profile, monkeypatch, tmp_path, phase
):
    first, second, pin, _ = sources
    registry, calls, hook, _ = native("codex", profile, "existing")
    a = load_installer(tmp_path / "first" / PACKAGE / "openalong.py", monkeypatch)
    b = load_installer(tmp_path / "second" / NEXT_PACKAGE / "openalong.py", monkeypatch)
    for mod, data in ((a, first), (b, second)):
        monkeypatch.setattr(mod, "invoke", hook)
        monkeypatch.setattr(mod, "update_get", getter(data, []))
    a.lifecycle("install", "codex", trust_root=pin)
    marker = a.update_home("codex") / "transaction.json"
    old = (registry / "receipt.json").read_bytes()
    save = b.atomic_json

    def interrupt(path, data):
        if path == marker and data["phase"] == "activating":
            raise OSError("simulated interruption before native command")
        save(path, data)

    def failed(*args):
        raise b.subprocess.TimeoutExpired("native", 60)

    with monkeypatch.context() as patch:
        if phase == "prepared":
            patch.setattr(b, "atomic_json", interrupt)
        else:
            patch.setattr(b, "invoke", failed)
        with pytest.raises((OSError, b.subprocess.TimeoutExpired)):
            b.lifecycle("update", "codex")
    assert len(calls) == 3
    if phase == "prepared":
        assert not marker.exists() and (registry / "receipt.json").read_bytes() == old
        assert b.lifecycle("update", "codex")["status"] == "updated"
        assert len(calls) == 4 and calls[-1] == ("add", a.PLUGIN)
    else:
        assert marker.exists() and len(calls) == 3
        assert b.lifecycle("settings", "codex")["pending"]
        assert b.lifecycle("doctor", "codex")["local_status"] == "needs_attention"
        assert "更新中断" in b.notify_update("codex") and not b.notify_update("codex")
        assert "uninstall --host codex" in b.lifecycle("settings", "codex")["recovery"]
        with monkeypatch.context() as patch:
            patch.setattr(b, "invoke", failed)
            with pytest.raises(b.subprocess.TimeoutExpired):
                b.lifecycle("uninstall", "codex")
        assert marker.exists()
        assert b.lifecycle("uninstall", "codex")["status"] == "uninstalled"
        assert set(calls[-3:-1]) == {("remove", a.PLUGIN), ("remove", a.HOOK_PLUGIN)}
        assert calls[-1] == ("marketplace", "remove", a.MARKET)
        assert not registry.exists()
        assert not marker.exists()


def bind_codex_bridge(registry, version, monkeypatch):
    """Use the exact entry point digest pinned by the standalone connector."""
    path = registry / "plugins/openalong-hooks/hook.py"
    digest = u.sha256_hex(path.read_bytes())
    with zipfile.ZipFile(registry / agent_setup.CONNECTOR) as bundle:
        connector = bundle.read("client/openalong_connect.py").decode()
        assert f"CODEX_HOOK_SHA256 = {digest!r}" in connector.splitlines()
    monkeypatch.setattr(openalong_connect, "CODEX_HOOK_SHA256", digest)
    monkeypatch.setattr(openalong_connect, "PACKAGE_VERSION", version)
    monkeypatch.setattr(openalong_connect, "RESOURCE", RESOURCE)
    return path


@pytest.mark.parametrize("worker", ["installer", "hook"])
def test_running_bridge_stages_once_and_installs_after_clean_exit(
    sources, profile, monkeypatch, tmp_path, capsys, worker
):
    first, second, pin, _ = sources
    host = "codex"
    registry, calls, hook, _ = native(host, profile, "bridge")
    a = load_installer(tmp_path / "first" / PACKAGE / "openalong.py", monkeypatch)
    b = load_installer(tmp_path / "second" / NEXT_PACKAGE / "openalong.py", monkeypatch)
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(a, "invoke", hook)
    monkeypatch.setattr(a, "update_get", getter(first, []))
    a.lifecycle("install", host, trust_root=pin)
    a.lifecycle("settings", host, policy="auto")
    traffic = []
    for mod in (a, b):
        monkeypatch.setattr(mod, "invoke", hook)
        monkeypatch.setattr(mod, "update_get", getter(second, traffic))
    idle = []
    entry = bind_codex_bridge(registry, a.VERSION, monkeypatch)
    monkeypatch.setattr(sys, "dont_write_bytecode", True)
    packaged = load_installer(entry, monkeypatch)
    monkeypatch.setattr(packaged, "update_get", getter(second, traffic))
    monkeypatch.setattr(openalong_connect, "LocalKeychain", lambda _: None)
    monkeypatch.setattr(sys, "argv", ["bridge", "serve", "--host", host])
    launch = a.subprocess.run

    def run(cmd, *args, **kwargs):
        if "--automatic" not in cmd:
            return launch(cmd, *args, **kwargs)
        assert cmd[:2] == [sys.executable, "-I"]
        assert cmd[3:] == ["update", "--host", host, "--automatic"]
        selected = Path(cmd[2])
        assert selected.is_relative_to(a.instance_home(host))
        assert selected.read_bytes() == Path(b.__file__).read_bytes()
        candidate = load_installer(selected, monkeypatch)
        monkeypatch.setattr(candidate, "invoke", hook)
        monkeypatch.setattr(candidate, "update_get", getter(second, traffic))
        result = candidate.lifecycle("update", host, automatic=True)
        assert result["status"] == "updated"

    def background(event, hint=0):
        if worker == "hook":
            return packaged.codex_background(event, hint)
        return a.run_background(host, event, hint=hint)

    def serve(self):
        background("start", hint=2)
        count = len(traffic)
        assert count and "桥接" in a.notify_update(host)
        background("start")
        assert len(traffic) == count + 4 and len(calls) == 3
        # Another session leaves first. Our shared lock must still prevent installation.
        background("idle")
        assert len(calls) == 3
        with pytest.raises(ValueError, match="update_busy_bridge"):
            b.lifecycle("update", host)
        # Exercise the packaged CLI's error filtering and guidance, both
        # with an explicit host and with a host selected by local detection.
        with monkeypatch.context() as cli:
            cli.setattr(b, "detect", lambda: {"host": host})
            for args in (["--host", host], []):
                cli.setattr(sys, "argv", ["openalong.py", "update", *args])
                assert b.main() == 1
                reply = json.loads(capsys.readouterr().out)
                assert reply["reason"] == "update_busy_bridge"
                assert "独立终端" in reply["next"]
                assert f"update --host {host}" in reply["next"]
        assert (
            json.loads((registry / "receipt.json").read_text())["version"] == a.VERSION
        )

    monkeypatch.setattr(openalong_connect.Bridge, "serve", serve)
    # Do not intercept the OpenSSL subprocess used by the signature checks.
    real_popen = a.subprocess.Popen

    def spawn(command, *args, **kwargs):
        if "--event" not in command:
            return real_popen(command, *args, **kwargs)
        assert command == [
            sys.executable,
            "-I",
            str(entry),
            "--event",
            "idle",
            "--hint",
            "0",
        ]
        idle.append(command[command.index("--event") + 1])

    monkeypatch.setattr(a.subprocess, "Popen", spawn)
    monkeypatch.setattr(a.subprocess, "run", run)
    assert openalong_connect.main() == 0
    assert idle == ["idle"]
    assert background(idle[0], 0)
    assert len(calls) == 4 and calls[-1] == ("add", a.PLUGIN)
    assert json.loads((registry / "receipt.json").read_text())["version"] == b.VERSION


def test_reject_tampered_partial_and_expired_metadata(
    sources, keys, monkeypatch, tmp_path
):
    first, _, _, now = sources
    live = u.unique_json(first["release.json"])
    trust = u.unique_json(first["trust.json"])
    modified = dict(first)
    modified[f"{PACKAGE}/openalong.py"] = b"not the right installer"
    monkeypatch.setattr(u, "update_get", getter(modified, []))
    with pytest.raises(ValueError, match="checksum"):
        u.fetch_components(live, tmp_path)
    assert not (tmp_path / "openalong.py").exists()
    with pytest.raises(ValueError, match="expired"):
        u.verify_release(
            first["release.json"], first["release.sig"], trust, at=now + 3600
        )
    del live["files"]["openalong.py"]
    raw, sig = sign(keys[1], live)
    with pytest.raises(ValueError, match="invalid_release"):
        u.verify_release(raw, sig, trust)
    with pytest.raises(ValueError, match="duplicate"):
        u.unique_json(b'{"key":1,"key":2}')


def test_static_site_isolation_and_signed_downloads(sources, tmp_path, monkeypatch):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from personal_open_platform.hub import setup_site, website

    first, _, pin, _ = sources
    monkeypatch.setenv("OPENALONG_RELEASE_DIR", str(tmp_path / "first"))
    app = FastAPI()
    setup_site.mount_install(app, website.env, WEB, RESOURCE)
    client = TestClient(app, base_url=WEB)
    assert pin in client.get("/install.md").text
    for name, data in first.items():
        assert client.get("/downloads/" + name).content == data
    for name in (
        f"{NEXT_PACKAGE}/openalong.py",
        f"{PACKAGE}/receipt.json",
        f"{PACKAGE}/trust.json",
        f"{PACKAGE}/unknown.zip",
    ):
        assert client.get("/downloads/" + name).status_code == 404
    with pytest.raises(ValueError, match="wrong_release_instance"):
        setup_site.mount_install(
            FastAPI(), website.env, "https://second.invalid", RESOURCE
        )
    with pytest.raises(ValueError, match="wrong_release_instance"):
        setup_site.mount_install(
            FastAPI(), website.env, WEB, "https://second.invalid/mcp/"
        )


def test_service_only_release_updates_every_marker(sources, monkeypatch, tmp_path):
    first, second, _, _ = sources
    old = u.unique_json(first["release.json"])
    new = u.unique_json(second["release.json"])
    assert old["bundle"] != new["bundle"]
    assert new["history"][-1]["version"] == old["product"]
    installers = []
    for release, target, folder in (
        (old, PACKAGE, "first"),
        (new, NEXT_PACKAGE, "second"),
    ):
        assert release["product"] == release["package"] == target
        app = load_installer(tmp_path / folder / target / "openalong.py", monkeypatch)
        assert app.DAILY_VERSION == app.VERSION == target
        assert all(f" v{target} " in app.daily_template(h) for h in app.DAILY_HOSTS)
        installers.append(app)
    prior, current = installers
    assert prior.DAILY_TEXT == current.DAILY_TEXT
    assert prior.DAILY_GENERATION == current.DAILY_GENERATION
    path = "hooks/hooks.json"
    assert prior.plugin_files("claude")[path] == current.plugin_files("claude")[path]
    prefix = "plugins/openalong-hooks/"

    def hooks(app):
        assert path not in app.plugin_files("codex")
        return {
            k: v for k, v in app.marketplace("codex").items() if k.startswith(prefix)
        }

    assert len(hooks(prior)) == 3
    assert hooks(prior) == hooks(current)


def test_release_version_mismatch_is_not_signed(sources, keys, tmp_path, monkeypatch):
    first, second, pin, now = sources
    monkeypatch.setattr(publisher, "PRODUCT_VERSION", NEXT_PACKAGE)
    with pytest.raises(ValueError, match="release_version_mismatch"):
        make_release(
            first, pin, keys[1], 2, now + 10, now + 3600, prior=tmp_path / "first"
        )
    monkeypatch.setattr(publisher, "PRODUCT_VERSION", PACKAGE)
    original = {name: first[f"{PACKAGE}/{name}"] for name in u.UPDATE_FILES}
    for name in u.UPDATE_FILES:
        wrong = {**original, name: second[f"{NEXT_PACKAGE}/{name}"]}
        with pytest.raises(ValueError, match="release_version_mismatch"):
            publisher.verify_versions(wrong, RESOURCE)
    monkeypatch.setattr(agent_setup, "SKILL", "modified content")
    with pytest.raises(ValueError, match="same_version_different_bundle"):
        make_release(
            first, pin, keys[1], 2, now + 10, now + 3600, prior=tmp_path / "first"
        )


def codex_hook_identity(installer):
    files = installer.codex_hook_files(installer.HOOK_CODE, sys.executable)
    return {
        "hook_revision": installer.HOOK_REVISION,
        "hook_digest": installer.hook_digest(files),
    }


def test_two_instances_only_receive_their_own_release(
    sources, keys, monkeypatch, tmp_path, profile
):
    first, latest, _, now = sources
    other = "https://second.invalid"
    other_resource = other + "/mcp/"
    issuer = keys[2]
    signer = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    trust = trust_set(
        issuer, other, other_resource, [signer.public_key()], [], 1, now, now + 86400
    )
    unchanged = make_release(
        trust, u.sha256_hex(trust["root.pem"]), signer, 1, now, now + 3600
    )
    write_set(tmp_path / "unchanged", unchanged)
    folders = set()
    for directory, original, release, origin in (
        ("first", first, latest, WEB),
        ("unchanged", unchanged, unchanged, other),
    ):
        old = u.unique_json(original["release.json"])
        installer = load_installer(
            tmp_path / directory / old["package"] / "openalong.py", monkeypatch
        )
        host = "codex"
        folder = installer.instance_home(host)
        assert folder not in folders
        folders.add(folder)
        u.atomic_json(folder / "policy.json", {"policy": "auto"})
        receipt = {
            "publisher": installer.ROOT_PEM,
            "origin": origin,
            "resource": old["resource"],
            "connection": "existing",
            "version": old["package"],
            "bundle": old["bundle"],
            "host": host,
            **codex_hook_identity(installer),
        }
        calls = []

        monkeypatch.setattr(installer, "update_get", getter(release, calls, origin))
        state = installer.check_updates(host, receipt, event="start")
        if directory == "first":
            assert state["result"] == "available" and state["staged"]
            assert installer.notify_update(host)
        else:
            assert state["result"] == "current" and not state["staged"]
            assert not installer.notify_update(host)
            assert set(calls) == {
                "trust.json",
                "trust.sig",
                "release.json",
                "release.sig",
            }
            # Cached status never supplies a path to execute.
            u.atomic_json(folder / "last.json", {**state, "candidate": "unverified"})
            assert "candidate" not in installer.check_updates(
                host, receipt, event="start"
            )


def test_check_interval_and_recovery_after_failed_download(
    sources, profile, tmp_path, monkeypatch
):
    first, next_release, _, _ = sources
    installer = load_installer(
        tmp_path / "first" / PACKAGE / "openalong.py", monkeypatch
    )
    host = "codex"
    folder = installer.instance_home(host)
    cache = folder / "last.json"
    receipt = {
        "publisher": installer.ROOT_PEM,
        "origin": WEB,
        "resource": RESOURCE,
        "host": host,
        "connection": "existing",
        "version": PACKAGE,
        "bundle": u.unique_json(first["release.json"])["bundle"],
        **codex_hook_identity(installer),
    }
    calls = []
    monkeypatch.setattr(installer, "update_get", getter(first, calls))
    assert installer.check_updates(host, receipt, event="start")["result"] == "current"
    assert len(calls) == 4
    calls.clear()
    assert (
        installer.check_updates(host, receipt, event="bridge", hint=1)["result"]
        == "current"
    )
    assert not calls
    # Manual checks bypass the regular interval without enabling installation.
    assert installer.check_updates(host, receipt)["result"] == "current"
    assert len(calls) == 4
    calls.clear()

    last_success = u.read_update_file(cache)["last_success"]

    def offline(*args):
        calls.append(args)
        raise OSError("offline")

    monkeypatch.setattr(installer, "update_get", offline)
    denied = installer.check_updates(host, receipt, event="bridge", hint=2)
    assert denied["result"] == "unknown" and denied["last_success"] == last_success
    assert installer.check_updates(host, receipt, event="start")["result"] == "unknown"
    assert len(calls) == 2
    calls.clear()
    u.atomic_json(folder / "policy.json", {"policy": "auto"})

    def interrupted(origin, name, limit):
        if name.endswith(".pyz"):
            raise OSError("partial download")
        return getter(next_release, calls)(origin, name, limit)

    monkeypatch.setattr(installer, "update_get", interrupted)
    failed = installer.check_updates(host, receipt, event="bridge", hint=2)
    assert failed["result"] == "unknown" and not failed["staged"]
    assert not list(folder.rglob("openalong.py"))
    monkeypatch.setattr(installer, "update_get", getter(next_release, calls))
    retry = installer.check_updates(host, receipt, event="bridge", hint=2)
    assert retry["staged"] and "candidate" not in retry
    ready = installer.check_updates(host, receipt, event="start")
    assert ready["result"] == "available" and Path(ready["candidate"]).is_file()
    assert not (installer.update_home(host) / "transaction.json").exists()


def test_revocations_survive_newer_root_signed_trust(
    sources, keys, monkeypatch, tmp_path
):
    first, _, pin, now = sources
    root, _, successor = keys
    revoked = u.unique_json(first["release.json"])["key_id"]
    rotated = trust_set(
        root,
        WEB,
        RESOURCE,
        [successor.public_key()],
        [revoked],
        2,
        now,
        now + 4000,
        prior=tmp_path / "first",
    )
    server = {**first, **rotated}
    calls = []
    monkeypatch.setattr(u, "update_get", getter(server, calls))
    ledger = tmp_path / "ledger.json"

    def check():
        return u.latest_release(WEB, RESOURCE, first["root.pem"].decode(), ledger)

    # The new revocation must persist even before a replacement release exists.
    with pytest.raises(ValueError, match="untrusted_release_key"):
        check()
    assert u.read_update_file(ledger)["revoked"] == [revoked]
    before = ledger.read_bytes()
    # Simulate a valid root signature made by an outdated publisher that
    # forgot the prior revocation and reinstated the old signing key.
    stale = u.unique_json(first["trust.json"])
    stale["trust_version"] = 3
    server["trust.json"], server["trust.sig"] = sign(root, stale)
    calls.clear()
    with pytest.raises(ValueError, match="trust_revocation_rollback"):
        check()
    assert calls == ["trust.json", "trust.sig"]
    assert ledger.read_bytes() == before
    legacy = u.read_update_file(ledger)
    del legacy["revoked"]
    u.atomic_json(ledger, legacy)
    with pytest.raises(ValueError, match="trust_revocation_rollback"):
        check()
    server.update(rotated)
    with pytest.raises(ValueError, match="untrusted_release_key"):
        check()
    assert ledger.read_bytes() == before
    write_set(tmp_path / "rotated", rotated)
    good = trust_set(
        root,
        WEB,
        RESOURCE,
        [successor.public_key()],
        [revoked],
        3,
        now,
        now + 4500,
        prior=tmp_path / "rotated",
    )
    server.update(
        make_release(
            good, pin, successor, 2, now + 1, now + 3600, prior=tmp_path / "first"
        )
    )
    assert check()["sequence"] == 2
    assert u.read_update_file(ledger)["revoked"] == [revoked]


def test_trust_cli_requires_authenticated_previous_revocations(
    sources, keys, tmp_path, monkeypatch
):
    import sign_agent_release as publisher
    from cryptography.hazmat.primitives import serialization

    first, _, _, now = sources
    root, _, replacement = keys
    secret = tmp_path / "test-root.key"
    secret.touch(mode=0o600)
    secret.write_bytes(
        root.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    allowed = tmp_path / "replacement.pem"
    allowed.write_text(publisher.public(replacement.public_key()))
    removed = u.unique_json(first["release.json"])["key_id"]

    def issue(number, *extra):
        output = tmp_path / f"trust-{number}"
        monkeypatch.setattr(
            sys,
            "argv",
            [
                "sign_agent_release.py",
                "trust",
                "--key",
                str(secret),
                "--origin",
                WEB,
                "--resource",
                RESOURCE,
                "--number",
                str(number),
                "--allow-key",
                str(allowed),
                "--expires",
                str(now + 7200),
                "--output",
                str(output),
                *map(str, extra),
            ],
        )
        publisher.main()
        return output

    with pytest.raises(ValueError, match="previous_trust_required"):
        issue(2)
    second = issue(2, "--previous", tmp_path / "first", "--revoke", removed)
    with pytest.raises(ValueError, match="invalid_trust_sequence"):
        issue(4, "--previous", second, "--revoke", removed)
    with pytest.raises(ValueError, match="trust_revocation_rollback"):
        issue(3, "--previous", second)
    assert not (tmp_path / "trust-3").exists()
    third = issue(3, "--previous", second, "--revoke", removed)
    assert u.unique_json((third / "trust.json").read_bytes())["revoked"] == [removed]
    (third / "trust.sig").write_bytes(bytes(384))
    with pytest.raises(ValueError, match="invalid_release_signature"):
        issue(4, "--previous", third, "--revoke", removed)


def test_bridge_retries_failed_check_and_coalesces_successful_hints(
    profile, sources, tmp_path, monkeypatch
):
    first, _, pin, _ = sources
    host = "codex"
    registry, _, hook, _ = native(host, profile, "bridge")
    installer = load_installer(
        tmp_path / "first" / PACKAGE / "openalong.py", monkeypatch
    )
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(installer, "invoke", hook)
    monkeypatch.setattr(installer, "update_get", getter(first, []))
    installer.lifecycle("install", host, trust_root=pin)
    entry = bind_codex_bridge(registry, PACKAGE, monkeypatch)
    launched = []
    status = None

    def spawn(command, **kwargs):
        assert command[:-1] == [
            sys.executable,
            "-I",
            str(entry),
            "--event",
            "bridge",
            "--hint",
        ]
        launched.append(command[-1])
        return SimpleNamespace(poll=lambda: status)

    monkeypatch.setattr(openalong_connect.subprocess, "Popen", spawn)
    bridge = openalong_connect.Bridge(host, tmp_path, None)
    bridge.check_version(5)
    bridge.check_version(5)
    assert launched == ["5"]
    status = 1
    bridge.check_version(5)
    status = 0
    bridge.check_version(5)
    bridge.check_version(6)
    assert launched == ["5", "5", "6"]
    # A matching edited receipt cannot replace the connector's pinned executable.
    entry.write_text("edited")
    bridge.check_version(7)
    receipt_file = registry / "receipt.json"
    receipt = u.read_update_file(receipt_file)
    receipt["files"]["plugins/openalong-hooks/hook.py"] = u.sha256_hex(
        entry.read_bytes()
    )
    u.atomic_json(receipt_file, receipt)
    bridge.check_version(8)
    assert launched == ["5", "5", "6"]


@pytest.mark.parametrize("host", ["codex", "claude"])
def test_current_plugin_rechecks_only_unfinished_managed_rules(
    host, profile, sources, tmp_path, monkeypatch
):
    first, second, pin, _ = sources
    registry, calls, hook, _ = native(host, profile, "existing")
    a = load_installer(tmp_path / "first" / PACKAGE / "openalong.py", monkeypatch)
    b = load_installer(tmp_path / "second" / NEXT_PACKAGE / "openalong.py", monkeypatch)
    for mod, data in ((a, first), (b, second)):
        monkeypatch.setattr(mod, "invoke", hook)
        monkeypatch.setattr(mod, "update_get", getter(data, []))
    a.lifecycle("install", host, trust_root=pin)
    a.lifecycle("settings", host, policy="auto")
    target = a._daily_path(host)
    target.write_text("Keep my personal instructions.\n")
    binding = {"origin": WEB, "resource": RESOURCE, "publisher": a.ROOT_PEM}
    monkeypatch.setattr(a, "_daily_confirm", lambda *args: True)
    a.manage_rules(
        host,
        "apply",
        **binding,
        confirm=True,
        plan_digest=a.rule_report(host)["plan_digest"],
    )
    original = target.read_bytes()
    observed = a.instance_home(host) / "observed.json"
    u.atomic_json(observed, {"version": PACKAGE, "verified": PACKAGE})
    # The plugin succeeds but a simultaneous writer holds the independent rule lock.
    with a.update_lock(profile / ".openalong/rules" / (host + ".lock")):
        updated = b.lifecycle("update", host, automatic=True)
    assert updated["status"] == "updated"
    assert updated["daily_rules"]["status"] == "needs_attention"
    activations = calls.copy()
    assert b.lifecycle("check", host)["result"] == "current"
    assert b.lifecycle("doctor", host)["local_status"] == "update_available"
    assert b.lifecycle("update", host)["status"] == "already_installed"
    assert target.read_bytes() == original
    b.lifecycle("settings", host, policy="remind")
    b.run_background(host, "start")
    assert target.read_bytes() == original
    b.lifecycle("settings", host, policy="auto")
    # A check from a second process cannot write through a stale receipt.
    receipt_file = registry / "receipt.json"
    receipt = u.read_update_file(receipt_file)
    with monkeypatch.context() as patch:

        def changed(*args, **kwargs):
            u.atomic_json(receipt_file, {**receipt, "client_cli": "changed"})
            return u.latest_release(*args, **kwargs)

        patch.setattr(u, "update_get", getter(second, []))
        patch.setattr(b, "latest_release", changed)
        b.run_background(host, "start")
    assert target.read_bytes() == original
    u.atomic_json(receipt_file, receipt)
    b.run_background(host, "start")
    assert target.read_bytes() == original.replace(
        PACKAGE.encode(), NEXT_PACKAGE.encode()
    )
    report = b.lifecycle("doctor", host)
    if host == "claude":
        assert report["local_status"] == "reload_required"
        assert report["loaded_version"] == PACKAGE
    else:
        # A pre-split observation cannot identify the currently loaded business plugin.
        assert report["local_status"] == "pending_verification"
        assert report["loaded_version"] is None and report["verified_version"] is None
    u.atomic_json(observed, {"version": NEXT_PACKAGE, "verified": NEXT_PACKAGE})
    report = b.lifecycle("doctor", host)
    if host == "codex":
        assert report["loaded_version"] is None and report["verified_version"] is None
    assert report["daily_rules"]["loaded_version"] is None
    assert report["local_status"] == "pending_verification"
    with monkeypatch.context() as patch:
        patch.setattr(b, "_daily_replace", lambda *args: pytest.fail("repeated write"))
        b.run_background(host, "start")
    assert calls == activations
    target.write_bytes(target.read_bytes().replace(b"OpenAlong managed", b"Edited"))
    edited = target.read_bytes()
    b.run_background(host, "start")
    assert target.read_bytes() == edited
    assert b.lifecycle("doctor", host)["local_status"] == "needs_attention"


def test_hint_only_for_verified_matching_hub(sources, tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from personal_open_platform.hub import entry
    from personal_open_platform.hub.store import Hub

    monkeypatch.setenv("OPENALONG_RELEASE_DIR", str(tmp_path / "first"))
    assert release_info(origin=WEB, resource=RESOURCE)["sequence"] == 1
    assert not release_info(origin="https://another.invalid")["sequence"]
    hub = Hub(tmp_path / "hub", b"r" * 32, recovery=tmp_path / "recovery")
    _, token = hub.connect("local", "Test release")
    origin = RESOURCE.removesuffix("/mcp/")
    for base, sequence in ((origin, "1"), ("https://another.invalid", None)):
        with TestClient(entry.create_entry(hub, origin=base), base_url=base) as client:
            response = client.post(
                "/mcp/",
                headers={
                    "Authorization": "Bearer " + token,
                    "Accept": "application/json, text/event-stream",
                },
                json={"id": 1, "jsonrpc": "2.0", "method": "tools/list", "params": {}},
            )
            assert response.status_code == 200
            assert response.headers.get("OpenAlong-Release") == sequence
    monkeypatch.setenv("OPENALONG_RELEASE_DIR", str(tmp_path / "second"))
    assert release_info()["sequence"] is None
    assert not release_info()["released"]


def test_signed_mixed_version_only_accepted_as_history(
    sources, keys, monkeypatch, tmp_path
):
    first, _, pin, now = sources
    mixed = dict(first)
    old = u.unique_json(first["release.json"])
    old.update(product="0.3.9", package="0.3.6")
    mixed["release.json"], mixed["release.sig"] = sign(keys[1], old)
    monkeypatch.setattr(u, "update_get", getter(mixed, []))
    with pytest.raises(ValueError, match="release_version_mismatch"):
        u.latest_release(WEB, RESOURCE, mixed["root.pem"].decode(), tmp_path / "ledger")
    write_set(tmp_path / "mixed", {name: mixed[name] for name in u.UPDATE_METADATA})
    result = make_release(
        first, pin, keys[1], 2, now + 1, now + 3600, prior=tmp_path / "mixed"
    )
    release = u.unique_json(result["release.json"])
    assert release["product"] == release["package"] == PRODUCT_VERSION
    assert release["history"][-1]["version"] == old["product"]


def test_missing_cache_expiry_rechecks_and_offline_keeps_local_actions(
    profile, sources, tmp_path, monkeypatch
):
    first, _, pin, _ = sources
    host = "codex"
    registry, _, hook, _ = native(host, profile, "existing")
    installer = load_installer(
        tmp_path / "first" / PACKAGE / "openalong.py", monkeypatch
    )
    traffic = []
    monkeypatch.setattr(installer, "invoke", hook)
    monkeypatch.setattr(installer, "update_get", getter(first, traffic))
    installer.lifecycle("install", host, trust_root=pin)
    cache = installer.instance_home(host) / "last.json"
    old = u.read_update_file(cache)
    old.pop("expires")
    old["checked"] = int(time.time())
    u.atomic_json(cache, old)
    report = installer.lifecycle("doctor", host)
    assert report["expires"] is None
    assert report["local_status"] == "pending_verification"
    traffic.clear()
    u.atomic_json(cache, {**old, "expires": None})
    receipt = u.read_update_file(registry / "receipt.json")
    assert installer.check_updates(host, receipt, event="bridge", hint=1)["expires"]
    assert len(traffic) == 4
    report.update(updates="unknown", loaded_version="0.3.6")
    assert installer.local_status(report)[0] == "reload_required"
    report["daily_rules"] = {"status": "update_available"}
    assert installer.local_status(report)[0] == "update_available"


def test_notice_only_reports_abandoned_transactions(profile, monkeypatch):
    host = "codex"
    marker = agent_setup.update_home(host) / "transaction.json"
    lock = marker.parent / "installer.lock"
    directory = agent_setup.instance_home(host)
    marker.touch()
    with u.update_lock(lock):
        assert agent_setup.notify_update(host) is None
        assert not (directory / "notified.json").exists()
    original = u.update_lock

    def finish_before_lock(path):
        if path == lock:
            marker.unlink()
            u.atomic_json(directory / "last.json", {"result": "unknown"})
        return original(path)

    monkeypatch.setattr(u, "update_lock", finish_before_lock)
    assert "核验未完成" in agent_setup.notify_update(host)
    assert not agent_setup.notify_update(host)
