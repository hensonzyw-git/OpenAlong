"""Offline, synthetic credentials in a temporary project and isolated keychain."""

import base64
import os
import secrets
import stat
import subprocess
import sys
from pathlib import Path

import pytest
from test_macos_keychain import private_keychain

from personal_open_platform.hub import cli, deepseek
from personal_open_platform.hub import deepseek_local as local
from personal_open_platform.hub.store import Hub


def synthetic():
    return secrets.token_urlsafe(30).encode()


@pytest.fixture
def project(tmp_path, monkeypatch):
    # Never inherit an operator's project or access their macOS login keychain.
    monkeypatch.chdir(tmp_path)
    records = {}

    class Vault:
        def __init__(self, account):
            self.account = account

        def load(self):
            return records.get((self.service, self.account))

        def save(self, state):
            records[self.service, self.account] = state

        def clear(self):
            records.pop((self.service, self.account), None)

    monkeypatch.setattr(local, "LocalKeychain", Vault)
    return tmp_path / local.FILE


def test_encrypted_setup_check_rotate_and_remove(project, monkeypatch, capsys, caplog):
    first, second = synthetic(), synthetic()
    answers = iter([first, second])

    def dialog(args, **options):
        assert "with hidden answer" in args[-1]
        assert options["stdout"] == subprocess.PIPE
        assert options["stderr"] == subprocess.DEVNULL
        return subprocess.CompletedProcess(args, 0, next(answers) + b"\n")

    def invoke(action):
        monkeypatch.setattr(sys, "argv", ["deepseek_local", action])
        local.main()

    monkeypatch.setattr(subprocess, "run", dialog)
    invoke("setup")
    vault = local._vault(project)
    record = vault.load()
    assert set(record) == {"key"}
    assert len(base64.b64decode(record["key"], validate=True)) == 32
    raw = project.read_bytes()
    assert raw.startswith(local.PREFIX) and raw.endswith(b"\n")
    assert stat.S_IMODE(project.stat().st_mode) == 0o600
    assert local.load(project) == first.decode()
    invoke("check")
    with pytest.raises(SystemExit) as existing:
        invoke("setup")
    assert existing.value.code != 0 and project.read_bytes() == raw
    invoke("rotate")
    assert local.load(project) == second.decode()
    assert project.read_bytes() != raw
    out, err = capsys.readouterr()
    for value in (first, second):
        assert value not in (out + err + caplog.text + repr(record)).encode()
        for data in (raw, project.read_bytes()):
            assert value not in data and record["key"].encode() not in data
            assert value not in base64.b64decode(data[len(local.PREFIX) :])
    invoke("remove")
    assert not project.exists() and vault.load() is None
    with pytest.raises(SystemExit) as missing:
        invoke("check")
    assert missing.value.code != 0


@pytest.mark.parametrize("status", ["cancel", "empty", "invalid"])
def test_unsuccessful_input_leaves_configuration_intact(
    project, monkeypatch, capsys, status
):
    previous, answer = synthetic(), synthetic()
    local.save(project, previous)
    raw = project.read_bytes()
    response = {
        "cancel": (1, answer),
        "empty": (0, b"\n"),
        "invalid": (0, answer + b"\n" + answer),
    }[status]
    monkeypatch.setattr(sys, "argv", ["deepseek_local", "rotate"])
    monkeypatch.setattr(
        subprocess, "run", lambda *a, **kw: subprocess.CompletedProcess([], *response)
    )
    with pytest.raises(SystemExit) as exc:
        local.main()
    assert exc.value.code != 0
    out, err = capsys.readouterr()
    assert err and answer not in (out + err).encode()
    assert project.read_bytes() == raw and local.load(project) == previous.decode()


def test_copy_to_another_project_cannot_decrypt_even_with_identical_wrapping_key(
    project,
):
    local.save(project, synthetic())
    copy = project.parent / "other" / project.name
    copy.parent.mkdir()
    copy.write_bytes(project.read_bytes())
    copy.chmod(0o600)
    assert local._vault(copy).load() is None
    local._vault(copy).save(local._vault(project).load())
    with pytest.raises(local.ConfigurationError):
        local.load(copy)


def test_tampering_is_rejected_before_rotation(project):
    local.save(project, synthetic())
    blob = bytearray(base64.b64decode(project.read_bytes()[len(local.PREFIX) :]))
    blob[-1] ^= 1
    damaged = local.PREFIX + base64.b64encode(blob) + b"\n"
    project.write_bytes(damaged)
    with pytest.raises(local.ConfigurationError):
        local.load(project)
    with pytest.raises(local.ConfigurationError):
        local.save(project, synthetic(), rotate=True)
    assert project.read_bytes() == damaged


@pytest.mark.parametrize("record", [None, {}, {"key": "invalid/base64!"}])
def test_check_never_replaces_missing_or_invalid_vault_state(project, record):
    local.save(project, synthetic())
    raw = project.read_bytes()
    vault = local._vault(project)
    if record is None:
        vault.clear()
    else:
        vault.save(record)
    with pytest.raises(local.ConfigurationError):
        local.load(project)
    assert vault.load() == record and project.read_bytes() == raw


def test_private_regular_file_is_required(project):
    local.save(project, synthetic())
    project.chmod(0o640)
    with pytest.raises(local.ConfigurationError):
        local.load(project)
    project.chmod(0o600)
    target = project.rename(project.with_name("saved"))
    project.symlink_to(target)
    with pytest.raises(local.ConfigurationError):
        local.load(project)
    with pytest.raises(local.ConfigurationError):
        local.save(project, synthetic())
    assert project.is_symlink() and target.exists()


@pytest.mark.skipif(
    sys.platform != "darwin" or os.getenv("POP_TEST_MAC_KEYCHAIN") != "1",
    reason="requires opt-in disposable macOS keychain",
)
def test_native_round_trip_lock_and_removal(tmp_path, monkeypatch):
    path = tmp_path / local.FILE
    initial, new = synthetic(), synthetic()
    with private_keychain(tmp_path) as (open_account, lock, unlock):
        monkeypatch.setattr(local, "LocalKeychain", open_account)
        local.save(path, initial)
        assert local.load(path) == initial.decode()
        vault = local._vault(path)
        # The desktop login namespace must stay untouched.
        assert open_account(vault.account.decode()).load() is None
        previous = path.read_bytes()
        lock()
        try:
            with pytest.raises(local.ConfigurationError):
                local.load(path)
            with pytest.raises(local.ConfigurationError):
                local.save(path, new, rotate=True)
            with pytest.raises(local.ConfigurationError):
                local.remove(path)
            assert path.read_bytes() == previous
        finally:
            unlock()
        assert local.load(path) == initial.decode()
        local.save(path, new, rotate=True)
        assert local.load(path) == new.decode()
        local.remove(path)
        assert not path.exists() and vault.load() is None


@pytest.fixture
def platform_hub(project, monkeypatch, capsys, caplog):
    for name in ("DEEPSEEK_API_KEY", "POP_DEEPSEEK_CONFIG", "CREDENTIALS_DIRECTORY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("POP_DEEPSEEK_OWNER", local.OWNER)
    monkeypatch.setenv("POP_DEEPSEEK_ACCOUNT", local.ACCOUNT)

    def no_request(*args, **kwargs):
        pytest.fail("Setup must never contact the model")

    monkeypatch.setattr(deepseek.DeepSeek, "send", no_request)
    hub = Hub(project.parent / "hub", secrets.token_bytes(32))
    key = synthetic()
    yield hub, key
    out, err = capsys.readouterr()
    assert key not in (out + err + caplog.text).encode()
    assert "DEEPSEEK_API_KEY" not in os.environ
    with hub.db() as db:
        for table in ("model_scopes", "model_accounts", "model_tasks"):
            assert not db.execute(f"SELECT 1 FROM {table}").fetchone()
    for file in hub.path.parent.rglob("*"):
        if file.is_file():
            assert key not in file.read_bytes()


def systemd_credential(project, key, monkeypatch):
    directory = project.parent / "credentials"
    directory.mkdir(mode=0o700)
    path = directory / "openalong-deepseek"
    path.write_bytes(key)
    path.chmod(0o400)
    monkeypatch.setenv("CREDENTIALS_DIRECTORY", str(directory))
    monkeypatch.setenv("POP_DEEPSEEK_CONFIG", "systemd")
    return path


@pytest.mark.parametrize("source", ["environment", "mac", "systemd"])
def test_hub_loads_one_explicit_source(project, platform_hub, monkeypatch, source):
    hub, key = platform_hub
    if source == "environment":
        monkeypatch.setenv("DEEPSEEK_API_KEY", key.decode())
    elif source == "mac":
        local.save(project, key)
        monkeypatch.setenv("POP_DEEPSEEK_CONFIG", str(project))
    else:
        systemd_credential(project, key, monkeypatch)
    cli.configure_organizer(hub, local.OWNER, complete=True, service=None)
    assert hub.organizer.owner == local.OWNER
    assert hub.organizer.account == local.ACCOUNT
    assert hub.organizer.model == "deepseek-flash"
    assert hub.organizer.client._key == key.decode()


@pytest.mark.parametrize(
    "case",
    [
        "incomplete",
        "personal",
        "owner_mismatch",
        "unbound_owner",
        "missing_account",
        "secret_account",
        "foreign_mac_owner",
        "foreign_mac_account",
    ],
)
def test_hub_checks_target_before_keychain_access(
    project, platform_hub, monkeypatch, case
):
    hub, key = platform_hub
    local.save(project, key)
    monkeypatch.setenv("POP_DEEPSEEK_CONFIG", str(project))
    owner = local.OWNER
    if case == "owner_mismatch":
        owner = "other"
    elif case == "unbound_owner":
        monkeypatch.delenv("POP_DEEPSEEK_OWNER")
    elif case == "missing_account":
        monkeypatch.delenv("POP_DEEPSEEK_ACCOUNT")
    elif case == "secret_account":
        monkeypatch.setenv("POP_DEEPSEEK_ACCOUNT", "Bearer " + key.decode())
    elif case == "foreign_mac_owner":
        owner = "other"
        monkeypatch.setenv("POP_DEEPSEEK_OWNER", owner)
    elif case == "foreign_mac_account":
        monkeypatch.setenv("POP_DEEPSEEK_ACCOUNT", "other")
    monkeypatch.setattr(
        local, "LocalKeychain", lambda *a: pytest.fail("Unexpected keychain lookup")
    )
    cli.configure_organizer(
        hub,
        owner,
        complete=case != "incomplete",
        service="wardrobe" if case == "personal" else None,
    )
    assert hub.organizer is None


def test_systemd_credential_never_opened_by_private_service(
    project, platform_hub, monkeypatch
):
    hub, key = platform_hub
    systemd_credential(project, key, monkeypatch)
    with monkeypatch.context() as m:
        m.setattr(
            Path, "open", lambda *a, **kw: pytest.fail("Unexpected credential lookup")
        )
        cli.configure_organizer(hub, local.OWNER, complete=True, service="wardrobe")
    assert hub.organizer is None


@pytest.mark.parametrize(
    "case", ["implicit", "mixed", "relative", "missing", "corrupt"]
)
def test_unavailable_mac_source_leaves_hub_usable(
    project, platform_hub, monkeypatch, case
):
    hub, key = platform_hub
    if case != "missing":
        local.save(project, key)
    if case != "implicit":
        monkeypatch.setenv(
            "POP_DEEPSEEK_CONFIG", project.name if case == "relative" else str(project)
        )
    if case == "mixed":
        monkeypatch.setenv("DEEPSEEK_API_KEY", key.decode())
    if case == "corrupt":
        project.write_bytes(local.PREFIX + key + b"\n")
    cli.configure_organizer(hub, local.OWNER, complete=True, service=None)
    assert hub.organizer is None


@pytest.mark.parametrize(
    "case", ["mixed", "missing_directory", "missing_file", "malformed"]
)
def test_unavailable_systemd_source_leaves_hub_usable(
    project, platform_hub, monkeypatch, case
):
    hub, key = platform_hub
    path = systemd_credential(
        project, key + b" " if case == "malformed" else key, monkeypatch
    )
    if case == "mixed":
        monkeypatch.setenv("DEEPSEEK_API_KEY", key.decode())
    elif case == "missing_directory":
        monkeypatch.delenv("CREDENTIALS_DIRECTORY")
    elif case == "missing_file":
        path.unlink()
    cli.configure_organizer(hub, local.OWNER, complete=True, service=None)
    assert hub.organizer is None


@pytest.mark.parametrize("case", ["key_as_account", "malformed"])
def test_invalid_environment_leaves_hub_usable(platform_hub, monkeypatch, case):
    hub, key = platform_hub
    monkeypatch.setenv(
        "DEEPSEEK_API_KEY", key.decode() + ("\n" if case == "malformed" else "")
    )
    if case == "key_as_account":
        monkeypatch.setenv("POP_DEEPSEEK_ACCOUNT", key.decode())
    cli.configure_organizer(hub, local.OWNER, complete=True, service=None)
    assert hub.organizer is None
