"""Opt-in native storage test. Only address a disposable, non-login keychain."""

import ctypes as c
import hashlib
import io
import json
import os
import secrets
import subprocess
import sys
from contextlib import contextmanager

import httpx
import pytest

from personal_open_platform.hub.desktop import DesktopSession, serve
from personal_open_platform.hub.keychain import (
    KeychainUnavailable,
    LocalKeychain,
    check,
)

pytestmark = pytest.mark.skipif(
    sys.platform != "darwin" or os.getenv("POP_TEST_MAC_KEYCHAIN") != "1",
    reason="requires macOS and explicit isolated Keychain test",
)


def search_configuration():
    state = []
    for operation in ("list-keychains", "default-keychain"):
        check_result = subprocess.run(
            ["/usr/bin/security", operation, "-d", "user"],
            capture_output=True,
            check=False,
        )
        # A disposable home may have no default keychain before or after the test.
        state.append(
            (check_result.returncode, hashlib.sha256(check_result.stdout).digest())
        )
    return state


@contextmanager
def private_keychain(directory):
    path = os.fsencode(directory / "isolated-openalong.keychain")
    before = search_configuration()
    environment = LocalKeychain("fixture")
    api = environment.api
    chain = c.c_void_p()
    password = secrets.token_urlsafe(32).encode()
    interactive = c.c_ubyte()
    check(api.SecKeychainGetUserInteractionAllowed(c.byref(interactive)))
    check(api.SecKeychainSetUserInteractionAllowed(False))

    def open_account(account):
        vault = LocalKeychain(account)
        # Change only the chain selector on this CDLL instance, never the OS default.
        vault.api.SecKeychainCopyDefault = lambda out: api.SecKeychainOpen(path, out)
        return vault

    try:
        check(
            api.SecKeychainCreate(
                path, len(password), password, False, None, c.byref(chain)
            )
        )
        assert chain.value
        yield (
            open_account,
            lambda: check(api.SecKeychainLock(chain)),
            lambda: check(api.SecKeychainUnlock(chain, len(password), password, True)),
        )
    finally:
        try:
            if chain.value:
                check(api.SecKeychainDelete(chain))
                environment.release(chain)
        finally:
            check(api.SecKeychainSetUserInteractionAllowed(interactive.value))
            assert before == search_configuration()


def test_native_keychain_signatures():
    api = LocalKeychain("fixture").api
    for function in (
        api.SecKeychainCopyDefault,
        api.SecKeychainFindGenericPassword,
        api.SecKeychainItemFreeContent,
        api.SecKeychainItemModifyAttributesAndData,
        api.SecKeychainAddGenericPassword,
        api.SecKeychainItemDelete,
    ):
        assert function.argtypes is not None
        assert function.restype is c.c_int32


def test_native_keychain_rotation_and_lock(tmp_path, monkeypatch, capsys):
    item = {
        "issuer": "https://isolated.invalid",
        "url": "https://isolated.invalid/mcp/",
        "client_id": "fixture",
    }
    message = {"jsonrpc": "2.0", "method": "tools/list", "id": 1}
    state = {
        "access": secrets.token_urlsafe(32),
        "refresh": secrets.token_urlsafe(32),
        "installation": secrets.token_urlsafe(32),
        "expires": 0,
        "scopes": ["platform.use"],
    }
    rotated = secrets.token_urlsafe(32)
    calls = []

    def dispatch(request):
        calls.append(request.url.path)
        if request.url.path == "/oauth/token":
            return httpx.Response(
                200,
                json={
                    "access_token": "temporary",
                    "refresh_token": rotated,
                    "expires_in": 600,
                    "resource": item["url"],
                    "scope": "platform.use",
                    "token_type": "Bearer",
                },
            )
        return httpx.Response(
            200, json={"jsonrpc": "2.0", "id": 1, "result": {"tools": []}}
        )

    with (
        private_keychain(tmp_path) as (open_account, lock, unlock),
        httpx.Client(transport=httpx.MockTransport(dispatch)) as http,
    ):
        vault = open_account("codex")
        assert vault.load() is None
        vault.save(state)
        peer = open_account("antigravity")
        assert peer.load() is None
        peer.save(state)
        session = DesktopSession(item, tmp_path / "codex.lock", open_account("codex"))
        assert session.send(http, message)["result"] == {"tools": []}
        assert (
            vault.load()["refresh"] == rotated
            and vault.load()["installation"] == state["installation"]
        )
        assert peer.load() == state
        lock()
        with pytest.raises(KeychainUnavailable):
            session.send(http, message)
        monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(message) + "\n"))
        serve(item, session)
        reply = json.loads(capsys.readouterr().out)
        assert reply["error"]["message"] == KeychainUnavailable.hint
        assert calls == ["/oauth/token", "/mcp/"]
        unlock()
        session.send(http, message)
        assert calls == ["/oauth/token", "/mcp/", "/mcp/"]
        vault.clear()
        assert vault.load() is None and peer.load() == state
        peer.clear()
        assert (tmp_path / "codex.lock").read_bytes() == b""
        for file in tmp_path.iterdir():
            if file.is_file():
                raw = file.read_bytes()
                assert not any(
                    value.encode() in raw
                    for value in [state["installation"], state["refresh"], rotated]
                )
