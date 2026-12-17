"""Local macOS file-based Keychain. Long-term secrets never pass through argv or files."""

import ctypes as c
import json
import sys
from contextlib import contextmanager

from .wire_values import encode


class KeychainUnavailable(OSError):
    hint = "本机钥匙串暂不可用，请检查解锁状态和访问权限。"


def check(status):
    if status:
        raise KeychainUnavailable("Local keychain unavailable", status)


class LocalKeychain:
    service = b"OpenAlong continuous access"

    def __init__(self, account):
        if sys.platform != "darwin":
            raise OSError("Continuous login requires macOS Keychain")
        self.account = account.encode()
        self.api = c.CDLL("/System/Library/Frameworks/Security.framework/Security")

        def bind(function, *args):
            function.argtypes = args
            function.restype = c.c_int32  # OSStatus

        # Both generic password APIs take a keychain and two length-prefixed names.
        ptr, size = c.c_void_p, c.c_uint32
        names = (ptr, size, c.c_char_p, size, c.c_char_p)
        ref_out = c.POINTER(ptr)
        bind(self.api.SecKeychainCopyDefault, ref_out)
        bind(
            self.api.SecKeychainFindGenericPassword,
            *names,
            c.POINTER(size),
            ref_out,
            ref_out,
        )
        bind(self.api.SecKeychainAddGenericPassword, *names, size, ptr, ref_out)
        bind(self.api.SecKeychainItemModifyAttributesAndData, ptr, ptr, size, ptr)
        bind(self.api.SecKeychainItemFreeContent, ptr, ptr)
        bind(self.api.SecKeychainItemDelete, ptr)

        self.release = c.CDLL(
            "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation"
        ).CFRelease
        self.release.argtypes = [c.c_void_p]
        self.release.restype = None

    @contextmanager
    def item(self):
        # SecKeychain APIs exclusively target the non-iCloud file-based keychain.
        api = self.api
        chain, item, data = c.c_void_p(), c.c_void_p(), c.c_void_p()
        length = c.c_uint32()
        check(api.SecKeychainCopyDefault(c.byref(chain)))
        try:
            fields = (
                chain,
                len(self.service),
                self.service,
                len(self.account),
                self.account,
            )
            status = api.SecKeychainFindGenericPassword(
                *fields, c.byref(length), c.byref(data), c.byref(item)
            )
            if status == -25300:
                yield fields, None, None
            else:
                check(status)
                yield fields, item, c.string_at(data, length.value)
        finally:
            if data:
                api.SecKeychainItemFreeContent(None, data)
            if item:
                self.release(item)
            self.release(chain)

    def load(self):
        with self.item() as (_, _, data):
            return json.loads(data) if data is not None else None

    def save(self, state):
        raw = encode(state).encode()
        with self.item() as (fields, item, _):
            if item:
                check(
                    self.api.SecKeychainItemModifyAttributesAndData(
                        item, None, len(raw), raw
                    )
                )
            else:
                check(
                    self.api.SecKeychainAddGenericPassword(*fields, len(raw), raw, None)
                )

    def clear(self):
        with self.item() as (_, item, _):
            if item:
                check(self.api.SecKeychainItemDelete(item))
