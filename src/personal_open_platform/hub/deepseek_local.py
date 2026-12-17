"""Project-local DeepSeek configuration on macOS. No network or grant changes."""

import argparse
import base64
import hmac
import os
import re
import stat
import subprocess
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .desktop import atomic
from .keychain import LocalKeychain
from .renewal import locked
from .store import digest, encode

FILE = ".env.deepseek"
OWNER = "local"
ACCOUNT = "personal-flash"
PREFIX = b"OPENALONG_DEEPSEEK_V1="
DIALOG = """
activate
set d to display dialog "输入 DeepSeek API Key。项目 .env.deepseek 仅保存密文，解密密钥存入本机钥匙串。不会发送个人记忆或开启定时任务。" with title "OpenAlong · 保存 DeepSeek 密钥" default answer "" with hidden answer buttons {"取消","加密保存"} default button "加密保存" cancel button "取消" giving up after 900
if gave up of d then return ""
return text returned of d
"""


class ConfigurationError(Exception):
    """Only fixed, non-secret diagnostics may cross the configuration boundary."""


def _validated(value):
    if not re.fullmatch(rb"[!-~]{12,256}", value):
        raise ConfigurationError("密钥格式无效。")
    return value


def _prompt():
    answer = subprocess.run(
        ["/usr/bin/osascript", "-e", DIALOG],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    if answer.returncode or not answer.stdout.strip():
        raise ConfigurationError("已取消或输入框不可用。")
    return _validated(answer.stdout.strip())


def _binding(path):
    # Do not derive the key from a path, owner, billing label or other public data.
    return encode(
        [PREFIX.decode(), str(path.parent.resolve() / path.name), OWNER, ACCOUNT]
    )


def _vault(path):
    vault = LocalKeychain(digest(_binding(path)))
    vault.service = b"OpenAlong DeepSeek project encryption"
    return vault


def _read(path):
    # Never evaluate dotenv content or follow a replacement symlink.
    with os.fdopen(
        os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb"
    ) as f:
        meta = os.fstat(f.fileno())
        if (
            not stat.S_ISREG(meta.st_mode)
            or meta.st_uid != os.getuid()
            or meta.st_mode & 0o077
        ):
            raise ConfigurationError("配置文件必须归本人所有且仅本人可读写。")
        raw = f.read(1025)
    if len(raw) > 1024 or not raw.startswith(PREFIX) or not raw.endswith(b"\n"):
        raise ConfigurationError("加密配置格式无效。")
    return raw


def _cipher(record):
    if not isinstance(record, dict) or not isinstance(record.get("key"), str):
        raise ConfigurationError("缺少对应的本机钥匙串条目。")
    return AESGCM(base64.b64decode(record["key"], validate=True))


def load(path):
    """Read only the selected private file. A missing key never triggers setup."""
    try:
        path = Path(path)
        raw = _read(path)
        blob = base64.b64decode(raw[len(PREFIX) : -1], validate=True)
        cipher = _cipher(_vault(path).load())
        key = cipher.decrypt(blob[:12], blob[12:], _binding(path).encode())
        return _validated(key).decode("ascii")
    except (InvalidTag, OSError, ValueError):
        raise ConfigurationError(
            "无法解密，请检查项目路径、文件和本机钥匙串。"
        ) from None


def save(path, key, *, rotate=False):
    _validated(key)
    with locked(path.with_suffix(".deepseek.lock")):
        if rotate:
            before = _read(path)
            load(path)  # Refuse to replace a broken or unrelated configuration.
        elif path.is_symlink() or path.exists():
            raise ConfigurationError("配置已存在，更新请使用 rotate。")
        else:
            before = None
        vault = _vault(path)
        record = vault.load()
        if record is None and not rotate:
            wrapping = AESGCM.generate_key(bit_length=256)
            vault.save({"key": base64.b64encode(wrapping).decode("ascii")})
            record = vault.load()
        nonce = os.urandom(12)
        blob = nonce + _cipher(record).encrypt(nonce, key, _binding(path).encode())
        atomic(path, PREFIX + base64.b64encode(blob) + b"\n", before)
        if not hmac.compare_digest(load(path).encode("ascii"), key):
            raise ConfigurationError("保存后回读不一致。")


def remove(path):
    with locked(path.with_suffix(".deepseek.lock")):
        if path.exists() or path.is_symlink():
            load(path)
        _vault(path).clear()
        path.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("setup", "check", "rotate", "remove"))
    args = parser.parse_args()
    path = Path.cwd() / FILE
    try:
        if args.action == "check":
            load(path)
            print("配置可解密。未调用模型。")
        elif args.action == "remove":
            remove(path)
            print("已清除本项目的本机配置。已启动的进程需重启。")
        else:
            if args.action == "setup" and (path.exists() or path.is_symlink()):
                raise ConfigurationError("配置已存在，更新请使用 rotate。")
            save(path, _prompt(), rotate=args.action == "rotate")
            print("已加密保存并回读一致。未调用模型。")
    except ConfigurationError as exc:
        parser.exit(1, str(exc) + "\n")
    except (OSError, ValueError):
        parser.exit(1, "操作失败，请检查配置文件和本机钥匙串。\n")


if __name__ == "__main__":
    main()
