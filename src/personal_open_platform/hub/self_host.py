"""Run a private OpenAlong instance on loopback, with persistent local credentials."""

import argparse
import base64
import os
import secrets
from pathlib import Path

from . import cli


def private(path):
    info = path.lstat()
    if path.is_symlink() or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError(
            f"Use a private directory (0700) or file (0600) you own: {path}"
        )


def instance_key(home):
    home.mkdir(parents=True, mode=0o700, exist_ok=True)
    private(home)
    path = home / "hub.key"
    if not path.exists():
        if (home / "hub.sqlite3").exists():
            raise ValueError(
                "Missing hub.key for an existing database. Restore the original key."
            )
        with os.fdopen(
            os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb"
        ) as f:
            f.write(base64.b64encode(secrets.token_bytes(32)))
    private(path)
    value = path.read_bytes().strip()
    if len(base64.b64decode(value, validate=True)) != 32:
        raise ValueError("Expected a 32-byte key in hub.key (Base64).")
    return value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--home", type=Path, default=Path.home() / ".local/share/openalong"
    )
    parser.add_argument(
        "--login-file",
        type=Path,
        help="Private single-line owner password for unattended startup",
    )
    parser.add_argument("--port", type=int, default=8020)
    parser.add_argument("--admin-port", type=int, default=8021)
    parser.add_argument("--endpoints", type=Path)
    parser.add_argument(
        "--backup", type=Path, help="Create a new SQLite backup and exit"
    )
    args = parser.parse_args()
    try:
        if args.backup:
            cli.backup(args.home, args.backup)
            return
        login = None
        if args.login_file:
            private(args.login_file)
            login = args.login_file.read_text(encoding="utf8").rstrip("\r\n")
            if len(login) < 16 or "\n" in login:
                parser.error(
                    "Provide one line of at least 16 characters in --login-file"
                )
        key = instance_key(args.home)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    # The personal launcher never selects an inherited OAuth or provider profile.
    for name in ("POP_OWNER_LOGIN", "POP_ISSUER", "POP_JWKS"):
        os.environ.pop(name, None)
    os.environ["POP_HUB_KEY"] = key.decode("ascii")
    if login:
        os.environ["POP_OWNER_LOGIN"] = login
    options = [
        "--root",
        str(args.home),
        "--port",
        str(args.port),
        "--admin-port",
        str(args.admin_port),
    ]
    if args.endpoints:
        options.extend(["--endpoints", str(args.endpoints)])
    cli.main(options)


if __name__ == "__main__":
    main()
