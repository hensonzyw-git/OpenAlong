"""Start an existing private loopback instance, or perform one audited operation."""

import argparse
import base64
import os
import stat
from pathlib import Path

from . import cli, maintenance, operations
from .protected import ProtectionError
from .store import Fault


def private_directory(path):
    info = path.lstat()
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.getuid()
        or info.st_mode & 0o077
    ):
        raise ValueError("Private directory (0700) required")


def instance_key(path, home, recovery):
    """Use only pre-provisioned keys. An absent key never means a new instance."""
    if any(path.resolve().is_relative_to(p.resolve()) for p in (home, recovery)):
        raise ValueError("Keep keys outside both data and recovery directories")
    value = operations.private_file(path).strip()
    if len(base64.b64decode(value, validate=True)) != 32:
        raise ValueError("Expected a Base64-encoded 32-byte key")
    return value.decode("ascii")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--home", dest="root", type=Path, default=Path.home() / ".local/share/openalong"
    )
    parser.add_argument(
        "--key-file",
        type=Path,
        required=True,
        help="External private file with the original Base64 instance key",
    )
    parser.add_argument(
        "--recovery-directory",
        type=Path,
        required=True,
        help="Independent private directory for the latest authenticated state",
    )
    parser.add_argument(
        "--content-key-file",
        type=Path,
        help="Current separate storage key after rotation",
    )
    parser.add_argument(
        "--new-content-key-file", type=Path, help="New storage key for rotate"
    )
    parser.add_argument(
        "--backup-key-file", type=Path, help="Older storage key for restore or cleanup"
    )
    parser.add_argument(
        "--login-file",
        type=Path,
        help="Private single-line owner password for unattended startup",
    )
    parser.add_argument("--port", type=int, default=8020)
    parser.add_argument("--admin-port", type=int, default=8021)
    parser.add_argument("--endpoints", type=Path)
    operation = parser.add_mutually_exclusive_group()
    operation.add_argument(
        "--backup", type=Path, help="Write a new encrypted recovery point and exit"
    )
    operation.add_argument(
        "--maintenance",
        choices=(
            "initialize",
            "migrate",
            "resume",
            "restore",
            "rotate",
            "cleanup",
            "inspect",
        ),
    )
    parser.add_argument(
        "--point",
        type=Path,
        help="Rollback destination, encrypted recovery point or cleanup directory",
    )
    parser.add_argument(
        "--copies-verified",
        action="store_true",
        help="Confirmed inventory and disposition of old plaintext copies",
    )
    parser.add_argument(
        "--wiki-references-verified",
        action="store_true",
        help="Legacy external reference identifiers verified",
    )
    parser.add_argument(
        "--verify-only",
        action="store_true",
        help="Verify a restore in memory without switching writers",
    )
    args = parser.parse_args(argv)
    if args.verify_only and args.maintenance != "restore":
        parser.error("--verify-only requires --maintenance restore")
    if (args.maintenance in ("migrate", "restore", "cleanup")) != bool(args.point):
        parser.error("Specify --point only and always with migrate, restore or cleanup")
    if (args.maintenance == "rotate") != bool(args.new_content_key_file):
        parser.error("Specify --new-content-key-file only and always with rotate")
    if args.backup_key_file and args.maintenance not in ("restore", "cleanup"):
        parser.error("--backup-key-file is for restore or cleanup")
    if args.maintenance != "migrate" and (
        args.copies_verified or args.wiki_references_verified
    ):
        parser.error("Copy and reference confirmations apply only to migrate")
    # The personal launcher never selects an inherited hosted or OAuth profile.
    secret_paths = {
        "POP_HUB_KEY": args.key_file,
        "POP_CONTENT_KEY": args.content_key_file,
        "POP_BACKUP_KEY": args.backup_key_file,
        "POP_NEW_CONTENT_KEY": args.new_content_key_file,
    }
    for name in (
        *secret_paths,
        "POP_OWNER_LOGIN",
        "POP_ISSUER",
        "POP_JWKS",
        "POP_RECOVERY_DIRECTORY",
    ):
        os.environ.pop(name, None)
    home, recovery = args.root, args.recovery_directory
    try:
        private_directory(home)
        private_directory(recovery)
        if recovery.resolve().is_relative_to(
            home.resolve()
        ) or home.resolve().is_relative_to(recovery.resolve()):
            parser.error("Data and recovery directories must be independent")
        for name, path in secret_paths.items():
            if path:
                os.environ[name] = instance_key(path, home, recovery)
        if args.backup or args.maintenance:
            maintenance.run(args)
            return
        if args.login_file:
            login = (
                operations.private_file(args.login_file).decode("utf8").rstrip("\r\n")
            )
            if len(login) < 16 or "\n" in login or "\r" in login:
                parser.error(
                    "Provide one line of at least 16 characters in --login-file"
                )
            os.environ["POP_OWNER_LOGIN"] = login
        options = [
            "--root",
            str(home),
            "--recovery-directory",
            str(recovery),
            "--port",
            str(args.port),
            "--admin-port",
            str(args.admin_port),
        ]
        if args.endpoints:
            options.extend(["--endpoints", str(args.endpoints)])
        cli.main(options, personal=True)
    except (ProtectionError, Fault) as exc:
        parser.error(
            f"{exc}. Check the original keys, independent recovery state and operations authorization. Use initialize for a new instance or migrate for a legacy database."
        )
    except (OSError, ValueError):
        parser.error(
            "Check private directories (0700), external Base64 keys (0600), login file and recovery point. Do not replace a missing key."
        )
    finally:
        for name in (*secret_paths, "POP_OWNER_LOGIN"):
            os.environ.pop(name, None)


if __name__ == "__main__":
    main()
