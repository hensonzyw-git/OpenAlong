"""Local hub and owner UI. Credentials are never accepted as command-line flags."""

import argparse
import asyncio
import base64
import getpass
import json
import os
import re
from pathlib import Path
from urllib.parse import urlsplit

import uvicorn

from .admin import create_admin
from .entry import create_entry
from .services import PERSONAL, Endpoint
from .store import Hub


def endpoint_config(path):
    endpoints = {}
    if path:
        data = json.loads(path.read_text(encoding="utf8"))
        for item in data:
            ep = Endpoint(**item)
            key = ep.provider, ep.resource
            if key in endpoints:
                raise ValueError("Duplicate endpoint resource")
            endpoints[key] = ep
    return endpoints


def backup(root, destination, key=None, *, recovery=None):
    from .maintenance import backup as encrypted_backup

    return encrypted_backup(root, destination, key, recovery=recovery)


async def serve(apps):
    servers = [
        uvicorn.Server(
            uvicorn.Config(
                app,
                host="127.0.0.1",
                port=port,
                access_log=False,
                proxy_headers=False,
                log_level="warning",
                ws="none",
            )
        )
        for app, port in apps
    ]
    tasks = [asyncio.create_task(server.serve()) for server in servers]
    try:
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for server in servers:
            server.should_exit = True
        await asyncio.gather(*tasks)


def configure_organizer(hub, owner, *, complete, service):
    """One explicit credential source for the designated writable platform."""
    raw = os.environ.pop("DEEPSEEK_API_KEY", None)
    account = os.environ.get("POP_DEEPSEEK_ACCOUNT")
    if not (
        complete
        and not service
        and account
        and os.environ.get("POP_DEEPSEEK_OWNER") == owner
    ):
        return
    from .deepseek import DeepSeek
    from .memory import SECRET
    from .semantic import Organizer

    source = os.environ.get("POP_DEEPSEEK_CONFIG")
    if SECRET.search(account) or not account.strip() or len(account) > 64:
        return
    if source is not None:
        if raw is not None:
            return  # Ambiguous source. Never fall back to another key.
        if source == "systemd":
            directory = Path(os.environ.get("CREDENTIALS_DIRECTORY", ""))
            if not directory.is_absolute():
                return
            try:
                with (directory / "openalong-deepseek").open("rb") as f:
                    raw = f.read(257).decode("ascii")
            except (OSError, UnicodeError):
                return
        else:
            from . import deepseek_local as local

            path = Path(source)
            if (owner, account) != (
                local.OWNER,
                local.ACCOUNT,
            ) or not path.is_absolute():
                return
            try:
                raw = local.load(path)
            except local.ConfigurationError:
                return
    # The billing label is public to the owner and saved with each grant.
    if raw and re.fullmatch(r"[!-~]{12,256}", raw) and raw not in account:
        hub.organizer = Organizer(hub, owner, account, DeepSeek(raw))


def main(argv=None, *, personal=False):
    from . import diagnostics, maintenance

    diagnostics.safe_logging()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--maintenance",
        choices=(
            "initialize",
            "upgrade-schema",
            "resume-schema",
            "migrate",
            "resume",
            "rotate",
            "restore",
            "cleanup",
            "inspect",
        ),
    )
    parser.add_argument(
        "--point",
        type=Path,
        help="Backup source, rollback destination or retention directory",
    )
    parser.add_argument(
        "--recovery-directory",
        type=Path,
        default=os.environ.get("POP_RECOVERY_DIRECTORY"),
    )
    parser.add_argument(
        "--wiki-references-verified",
        action="store_true",
        help="Legacy handles with detached reference identifiers have been checked outside the database",
    )
    parser.add_argument(
        "--copies-verified",
        action="store_true",
        help="Operator has verified scope and disposition of managed plaintext copies",
    )
    parser.add_argument("--root", type=Path)
    parser.add_argument("--owner", default="local")
    parser.add_argument("--port", type=int, default=8020)
    parser.add_argument("--admin-port", type=int, default=8021)
    parser.add_argument(
        "--legacy-admin",
        choices=("full", "freeze", "restricted", "off"),
        default="full",
        help="Loopback owner UI. Only change on a complete platform with the website enabled.",
    )
    parser.add_argument("--public-origin")
    profile = parser.add_mutually_exclusive_group()
    profile.add_argument(
        "--personal-service",
        choices=PERSONAL,
        help="Serve one personal MCP resource (read-only unless --complete is set)",
    )
    profile.add_argument(
        "--read-only",
        action="store_true",
        help="Expose only the seven unified read tools",
    )
    profile.add_argument(
        "--daily",
        action="store_true",
        help="Share personal preferences while keeping projects and services read-only",
    )
    profile.add_argument(
        "--memory-only",
        action="store_true",
        help="Limit this test instance to the two memory tools",
    )
    parser.add_argument(
        "--complete",
        action="store_true",
        help="Require OAuth and allow individually granted actions with owner review",
    )
    parser.add_argument("--endpoints", type=Path)
    parser.add_argument(
        "--continuous-config",
        type=Path,
        help="Isolated continuous OAuth profile, requires --complete and its own root",
    )
    parser.add_argument("--backup", type=Path)
    parser.add_argument(
        "--verify-only",
        action="store_true",
        help="Verify a restore candidate without activating it",
    )
    parser.add_argument("--baseline", type=Path)
    args = parser.parse_args(argv)
    upgrade = args.maintenance in ("upgrade-schema", "resume-schema")
    if upgrade:
        if not (
            args.root and args.point and args.recovery_directory and args.baseline
        ) or (
            args.backup
            or args.verify_only
            or args.copies_verified
            or args.wiki_references_verified
            or args.personal_service
        ):
            parser.error(
                "Schema upgrade requires isolated root, recovery, rollback and baseline paths"
            )
    elif args.baseline:
        parser.error("--baseline requires schema upgrade")
    if args.verify_only and args.maintenance != "restore":
        parser.error("--verify-only requires --maintenance restore")
    if personal and (
        args.complete
        or args.continuous_config
        or args.personal_service
        or args.public_origin
        or args.maintenance
        or args.backup
    ):
        parser.error("The local launcher only supports the personal loopback profile")
    service = args.personal_service
    continuous = None
    if args.continuous_config:
        file = args.continuous_config
        if (
            not args.complete
            or not args.root
            or file.is_symlink()
            or file.stat().st_mode & 0o077
            or file.stat().st_uid != os.getuid()
        ):
            parser.error(
                "Use --complete, an isolated --root and a private configuration file"
            )
        continuous = json.loads(file.read_bytes())
        continuous["owner"] = args.owner
    if service and not args.root:
        parser.error("Specify a separate --root for each personal service")
    args.root = args.root / service if service else args.root or Path(".local/hub")
    if args.backup or args.maintenance:
        if args.maintenance and args.backup:
            parser.error("Choose one maintenance operation")
        try:
            maintenance.run(args)
        except Exception:  # noqa: BLE001 - Never expose a raw exception at the CLI boundary.
            from .operations import alert

            alert("storage_integrity_failed")
            parser.error(
                "Maintenance failed. Verify authorization, keys, storage and recovery state."
            )
        return
    web = (continuous or {}).get("web")
    if args.legacy_admin != "full" and (service or not web):
        parser.error("Switching the owner UI requires the complete platform website")
    legacy = args.legacy_admin != "off"
    ports = [args.port] + ([args.admin_port] if legacy else [])
    if len(set(ports)) != len(ports) or not all(0 < p <= 65535 for p in ports):
        parser.error("Use distinct valid ports")
    if web and (not 1024 <= web["port"] <= 65535 or web["port"] in ports):
        parser.error("Website requires a separate port")
    issuer = os.environ.get("POP_ISSUER")
    jwks = os.environ.get("POP_JWKS")
    subject = None
    if service:
        if issuer or jwks:
            parser.error("Do not pass platform OAuth settings to a personal service")
        issuer = os.environ.get("POP_PERSONAL_ISSUER")
        jwks = os.environ.get("POP_PERSONAL_JWKS")
        subject = os.environ.get("POP_PERSONAL_SUBJECT")
        if not (issuer and jwks and subject and args.public_origin and args.endpoints):
            parser.error(
                "Personal service needs POP_PERSONAL_ISSUER, POP_PERSONAL_JWKS, POP_PERSONAL_SUBJECT, --public-origin and --endpoints"
            )
    if bool(issuer) != bool(jwks):
        parser.error("Both POP_ISSUER and POP_JWKS are required")
    if args.complete and (
        not issuer
        or not args.public_origin
        or args.read_only
        or args.daily
        or args.memory_only
    ):
        parser.error("--complete needs a dedicated public origin and OAuth settings")
    origin = args.public_origin or f"http://127.0.0.1:{args.port}"
    u = urlsplit(origin)
    if args.public_origin and (
        u.scheme != "https"
        or not u.hostname
        or u.username
        or u.path
        or u.query
        or u.fragment
    ):
        parser.error("Public origin must be an HTTPS origin without a path")
    admin_origin = f"http://127.0.0.1:{args.admin_port}"
    login = os.environ.pop("POP_OWNER_LOGIN", None)
    if legacy:
        login = login or getpass.getpass("设置本次所有者登录口令（至少 16 个字符）: ")
        if len(login) < 16:
            parser.error("Login must be at least 16 characters")
    key = os.environ.pop("POP_SERVICE_KEY" if service else "POP_HUB_KEY", None)
    if (service or args.complete or "POP_CONTENT_KEY" in os.environ) and not key:
        parser.error("Provide a separate encryption key for this instance")
    content_key = (
        maintenance.env_key("POP_CONTENT_KEY")
        if "POP_CONTENT_KEY" in os.environ
        else None
    )
    hub = Hub(
        args.root,
        base64.b64decode(key, validate=True) if key else None,
        managed=not service and not personal,
        recovery=args.recovery_directory,
        content_key=content_key,
        create=bool(service),
    )
    hub.memory_frozen = args.legacy_admin == "freeze"
    if hub.memory_frozen:
        # Existing reservations remain in place until explicitly reconciled.
        os.environ.pop("DEEPSEEK_API_KEY", None)
    else:
        configure_organizer(hub, args.owner, complete=args.complete, service=service)
    endpoints = endpoint_config(args.endpoints)
    entry = create_entry(
        hub,
        endpoints,
        origin=origin,
        issuer=issuer,
        jwks=jwks,
        memory_only=args.memory_only,
        read_only=args.read_only,
        daily=args.daily,
        personal_service=service,
        personal_subject=subject,
        complete=args.complete,
        continuous=continuous,
    )
    if not service or args.complete:
        # Recover only after checking the authorization profile and its checkpoint.
        with hub.db(True) as db:
            db.execute("UPDATE requests SET state='unknown' WHERE state='in_progress'")
    if hub.relay:
        clients = [hub.relay.client(ep) for ep in endpoints.values() if ep.delegation]
        if len({c.client for c in clients}) != len(clients) or len(
            {c.password for c in clients}
        ) != len(clients):
            parser.error("Use separate credentials for each relay")
    apps = [(entry, args.port)]
    if legacy:
        admin = create_admin(
            hub,
            args.owner,
            login,
            origin=admin_origin,
            mcp_url=origin + "/mcp/" if not (issuer or service) else None,
            issuer=issuer,
            endpoints=endpoints,
            personal_service=service,
            personal_subject=subject,
            complete=args.complete,
            memory_console_origin=web["origin"]
            if args.legacy_admin != "full"
            else None,
        )
        apps.append((admin, args.admin_port))
    if web:
        from .website import create_site

        site = create_site(
            hub,
            endpoints,
            continuous,
            issuer,
            jwks,
            memory_console=args.legacy_admin in ("restricted", "off"),
        )
        apps.append((site, web["port"]))
    path = f"/{service}/mcp/" if service else "/mcp/"
    owner_ui = f"Owner {admin_origin}/  |  " if legacy else ""
    print(f"{owner_ui}MCP {origin}{path}", flush=True)
    try:
        asyncio.run(serve(apps))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
