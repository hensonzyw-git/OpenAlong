"""Offline Hub operations. CLI authorization precedes every privileged action."""

import base64
import json
import os
import secrets
import sqlite3
import time
from contextlib import closing
from pathlib import Path

from . import vault
from .protected import (
    DAY,
    LIFETIME,
    Repository,
    atomic,
    check,
    digest,
    locked,
    read,
    signed,
    sync,
    verify,
)


def _point(db, destination, key, head, kind):
    from .continuous import invalidate_snapshot

    with closing(vault.clone(db)) as snapshot:
        if kind == "backup":
            with snapshot:
                invalidate_snapshot(snapshot)
        args = {
            "instance": head["instance"],
            "generation": head["generation"],
            "purpose": kind,
        }
        body = vault.seal(snapshot, key, **args)
        with closing(vault.open_db(body, key, **args)) as copy:
            inv = vault.inventory(copy, key)
            check(inv == vault.inventory(snapshot, key))
        now = int(time.time())
        header = dict(
            **args,
            created=now,
            expires=now + LIFETIME,
            digest=digest(body),
            inventory=inv,
            source=head["inventory"],
        )
        encoded = signed(key, header, "backup")
        atomic(
            destination,
            len(encoded).to_bytes(8, "big") + encoded + body,
            exclusive=True,
        )
        check(point(destination, key)[0] == header)


def point(path, key, *, accept_expired=False):
    data = read(path)
    end = 8 + int.from_bytes(data[:8], "big")
    header = verify(key, data[8:end], "backup")
    check(
        header["purpose"] in {"backup", "rollback"}
        and digest(data[end:]) == header["digest"]
    )
    check(header["expires"] - header["created"] == LIFETIME)
    check(
        accept_expired or header["created"] <= int(time.time()) < header["expires"],
        "recovery_point_expired",
    )
    return header, data[end:]


def backup(root, destination, key=None, *, recovery=None, managed=False):
    repository = Repository(root, key, recovery=recovery, managed=managed)
    with locked(root), locked(repository.recovery):
        db, head = repository.load()
        with closing(db):
            _point(db, destination, repository.key, head, "backup")
        return head["generation"]


def expire(folder, key, *, now=None, keep=7, old_keys=(), recovery=None):
    """Only manage authenticated points. An unrecognized copy needs a human decision."""
    now = int(time.time()) if now is None else now
    check(0 <= keep <= 7 and not folder.is_symlink())
    head = verify(key, read(recovery / "head"), "head") if recovery else None
    points = []
    invalid = []
    for path in folder.iterdir():
        if path.name == ".oa-lock":
            continue
        for candidate in (key, *old_keys):
            try:
                info, _ = point(path, candidate, accept_expired=True)
                check(head is None or head["instance"] == info["instance"])
                check(info["created"] <= now)
                break
            except (OSError, ValueError):
                pass
        else:
            invalid.append(path)
            continue
        points.append((info["created"], path, info))
    count = 0
    for _, path, info in sorted(points, reverse=True):
        if info["purpose"] == "backup":
            count += 1
        if info["expires"] <= now or (info["purpose"] == "backup" and count > keep):
            path.unlink()
    sync(folder)
    live = [
        info
        for _, path, info in points
        if path.exists() and info["purpose"] == "backup"
    ]
    if not live or max(item["expires"] for item in live) <= now + DAY:
        from .operations import alert

        alert("recovery_point_at_risk")
    deleted = sum(not path.exists() for _, path, _ in points)
    if head:
        summary = {
            "instance": head["instance"],
            "checked": now,
            "latest": max((item["created"] for item in live), default=None),
            "deleted": deleted,
            "unverified": len(invalid),
            "retained": len(live),
        }
        atomic(recovery / ".oa-backups", signed(key, summary, "backup-status"))
    check(not invalid, "unverified_recovery_points")
    return deleted


def _prepare(root, recovery, key, managed):
    check(len(key) == 32, "protection_key_required")
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not managed:
        recovery.mkdir(mode=0o700, parents=True, exist_ok=True)
    check(not root.is_symlink() and not recovery.is_symlink() and recovery.is_dir())
    check(
        not managed
        or (
            not recovery.resolve().is_relative_to(root.resolve())
            and not root.resolve().is_relative_to(recovery.resolve())
        ),
        "independent_recovery_required",
    )
    return Repository.empty_target(root, key, recovery, managed)


def migrate(
    root,
    key,
    *,
    recovery,
    rollback,
    managed=False,
    confirmed=False,
    credential_key=None,
    references_verified=False,
):
    """The operator has stopped the old writers and inventoried external copies."""
    target = _prepare(root, recovery, key, managed)
    with locked(root), locked(recovery):
        check(confirmed, "copy_inventory_required")
        check(
            not target.head.exists()
            and not target.active.exists()
            and not target.journal.exists()
            and not (root / ".oa-maintenance").exists(),
            "migration_in_progress",
        )
        check(
            not any(p.name != ".oa-lock" for p in recovery.iterdir()),
            "recovery_directory_not_empty",
        )
        check(target.path.is_file() and not target.path.is_symlink())
        with closing(
            sqlite3.connect(target.path.resolve().as_uri() + "?mode=ro", uri=True)
        ) as legacy:
            legacy.execute("PRAGMA trusted_schema=OFF")
            legacy.execute("PRAGMA temp_store=MEMORY")
            legacy.execute("BEGIN")
            legacy.row_factory = sqlite3.Row
            db = vault.import_legacy(legacy)
        with closing(db):
            from .memory import check_integrity

            check_integrity(db)
            unresolved = vault.verify_credentials(
                db, key if credential_key is None else credential_key
            )
            check(
                not unresolved or references_verified,
                "legacy_reference_verification_required",
            )
            identity = secrets.token_hex(16)
            source = {
                "instance": identity,
                "generation": 0,
                "inventory": vault.inventory(db, key),
            }
            _point(db, rollback, key, source, "rollback")
            # A rollback point has been verified. Keep the maintenance gate closed
            # until the encrypted file is active and every legacy sidecar is gone.
            marker = {
                "instance": identity,
                "source": source["inventory"],
                "rollback": str(rollback.absolute()),
                "proof": digest(read(rollback)),
            }
            atomic(
                root / ".oa-maintenance",
                signed(key, marker, "maintenance"),
                exclusive=True,
            )
            target.initialize(db, instance=identity)
            verify_migration(target)
        return identity


def verify_migration(target):
    marker = target.root / ".oa-maintenance"
    info = verify(target.key, read(marker), "maintenance")
    db, head = target.load()
    with closing(db):
        check(info["instance"] == head["instance"] and head["generation"] == 1)
        check(vault.inventory(db, target.key) == head["inventory"])
    for suffix in ("-wal", "-shm", "-journal"):
        path = Path(str(target.path) + suffix)
        check(not path.is_symlink())
        path.unlink(missing_ok=True)
    sync(target.root)
    marker.unlink()
    sync(target.root)


def resume(root, key, *, recovery, managed=False):
    target = _prepare(root, recovery, key, managed)
    with locked(root), locked(recovery):
        info = verify(key, read(root / ".oa-maintenance"), "maintenance")
        if not target.head.exists():
            check(
                not target.active.exists()
                and info["proof"] == digest(read(Path(info["rollback"]))),
                "rollback_unverified",
            )
            with closing(
                sqlite3.connect(target.path.resolve().as_uri() + "?mode=ro", uri=True)
            ) as legacy:
                legacy.execute("PRAGMA trusted_schema=OFF")
                legacy.execute("PRAGMA temp_store=MEMORY")
                legacy.execute("BEGIN")
                legacy.row_factory = sqlite3.Row
                with closing(vault.import_legacy(legacy)) as db:
                    check(vault.inventory(db, key) == info["source"], "source_changed")
                    if target.journal.exists():
                        pending = verify(key, read(target.journal), "transition")
                        check(
                            pending["instance"] == info["instance"]
                            and not pending["previous"]
                        )
                        name = recovery / target.filename(pending)
                        if name.exists():
                            check(digest(read(name)) == pending["digest"])
                            name.unlink()
                    target.initialize(db, instance=info["instance"])
        verify_migration(target)


def restore(
    root, source, key, *, recovery, managed=False, activate=True, source_key=None
):
    """Restore to a clean destination. Under the independent lock fence the old writer."""
    target = _prepare(root, recovery, key, managed)
    source_key = key if source_key is None else source_key
    meta, body = point(source, source_key)
    with locked(root), locked(recovery):
        head = target.state()
        if target.journal.exists():
            check(activate, "unfinished_restore")
            transition = verify(key, read(target.journal), "transition")
            check(
                transition.get("takeover")
                and transition["instance"] == head["instance"]
            )
            if transition["digest"] == head["digest"]:
                with closing(target.load()[0]):
                    return head["generation"]
            check(
                transition["old_term"] == head["term"]
                and transition["previous"] == head["digest"],
                "writer_fenced",
            )
            check(
                not target.path.exists() and not target.active.exists(),
                "existing_instance",
            )
            target.discard_transition(head, transition)
        check(
            not any(p.exists() for p in (target.path, target.active)),
            "existing_instance",
        )
        check(
            meta["instance"] == head["instance"]
            and meta["generation"] <= head["generation"],
            "different_instance",
        )
        args = {k: meta[k] for k in ("instance", "generation", "purpose")}
        with closing(vault.open_db(body, source_key, **args)) as old:
            check(vault.inventory(old, source_key) == meta["inventory"])
            try:
                candidate = target.decode(target.replica(head), head)
            except (ValueError, OSError):
                # A degraded candidate is always read-only. No partial state
                # may replace an authoritative full snapshot.
                check(not activate and source_key == key, "latest_state_required")
                return vault.recover_groups(
                    old,
                    key,
                    meta["inventory"],
                    head["inventory"],
                    source_inventory=meta["source"],
                )
        with closing(candidate):
            check(vault.inventory(candidate, key) == head["inventory"])
            if not activate:
                copy = vault.clone(candidate)
                copy.execute("PRAGMA query_only=ON")
                return copy, []
            from .continuous import invalidate_snapshot

            with candidate:
                invalidate_snapshot(candidate)
                if not candidate.execute(
                    "SELECT 1 FROM sqlite_master WHERE name='domain'"
                ).fetchone() and (
                    source_key != key
                    or meta["source"]["authority"] != head["inventory"]["authority"]
                ):
                    candidate.execute(
                        "UPDATE hosts SET revoked=unixepoch() WHERE revoked IS NULL"
                    )
                    candidate.execute("DELETE FROM grants")
            # Only the new host receives a receipt with the new term.
            # The previous writer may have lost power after committing the
            # authenticated head, before it removed its previous replica.
            target.clean(head)
            target.check_files(head)
            target.term = head["term"]
            target.commit(candidate, head, next_term=secrets.token_hex(16))
            return head["generation"] + 1


def rotate(root, key, new_key, *, recovery, managed=False):
    """Rotate content encryption independently from existing provider credentials."""
    check(key != new_key and len(new_key) == 32)
    repository = Repository(root, key, recovery=recovery, managed=managed)
    with locked(root), locked(recovery):
        db, head = repository.load()
        with closing(db):
            new = repository.commit(db, head, next_key=new_key)
            return new["generation"]


def env_key(name):
    raw = os.environ.pop(name, None)
    check(raw, "protection_key_required")
    key = base64.b64decode(raw, validate=True)
    check(len(key) == 32, "protection_key_required")
    return key


def run(args):
    from .operations import privileged

    root = args.root
    recovery = args.recovery_directory
    action = "backup" if args.backup else args.maintenance
    uses_point = action in {"migrate", "restore", "cleanup"}
    destination = (args.point if uses_point else args.backup) or root
    with privileged(
        root, "migrate" if action == "resume" else action, str(destination.resolve())
    ) as tx:
        check(uses_point == bool(args.point), "invalid_maintenance_point")
        verify_only = getattr(args, "verify_only", False)
        check(not verify_only or action == "restore", "invalid_verification_mode")
        check(recovery is not None, "independent_recovery_required")
        key = env_key(
            "POP_CONTENT_KEY" if "POP_CONTENT_KEY" in os.environ else "POP_HUB_KEY"
        )
        if action == "initialize":
            check(not (root / "hub.sqlite3").exists(), "existing_instance")
            Repository(root, key, managed=True, recovery=recovery, create=True)
            tx.after = 1
        elif action == "migrate":
            check(args.point, "rollback_path_required")
            credential_key = (
                env_key("POP_HUB_KEY") if "POP_HUB_KEY" in os.environ else key
            )
            migrate(
                root,
                key,
                recovery=recovery,
                rollback=args.point,
                managed=True,
                confirmed=args.copies_verified,
                credential_key=credential_key,
                references_verified=args.wiki_references_verified,
            )
            tx.after = 1
        elif action == "resume":
            resume(root, key, recovery=recovery, managed=True)
        elif action == "restore":
            check(args.point, "backup_path_required")
            old = env_key("POP_BACKUP_KEY") if "POP_BACKUP_KEY" in os.environ else key
            if verify_only:
                preview, missing = restore(
                    root,
                    args.point,
                    key,
                    recovery=recovery,
                    managed=True,
                    source_key=old,
                    activate=False,
                )
                preview.close()
                tx.count = len(missing)
                print(
                    json.dumps(
                        {
                            "activated": False,
                            "source_generation": point(args.point, old)[0][
                                "generation"
                            ],
                            "unverified_groups": tx.count,
                            "required": "latest_authenticated_replica"
                            if missing
                            else None,
                        }
                    )
                )
            else:
                tx.after = restore(
                    root,
                    args.point,
                    key,
                    recovery=recovery,
                    managed=True,
                    source_key=old,
                )
        elif action == "rotate":
            tx.after = rotate(
                root,
                key,
                env_key("POP_NEW_CONTENT_KEY"),
                recovery=recovery,
                managed=True,
            )
        elif action == "backup":
            tx.after = backup(root, args.backup, key, recovery=recovery, managed=True)
        elif action == "cleanup":
            check(args.point, "backup_directory_required")
            tx.count = expire(
                args.point,
                key,
                recovery=recovery,
                old_keys=[env_key("POP_BACKUP_KEY")]
                if "POP_BACKUP_KEY" in os.environ
                else [],
            )
        elif action == "inspect":
            repo = Repository.empty_target(root, key, recovery, True)
            with locked(root), locked(recovery):
                info = repo.state()
                repo.replica(info)
            report = {k: info[k] for k in ("generation", "verified", "created")}
            report["backups"] = repo.backup_status(info)
            print(json.dumps(report))
