"""Crash-safe encrypted Hub commits. The independent head is the commit point."""

import fcntl
import hashlib
import hmac
import json
import os
import re
import secrets
import stat
import tempfile
import time
from contextlib import closing, contextmanager
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import vault

DAY = 86400
LIFETIME = 7 * DAY
MAGIC = b"OA3\x00"
DIGEST = re.compile("[a-f0-9]{64}")
ID = re.compile("[a-f0-9]{32}")


class ProtectionError(ValueError):
    """The message may be surfaced as a safe diagnostic category."""


def check(ok, code="protection_integrity"):
    if not ok:
        raise ProtectionError(code)


def derive(key, purpose):
    check(isinstance(key, bytes) and len(key) == 32, "protection_key_required")
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"OpenAlong/v3/" + purpose.encode(),
    ).derive(key)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def signed(key, fields, kind):
    body = json.dumps(
        fields, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode()
    return MAGIC + hmac.digest(derive(key, kind), body, "sha256") + body


def verify(key, data, kind):
    check(
        data.startswith(MAGIC)
        and hmac.compare_digest(
            data[4:36], hmac.digest(derive(key, kind), data[36:], "sha256")
        ),
        "protection_key_or_data_invalid",
    )
    return json.loads(data[36:])


def read(path):
    check(not path.is_symlink() and path.is_file(), "protected_file_missing")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as f:
        info = os.fstat(f.fileno())
        check(
            stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "unsafe_protected_file"
        )
        return f.read()


def sync(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic(path, data, *, exclusive=False):
    directory = path.parent
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".oa-stage-")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if exclusive:
            os.link(tmp, path)
            os.unlink(tmp)
        else:
            os.replace(tmp, path)
        sync(directory)
    finally:
        Path(tmp).unlink(missing_ok=True)


@contextmanager
def locked(folder):
    check(folder.is_dir() and not folder.is_symlink(), "storage_directory_unavailable")
    check(not folder.stat().st_mode & 0o022, "unsafe_storage_directory")
    fd = os.open(folder / ".oa-lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def local_key(root, *, create=False):
    """Only for isolated library use. CLI deployments supply separate key material."""
    path = root / ".local-storage.key"
    if create and not path.exists():
        atomic(path, secrets.token_bytes(32), exclusive=True)
    check(path.is_file() and not path.stat().st_mode & 0o077, "protection_key_required")
    return read(path)


class Repository:
    def _paths(self, root, recovery, managed):
        self.root = Path(root)
        self.path = self.root / "hub.sqlite3"
        self.active = self.root / ".oa-active"
        self.journal = self.root / ".oa-transition"
        self.stage = self.root / ".oa-incoming"
        self.before_rotation = self.root / ".oa-pre-rotate"
        self.recovery = Path(recovery) if recovery else self.root / ".oa-recovery"
        check(self.root.resolve() != self.recovery.resolve(), "same_recovery_directory")
        self.head = self.recovery / "head"
        self.managed = managed
        self.cached = None
        self.term = None

    @classmethod
    def empty_target(cls, root, key, recovery, managed):
        result = cls.__new__(cls)
        result._paths(root, recovery, managed)
        result.key = key
        return result

    def __init__(self, root, key, *, recovery=None, create=False, managed=False):
        self._paths(root, recovery, managed)
        check(not (self.root / ".oa-maintenance").exists(), "migration_in_progress")
        if create:
            self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        check(
            self.root.is_dir() and not self.root.is_symlink(),
            "storage_directory_unavailable",
        )
        check(not self.path.is_symlink(), "unsafe_protected_file")
        check(not self.root.stat().st_mode & 0o022, "unsafe_storage_directory")
        if managed:
            check(key is not None, "protection_key_required")
            check(
                recovery
                and not self.recovery.resolve().is_relative_to(self.root.resolve())
                and not self.root.resolve().is_relative_to(self.recovery.resolve()),
                "independent_recovery_required",
            )
        with locked(self.root):
            empty = not any(
                p.exists() for p in (self.path, self.active, self.head, self.journal)
            )
            if empty:
                check(create, "explicit_initialization_required")
                check(
                    not managed or self.recovery.is_dir(),
                    "recovery_directory_unavailable",
                )
                self.recovery.mkdir(mode=0o700, exist_ok=True)
                check(not any(self.recovery.iterdir()), "recovery_directory_not_empty")
            elif self.path.exists() and not self.active.exists():
                check(
                    not read(self.path).startswith(b"SQLite format 3"),
                    "legacy_migration_required",
                )
            self.key = key if key is not None else local_key(self.root, create=empty)
            check(len(self.key) == 32, "protection_key_required")
            with locked(self.recovery):
                retry_init = (
                    create
                    and self.journal.exists()
                    and not any(p.exists() for p in (self.path, self.active, self.head))
                )
                if retry_init:
                    pending = verify(self.key, read(self.journal), "transition")
                    check(
                        pending["generation"] == 1
                        and not pending["previous"]
                        and ID.fullmatch(pending["instance"])
                        and DIGEST.fullmatch(pending["digest"]),
                        "recovery_required",
                    )
                    replica = self.recovery / self.filename(pending)
                    check(
                        all(
                            p == replica or p.name == ".oa-lock"
                            for p in self.recovery.iterdir()
                        ),
                        "recovery_directory_not_empty",
                    )
                    for path in (self.stage, replica):
                        if path.exists():
                            check(
                                digest(read(path)) == pending["digest"],
                                "unverified_replica",
                            )
                            path.unlink()
                    sync(self.recovery)
                if empty or retry_init:
                    with closing(vault.new()) as db:
                        self.initialize(db)
                else:
                    with closing(self.load()[0]) as db:
                        from .memory import check_integrity

                        check_integrity(db)

    def initialize(self, db, *, instance=None, generation=0, term=None, verified=True):
        check(not self.head.exists() and not self.active.exists(), "existing_instance")
        self.term = term or secrets.token_hex(16)
        initial = {
            "generation": generation,
            "instance": instance or secrets.token_hex(16),
            "term": self.term,
            "digest": "",
            "verified": verified,
            "changes": [],
        }
        self.commit(db, initial, first=True)

    def state(self):
        head = verify(self.key, read(self.head), "head")
        check(ID.fullmatch(head["instance"]) and DIGEST.fullmatch(head["digest"]))
        check(self.term is None or self.term == head["term"], "writer_fenced")
        return head

    def backup_status(self, head):
        # A timestamp here is the result of a check, never an assertion that
        # the backup device is reachable now.
        from .operations import alert

        try:
            status = verify(
                self.key, read(self.recovery / ".oa-backups"), "backup-status"
            )
            check(status["instance"] == head["instance"])
            now = int(time.time())
            check(status["checked"] <= now)
            if status["latest"] is None or status["latest"] + LIFETIME <= now:
                status["latest"] = None
            status["stale"] = now - status["checked"] > DAY
            return status
        except FileNotFoundError:
            return None
        except (ValueError, OSError, KeyError, TypeError):
            if (self.recovery / ".oa-backups").exists():
                alert("storage_integrity_failed")
            return None

    def clean(self, head, aborted=None):
        # The previous digest or an authenticated failed transition is the
        # only basis for removing an obsolete replica. Preserve unknown files.
        for item in (head["previous"], aborted):
            if item and item != head["digest"] and DIGEST.fullmatch(item):
                path = self.recovery / (head["instance"] + "-" + item + ".sealed")
                if path.exists():
                    check(digest(read(path)) == item, "unverified_replica")
                    path.unlink()
        sync(self.recovery)

    def check_files(self, head):
        check(
            not any(
                path.name != self.filename(head)
                for path in self.recovery.glob(head["instance"] + "-*.sealed")
            ),
            "unverified_replica",
        )

    def discard_transition(self, head, pending):
        # The signed journal authorizes removal of the aborted replica. It
        # must survive until cleanup is durable, even across a second crash.
        self.clean(head, pending["digest"])
        self.stage.unlink(missing_ok=True)
        self.journal.unlink()
        sync(self.root)
        if self.before_rotation.exists():
            self.before_rotation.unlink()
            sync(self.root)

    @staticmethod
    def filename(head):
        return head["instance"] + "-" + head["digest"] + ".sealed"

    def replica(self, head):
        data = read(self.recovery / self.filename(head))
        check(digest(data) == head["digest"], "recovery_content_invalid")
        return data

    def activate(self, head, data):
        if not self.stage.exists() or digest(read(self.stage)) != head["digest"]:
            atomic(self.stage, data)
        os.replace(self.stage, self.path)
        sync(self.root)
        receipt = {k: head[k] for k in ("term", "instance", "generation", "digest")}
        atomic(self.active, signed(self.key, receipt, "active"))
        check(digest(read(self.path)) == head["digest"])
        self.clean(head)
        self.journal.unlink(missing_ok=True)
        self.before_rotation.unlink(missing_ok=True)
        sync(self.root)

    def load(self):
        head = self.state()
        if self.journal.exists():
            raw = read(self.journal)
            try:
                pending = verify(self.key, raw, "transition")
            except ProtectionError:
                if not self.before_rotation.exists():
                    raise
                # The new key has not committed. Prove that the old receipt
                # covers this exact uncommitted rotation before rolling back.
                pending = verify(self.key, read(self.before_rotation), "pre-rotate")
                check(
                    pending["rotation"] == digest(raw)
                    and pending["previous"] == head["digest"]
                )
                check(digest(read(self.active)) == pending["old_receipt"])
                check(digest(read(self.path)) == head["digest"])
            check(
                pending["instance"] == head["instance"]
                and pending["term"] == head["term"],
                "writer_fenced",
            )
            if pending["digest"] == head["digest"]:
                check(pending["generation"] == head["generation"])
                if self.active.exists():
                    if pending.get("old_receipt") == digest(read(self.active)):
                        old = {
                            "instance": head["instance"],
                            "term": head["term"],
                            "generation": head["generation"] - 1,
                            "digest": head["previous"],
                        }
                    else:
                        old = verify(self.key, read(self.active), "active")
                    check(
                        old["term"] == head["term"]
                        and old["instance"] == head["instance"]
                        and (
                            (
                                old["generation"] + 1 == head["generation"]
                                and old["digest"] == head["previous"]
                            )
                            or (
                                old["generation"] == head["generation"]
                                and old["digest"] == head["digest"]
                            )
                        ),
                        "recovery_required",
                    )
                    check(
                        digest(read(self.path)) in (old["digest"], head["digest"]),
                        "recovery_required",
                    )
                else:
                    check(
                        not head["previous"] or pending.get("takeover") is True,
                        "recovery_required",
                    )
                self.activate(head, self.replica(head))
            else:
                check(
                    pending["previous"] == head["digest"]
                    and pending["generation"] == head["generation"] + 1,
                    "recovery_required",
                )
                check(digest(read(self.path)) == head["digest"], "recovery_required")
                self.discard_transition(head, pending)
        self.check_files(head)
        receipt = verify(self.key, read(self.active), "active")
        check(
            all(
                receipt.get(k) == head[k]
                for k in ("instance", "term", "digest", "generation")
            ),
            "recovery_required",
        )
        self.term = head["term"]
        data = read(self.path)
        check(digest(data) == head["digest"], "recovery_required")
        self.replica(head)
        if self.cached and self.cached[0] == head["digest"]:
            from . import daily_schema, vault_schema

            db = vault_schema.connect()
            db.deserialize(self.cached[1])
            db.execute("PRAGMA temp_store=MEMORY")
            db.execute("PRAGMA foreign_keys=ON")
            daily_schema.check_integrity(db)
        else:
            db = self.decode(data, head)
            self.remember(head, db)
        return db, head

    def decode(self, data, head):
        return vault.open_db(
            data,
            self.key,
            instance=head["instance"],
            generation=head["generation"],
            purpose="active",
        )

    def remember(self, head, db):
        self.cached = (head["digest"], db.serialize())

    def commit(self, db, old, *, first=False, next_term=None, next_key=None):
        instance = old["instance"]
        generation = old["generation"] + 1
        key = next_key or self.key
        data = vault.seal(
            db, key, instance=instance, generation=generation, purpose="active"
        )
        inventory = vault.inventory(db, key)
        now = int(time.time())
        changes = [c for c in old["changes"] if c[0] > now - LIFETIME]
        # Account-level changes, deletion markers and opaque operation-state digests only.
        before = old.get("inventory", {})
        delta = {
            k: v
            for k, v in inventory["groups"].items()
            if before.get("groups", {}).get(k) != v
        }
        removed = sorted(set(before.get("groups", {})) - set(inventory["groups"]))
        changed_objects = {}
        for group in set(delta) | set(removed):
            previous = before.get("objects", {}).get(group, {})
            current = inventory["objects"].get(group, {})
            changed_objects[group] = {
                k: current.get(k)
                for k in previous.keys() | current.keys()
                if previous.get(k) != current.get(k)
            }
        changes.append(
            [now, generation, delta, removed, changed_objects, inventory["authority"]]
        )
        head = {
            "instance": instance,
            "generation": generation,
            "term": next_term or old["term"],
            "previous": old["digest"],
            "digest": digest(data),
            "inventory": inventory,
            "changes": changes,
            "created": now,
            "verified": old["verified"],
        }
        pending = {
            k: head[k] for k in ("term", "instance", "previous", "generation", "digest")
        }
        if next_key is not None:
            pending["old_receipt"] = digest(read(self.active))
        if next_term is not None:
            pending["takeover"] = True
            pending["old_term"] = old["term"]
        raw = signed(key, pending, "transition")
        if next_key is not None:
            atomic(
                self.before_rotation,
                signed(self.key, dict(pending, rotation=digest(raw)), "pre-rotate"),
            )
        atomic(self.journal, raw)
        atomic(self.stage, data)
        atomic(self.recovery / self.filename(head), data)
        check(digest(read(self.stage)) == head["digest"])
        self.replica(head)
        if not first:
            current = self.state()
            check(
                all(
                    current[k] == old[k]
                    for k in ("term", "instance", "generation", "digest")
                ),
                "writer_fenced",
            )
        atomic(self.head, signed(key, head, "head"), exclusive=first)
        self.key, self.term = key, head["term"]
        self.activate(head, data)
        self.remember(head, db)
        return head

    @contextmanager
    def transaction(self, write=False, after=None):
        # Don't keep the file locks during long-running readers or network calls.
        with locked(self.root), locked(self.recovery):
            check(not (self.root / ".oa-maintenance").exists(), "migration_in_progress")
            db, head = self.load()
            if write:
                with closing(db):
                    changes = db.total_changes
                    version = db.execute("PRAGMA schema_version").fetchone()[0]
                    with db:
                        db.execute("BEGIN IMMEDIATE")
                        yield db
                    if (
                        db.total_changes == changes
                        and db.execute("PRAGMA schema_version").fetchone()[0] == version
                    ):
                        return
                    self.commit(db, head)
                    if after:
                        after(db)
                return
        with closing(db), db:
            db.execute("PRAGMA query_only=ON")
            db.execute("BEGIN")
            yield db
