"""Authenticated, per-owner persistence for an in-memory Hub.

The only persistent format is a versioned sequence of logical records. A
single MAC covers all frames, lengths and the caller's expected context.
No database pages or SQL from a container ever reach SQLite.
"""

import hashlib
import hmac
import json
import os
import sqlite3
import struct
from contextlib import closing
from functools import wraps

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import vault_schema as schema
from .store import Fault
from .vault_schema import VaultError, check, new

__all__ = [
    "VaultError",
    "clone",
    "import_legacy",
    "inventory",
    "new",
    "open_db",
    "recover_groups",
    "seal",
    "verify_credentials",
]
# Version 1: 32-byte opaque owner tag, 60-byte wrapped DEK (12+32+16),
# ciphertext size in bytes, then a fresh 12-byte nonce and AES-GCM payload.
MAGIC = b"OpenAlong\0Vault\x01"
FRAME = struct.Struct(">32s60sQ")
MAC = 32


def _boundary(fn):
    @wraps(fn)
    def guarded(*args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except (
            InvalidTag,
            ValueError,
            TypeError,
            LookupError,
            sqlite3.Error,
            OverflowError,
            RecursionError,
            struct.error,
            Fault,
        ):
            raise VaultError("vault_integrity_failed") from None

    return guarded


def _blob(value):
    check(isinstance(value, bytes))
    return {"b": value.hex()}


def _json(value):
    return json.dumps(
        value,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
        default=_blob,
        allow_nan=False,
    ).encode("utf-8")


def _cell(value):
    if isinstance(value, dict) and value.keys() == {"b"}:
        return bytes.fromhex(value["b"])
    check(value is None or type(value) in (int, str, float))
    return value


def _derive(key, purpose, instance=""):
    check(type(key) is bytes and len(key) == 32)
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=MAGIC,
        info=_json([instance, purpose]),
    ).derive(key)


def _mac(key, payload):
    return hmac.digest(key, payload, "sha256")


def _context(instance, generation, purpose):
    check(
        isinstance(instance, str) and instance and isinstance(purpose, str) and purpose
    )
    check(type(generation) is int and generation >= 0)
    return MAGIC + _json([instance, generation, purpose])


def _encrypt(cipher, data, aad):
    nonce = os.urandom(12)
    return nonce + cipher.encrypt(nonce, data, aad)


def _decrypt(cipher, data, aad):
    return cipher.decrypt(data[:12], data[12:], aad)


def _groups(db):
    from . import memory

    profile = schema.inspect(db)
    check(db.execute("PRAGMA foreign_key_check").fetchone() is None)
    memory.check_integrity(db)
    from . import daily_schema

    daily_schema.check_integrity(db)
    return schema.partition(schema.read(db, profile))


def _layout(profile):
    columns = schema.registry()[3]
    return hashlib.sha256(_json({t: columns[t] for t in profile})).hexdigest()


@_boundary
def clone(db):
    """Copy a trusted, in-memory working database, including triggers."""
    check(db.execute("PRAGMA database_list").fetchone()[2] == "")
    copy = schema.connect()
    try:
        copy.deserialize(db.serialize())
        return copy
    except BaseException:
        copy.close()
        raise


@_boundary
def import_legacy(db):
    """Project approved columns only, in one read transaction including WAL."""
    begin = not db.in_transaction
    trusted = db.execute("PRAGMA trusted_schema").fetchone()[0]
    db.execute("PRAGMA trusted_schema=OFF")
    try:
        if begin:
            db.execute("BEGIN")
        profile = schema.inspect(db, legacy=True)
        data = schema.read(db, profile)
        if profile == schema.registry()[0].keys():
            # The first Hub schema predates review previews and their epoch.
            # Retrying an interrupted migration must produce the same inventory.
            with closing(new()) as fresh:
                fresh.execute("UPDATE memory_epoch SET rev='pre-consolidation'")
                data = {**schema.read(fresh, schema.inspect(fresh)), **data}
        schema.partition(data)
        return schema.restore(data)
    finally:
        if begin:
            db.rollback()
        if trusted:
            db.execute("PRAGMA trusted_schema=ON")


@_boundary
def verify_credentials(db, key):
    """Verify legacy Hub.seal values on the trusted migration candidate.

    wiki_refs retains only a digest of the locator used as AAD. Return the
    number requiring independent verification rather than guessing a locator.
    """
    from .wire_values import encode

    profile = schema.inspect(db)
    check(type(key) is bytes and len(key) == 32)
    cipher = AESGCM(key)
    for table, column in (
        ("services", "credential"),
        ("requests", "payload"),
        ("requests", "receipt"),
        ("confirmations", "payload"),
    ):
        if table not in profile:
            continue
        source = f"{table} AS t"
        owner = "t.owner"
        if table == "requests":
            source += " LEFT JOIN hosts AS h ON h.id=t.host"
            owner = "coalesce(t.owner,h.owner)"
        for account, ref, value in db.execute(
            f"SELECT {owner},t.id,t.{column} FROM {source} WHERE t.{column} IS NOT NULL"
        ):
            # The historical TEXT receipt column also holds BLOB ciphertext.
            if column == "receipt" and isinstance(value, str):
                continue
            check(account and ref and type(value) is bytes)
            _decrypt(cipher, value, encode([account, ref]).encode()).decode()
    return db.execute("SELECT count(*) FROM wiki_refs").fetchone()[0]


@_boundary
def seal(db, key, *, instance, generation, purpose):
    context = _context(instance, generation, purpose)
    wrap = AESGCM(_derive(key, "wrap", instance))
    labels = _derive(key, "owner", instance)
    groups = _groups(db)
    layout = _layout(groups[None])
    frames = bytearray()
    for owner, rows in groups.items():
        alias = _mac(labels, _json(owner))
        aad = context + alias
        data_key = AESGCM.generate_key(bit_length=256)
        wrapped = _encrypt(wrap, data_key, aad)
        body = _encrypt(AESGCM(data_key), _json([layout, owner, rows]), aad)
        frames.extend(FRAME.pack(alias, wrapped, len(body)))
        frames.extend(body)
    manifest = _mac(_derive(key, "manifest", instance), context + frames)
    return MAGIC + manifest + frames


def _assemble(groups):
    check(None in groups)
    data = {t: [] for t in groups[None]}
    for group in groups.values():
        for name, rows in group.items():
            data[name].extend(rows)
    for rows in data.values():
        rows.sort(key=lambda r: r[0])
    # Independent recomputation also catches accidental cross-owner writes.
    check(schema.partition(data) == groups)
    return schema.restore(data)


@_boundary
def open_db(data, key, *, instance, generation, purpose):
    context = _context(instance, generation, purpose)
    check(type(data) is bytes and data.startswith(MAGIC))
    offset = len(MAGIC) + MAC
    tag = data[len(MAGIC) : offset]
    expected = _mac(_derive(key, "manifest", instance), context + data[offset:])
    check(hmac.compare_digest(tag, expected))
    wrap = AESGCM(_derive(key, "wrap", instance))
    labels = _derive(key, "owner", instance)
    groups = {}
    layouts = set()
    while offset < len(data):
        alias, wrapped, length = FRAME.unpack_from(data, offset)
        offset += FRAME.size
        check(28 <= length <= len(data) - offset)
        aad = context + alias
        data_key = _decrypt(wrap, wrapped, aad)
        clear = _decrypt(AESGCM(data_key), data[offset : offset + length], aad)
        offset += length
        layout, owner, group = json.loads(clear)
        check(type(group) is dict and owner not in groups)
        check(hmac.compare_digest(alias, _mac(labels, _json(owner))))
        layouts.add(layout)
        groups[owner] = {
            name: [tuple(_cell(c) for c in row) for row in rows]
            for name, rows in group.items()
        }
    check(None in groups and layouts == {_layout(groups[None])})
    return _assemble(groups)


# Stable keyed identifiers let the external ledger recognize removals,
# permission changes and terminal task states without holding titles or bodies.
TRACKED = {
    "daily_projects": ("owner",),
    "daily_access": ("project", "host"),
    "daily_versions": ("id",),
    "daily_branch_resolutions": ("version", "superseded_tip"),
    "daily_model_grants": ("owner",),
    "daily_model_runtime": ("owner",),
    "daily_jobs": ("id",),
    "daily_attempts": ("id",),
    "daily_tombstones": ("id",),
    "memories": ("id",),
    "projects": ("id",),
    "records": ("id",),
    "import_items": ("id",),
    "import_batches": ("id",),
    "requests": ("host", "service", "idem", "id"),
    "model_tasks": ("id",),
    "confirmations": ("id",),
    "hosts": ("id",),
    "sessions": ("host",),
    "services": ("id",),
    "members": ("owner",),
    "account_policy": ("owner",),
    "grants": ("host", "kind", "target"),
    "account_grants": ("kind", "target"),
    "review_licenses": ("host", "service", "ref"),
    "write_rights": ("host",),
    "policies": ("host",),
    "model_scopes": ("id",),
}
AUTHORITY = {
    "daily_projects",
    "daily_access",
    "daily_model_grants",
    "domain",
    "members",
    "hosts",
    "grants",
    "sessions",
    "refreshes",
    "accesses",
    "services",
    "account_policy",
    "account_grants",
    "policies",
    "write_rights",
    "review_licenses",
    "remotes",
    "model_scopes",
    "rule_reviews",
}


def _inventory(groups, key):
    secret = _derive(key, "recovery")
    columns = schema.registry()[3]

    def digest(value):
        return _mac(secret, _json(value)).hex()

    versions = {}
    objects = {}
    rights = {}
    for owner, rows in groups.items():
        group = digest(["owner", owner])
        versions[group] = digest(["version", group, rows])
        permissions = {t: r for t, r in rows.items() if t in AUTHORITY and r}
        if permissions:
            rights[group] = digest(["rights", group, permissions])
        tracked = objects[group] = {}
        for name in rows.keys() & TRACKED.keys():
            indices = [columns[name].index(k) + 1 for k in TRACKED[name]]
            for row in rows[name]:
                ref = digest([group, name, [row[i] for i in indices]])
                tracked[ref] = digest([ref, row])
    return {
        "format": 1,
        "system": digest(["owner", None]),
        "groups": versions,
        "authority": digest(rights),
        "objects": objects,
    }


@_boundary
def inventory(db, key):
    return _inventory(_groups(db), key)


@_boundary
def recover_groups(db, key, old_inventory, new_inventory, *, source_inventory=None):
    """Use externally authenticated inventories; never infer updated values.

    A sanitized backup can be compared with its original, pre-invalidation
    inventory. In either case the input itself remains unmodified.
    """
    groups = _groups(db)
    check(_inventory(groups, key) == old_inventory)
    source = old_inventory if source_inventory is None else source_inventory
    system = old_inventory["system"]
    for inv in (source, new_inventory):
        check(inv["format"] == 1 and inv["system"] == system)
        check(type(inv["groups"]) is dict and type(inv["objects"]) is dict)
        check(inv["groups"].keys() == inv["objects"].keys())
        check(type(inv["authority"]) is str and len(inv["authority"]) == 64)
    check(source["groups"][system] == new_inventory["groups"][system])
    secret = _derive(key, "recovery")
    names = {_mac(secret, _json(["owner", owner])).hex(): owner for owner in groups}
    all_ids = set(names) | source["groups"].keys() | new_inventory["groups"].keys()
    missing = {
        gid
        for gid in all_ids
        if gid not in names
        or gid not in source["groups"]
        or source["groups"][gid] != new_inventory["groups"].get(gid)
        or source["objects"][gid] != new_inventory["objects"].get(gid)
    }
    if not missing:
        check(source["authority"] == new_inventory["authority"])
    # A used invitation references another member. Do not reopen it or lift
    # the dependent record into a different group after removing that member.
    while True:
        owners = {names[g] for g in missing if g in names}
        affected = {
            gid
            for gid, owner in names.items()
            if gid not in missing
            and any(r[-1] in owners for r in groups[owner].get("invites", ()))
        }
        if not affected:
            break
        missing.update(affected)
    check(system not in missing)
    safe = {owner: groups[owner] for gid, owner in names.items() if gid not in missing}
    candidate = _assemble(safe)
    candidate.execute("PRAGMA query_only=ON")
    return candidate, sorted(missing)
