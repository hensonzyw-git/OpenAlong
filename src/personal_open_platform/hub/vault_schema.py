"""Trusted Hub schemas and the ownership boundary for logical snapshots."""

import json
import sqlite3
from contextlib import closing
from functools import lru_cache


class VaultError(ValueError):
    """Safe to report without exposing SQLite input, credentials or user material."""


def check(ok):
    if not ok:
        raise VaultError("vault_integrity_failed")


def connect():
    db = sqlite3.connect(":memory:", check_same_thread=False)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA temp_store=MEMORY")
    db.execute("PRAGMA foreign_keys=ON")
    db.execute("PRAGMA journal_mode=MEMORY")
    # SQLite builds without this optional extension API already prohibit loading.
    if hasattr(db, "enable_load_extension"):
        db.enable_load_extension(False)
    return db


def _base():
    from . import consolidation, memory, semantic, store, weekly

    return (
        store.SCHEMA
        + memory.SCHEMA
        + consolidation.SCHEMA
        + semantic.SCHEMA
        + weekly.SCHEMA
        + store.METRICS
    )


def new():
    db = connect()
    db.executescript(_base())
    return db


# Parent resources. Multiple entries must agree. Actors are NOT the owner of
# their project. Invite issuers and recipients may be different members.
DIRECT = {
    "hosts",
    "memories",
    "services",
    "projects",
    "memory_changes",
    "import_batches",
    "model_accounts",
    "model_scopes",
    "rule_reviews",
    "members",
    "account_policy",
    "account_grants",
}
GLOBAL = {"daily_delete_scopes", "domain", "checkpoint", "memory_epoch"}
ADMIN_EVENTS = {"invite", "cancel_invite", "registered", "disable", "enable"}
LINKS = {
    "history": ("memory:memories",),
    "memory_details": ("memory:memories",),
    "memory_names": ("memory:memories",),
    "memory_stops": ("memory:memories", "target:memories"),
    "memory_candidates": ("memory:memories", "host:hosts"),
    "memory_deferred": ("memory:memories",),
    "memory_dismissed": ("memory:memories",),
    "memory_change_refs": ("change_id:memory_changes", "memory:memories"),
    "memory_grant_revisions": ("host:hosts",),
    "import_items": ("batch:import_batches", "memory:memories"),
    "import_previews": ("batch:import_batches",),
    "import_results": ("batch:import_batches", "memory:memories"),
    "model_runs": ("scope:model_scopes",),
    "model_tasks": ("run:model_runs",),
    "model_coverage": ("task:model_tasks",),
    "model_checks": ("task:model_tasks",),
    "model_failures": ("task:model_tasks",),
    "model_advice": ("scope:model_scopes", "task:model_tasks"),
    "grants": ("host:hosts",),
    "wiki_refs": ("service:services",),
    "project_bindings": ("project:projects",),
    "git_reviews": ("project:projects",),
    "records": ("project:projects",),
    "decisions": ("project:projects", "record:records"),
    "requests": ("host:hosts", "service:services"),
    "review_prompts": ("task:requests",),
    "review_origins": ("task:requests",),
    "review_decisions": ("task:requests",),
    "review_drafts": ("task:requests",),
    "sessions": ("host:hosts",),
    "refreshes": ("host:hosts",),
    "accesses": ("host:hosts",),
    "write_rights": ("host:hosts",),
    "review_licenses": ("host:hosts", "service:services"),
    "invites": ("issued:members",),
    "browsers": ("owner:members",),
    "policies": ("host:hosts",),
    "creations": ("host:hosts", "project:projects"),
    "confirmations": ("host:hosts",),
    "remotes": ("service:services",),
    "last_business": ("host:hosts",),
    "calls": ("host:hosts",),
    "daily_projects": (
        "owner:members",
        "project:projects",
    ),
    "daily_access": (
        "owner:members",
        "project:projects",
        "host:hosts",
    ),
    "daily_conversations": (
        "project:projects",
        "origin_host:hosts",
    ),
    "daily_messages": ("conversation:daily_conversations",),
    "daily_snapshots": (
        "conversation:daily_conversations",
        "record:records",
    ),
    "daily_versions": ("project:projects",),
    "daily_deliveries": (
        "snapshot:daily_snapshots",
        "version:daily_versions",
    ),
    "daily_branch_resolutions": (
        "version:daily_versions",
        "superseded_tip:daily_versions",
    ),
    "daily_model_grants": (
        "owner:members",
        "project:projects",
    ),
    "daily_model_runtime": (
        "owner:members",
        "project:projects",
    ),
    "daily_jobs": (
        "project:projects",
        "snapshot:daily_snapshots",
    ),
    "daily_job_messages": (
        "job:daily_jobs",
        "message:daily_messages",
    ),
    "daily_folds": (
        "conversation:daily_conversations",
        "message:daily_messages",
        "job:daily_jobs",
    ),
    "daily_attempts": (
        "owner:members",
        "project:projects",
        "job:daily_jobs",
    ),
    "daily_tombstones": ("project:projects",),
}
SPECIAL = {"audit", "request_metrics", "events"}
TARGETS = {"project": "projects", "service": "services", "memory": "memories"}
# Only these columns may be absent from an existing relation.
OPTIONAL = {
    ("daily_jobs", "snapshot"),
    ("daily_attempts", "job"),
    ("memory_stops", "target"),
    ("import_items", "memory"),
    ("import_results", "memory"),
    ("memory_candidates", "host"),
    ("model_advice", "task"),
}
PARENTS = {link.split(":")[1] for links in LINKS.values() for link in links} | {
    "audit",
    "decisions",
    "import_items",
    "model_advice",
}


def tables(db):
    # Inspect only the catalog. No execution of sqlite_schema.sql, views,
    # generated columns, virtual tables, source indexes or triggers.
    return dict(
        db.execute(
            "SELECT name,sql FROM main.sqlite_schema WHERE type IN ('table','view')"
        )
    )


@lru_cache(maxsize=1)
def registry():
    """Determine the known table sets from trusted code, not the input."""
    from . import accounts, continuous, semantic, store

    profiles = {}
    with closing(connect()) as ref:
        ref.executescript(store.SCHEMA)
        earliest = tables(ref)
        ref.executescript(_base())
        profiles[frozenset(tables(ref))] = ""
        ref.executescript(accounts.SCHEMA)
        profiles[frozenset(tables(ref))] = accounts.SCHEMA
    with closing(new()) as ref:
        extension = continuous.SCHEMA + semantic.CHECKPOINTS
        ref.executescript(extension)
        profiles[frozenset(tables(ref))] = extension
        ref.executescript(accounts.web_schema())
        complete = tables(ref)
        profiles[frozenset(complete)] = extension + accounts.web_schema()
        from . import daily_schema

        ref.executescript(daily_schema.SCHEMA)
        complete = tables(ref)
        profiles[frozenset(complete)] = (
            extension + accounts.web_schema() + daily_schema.SCHEMA
        )
        check(complete.keys() == DIRECT | GLOBAL | LINKS.keys() | SPECIAL)
        columns = {
            name: tuple(r[1] for r in ref.execute(f'PRAGMA table_info("{name}")'))
            for name in complete
        }
        return earliest, profiles, complete, columns


def inspect(db, *, legacy=False):
    earliest, profiles, definitions, _ = registry()
    found = tables(db)
    check(all(k in definitions and definitions[k] == sql for k, sql in found.items()))
    if legacy and found == earliest:
        return frozenset(found)
    check(frozenset(found) in profiles)
    return frozenset(found)


@lru_cache(maxsize=8)
def template(profile):
    """Cache only an EMPTY schema created by our code, without triggers."""
    profiles = registry()[1]
    check(profile in profiles)
    with closing(new()) as db:
        db.executescript(profiles[profile])
        # Everything here is from the application, never the source catalog.
        handlers = list(
            db.execute(
                "SELECT name,sql FROM sqlite_schema WHERE type='trigger' ORDER BY rowid"
            )
        )
        for name, _ in handlers:
            db.execute(f'DROP TRIGGER "{name}"')
        with db:
            db.execute("DELETE FROM memory_epoch")
        return db.serialize(), tuple(sql for _, sql in handlers)


def restore(data):
    """Load ordered logical rows without firing business triggers."""
    from . import memory

    columns = registry()[3]
    schema, triggers = template(frozenset(data))
    db = connect()
    try:
        db.deserialize(schema)
        db.execute("PRAGMA foreign_keys=OFF")
        with db:
            for name, rows in data.items():
                if rows:
                    marks = ",".join("?" for _ in range(len(columns[name]) + 1))
                    db.executemany(
                        f'INSERT INTO "{name}" (rowid, {",".join(columns[name])}) VALUES({marks})',
                        rows,
                    )
        db.execute("PRAGMA foreign_keys=ON")
        check(db.execute("PRAGMA foreign_key_check").fetchone() is None)
        # Include rowid and original cell values in the post-load comparison.
        for name, rows in data.items():
            check(read(db, [name])[name] == rows)
        for sql in triggers:
            db.execute(sql)
        memory.check_integrity(db)
        from . import daily_schema

        daily_schema.check_integrity(db)
        return db
    except BaseException:
        db.close()
        raise


def read(db, profile):
    """Stable rowids preserve pagination and insertion/merge order."""
    columns = registry()[3]
    return {
        name: [
            tuple(r)
            for r in db.execute(
                f'SELECT rowid, {",".join(columns[name])} FROM main."{name}" NOT INDEXED ORDER BY rowid'
            )
        ]
        for name in sorted(profile)
    }


def _materials(name, row):
    if name == "model_scopes":
        selection = json.loads(row["selection"])
        check(type(selection) is dict)
        for key in ("ids", "known", "exclude", "edited", "pinned", "basis", "adopted"):
            yield from selection.get(key, ())
    elif name == "model_failures":
        yield row["lhs"]
        yield row["rhs"]
    elif row["refs"]:
        yield from json.loads(row["refs"])


def partition(data):
    """Verify resource ownership before encryption and after reconstruction."""
    columns = registry()[3]
    groups = {None: {name: [] for name in sorted(data)}}
    owners = {table: {} for table in PARENTS}
    records = {}
    decisions = {}
    changes = {}
    check(not data.get("daily_delete_scopes"))
    check(len(data["memory_epoch"]) == 1)
    for name in (
        *sorted(GLOBAL),
        *sorted(DIRECT),
        "audit",
        "events",
        *LINKS,
        "request_metrics",
    ):
        for values in data.get(name, ()):
            row = dict(zip(columns[name], values[1:], strict=True))
            if name in GLOBAL:
                owner = None
            elif name == "events":
                # Administrative history retains the actor identifier even
                # when that actor's account is quarantined during recovery.
                if row["action"] in ADMIN_EVENTS:
                    check(isinstance(row["actor"], str) and row["actor"])
                    owner = None
                else:
                    check(row["actor"] in owners["members"])
                    owner = row["actor"]
            elif name == "audit":
                owner = row["owner"]
                if owner is None:
                    check(row["action"] == "diagnostics.export")
                else:
                    check(isinstance(owner, str) and owner)
            elif name == "request_metrics":
                ident = row["id"]
                sources = {
                    t[ident]
                    for t in (owners["audit"], owners["model_tasks"])
                    if ident in t
                }
                check(len(sources) == 1)
                owner = sources.pop()
            else:
                linked = set()
                # Older request rows may derive ownership solely from host
                # and service. Every present claim must agree with both.
                if row.get("owner") is not None:
                    linked.add(row["owner"])
                for link in LINKS.get(name, ()):
                    field, parent = link.split(":")
                    value = row[field]
                    if value is None and (name, field) in OPTIONAL:
                        continue
                    check(value is not None and value in owners[parent])
                    linked.add(owners[parent][value])
                check(len(linked) == 1)
                owner = linked.pop()
                check(isinstance(owner, str) and owner)
            if name in PARENTS:
                ident = row["owner" if name == "members" else "id"]
                check(ident is not None and ident not in owners[name])
                owners[name][ident] = owner
            if name == "records":
                records[row["id"]] = row["project"]
            if name == "memory_change_refs":
                changes.setdefault(row["change_id"], set()).add(row["memory"])
            if name == "decisions":
                check(records[row["record"]] == row["project"])
                decisions[row["id"]] = row["project"]
            groups.setdefault(owner, {}).setdefault(name, []).append(values)

    # Check non-FK resource links after primary ownership is known. A retained
    # terminal reference may outlive the deleted target but may never rebind.
    for owner, group in groups.items():
        for values in group.get("memory_changes", ()):
            row = dict(zip(columns["memory_changes"], values[1:]))
            old, new = json.loads(row["original"]), json.loads(row["result"])
            check(type(old) is dict and type(new) is dict)
            check(old.keys() <= new.keys() == changes.get(row["id"], set()))
            for item in (*old.values(), *new.values()):
                check(type(item) is dict)
                for host in item["sharing"]:
                    check(owners["hosts"].get(host, owner) == owner)
        for name in ("model_scopes", "model_tasks", "model_advice", "model_failures"):
            for values in group.get(name, ()):
                row = dict(zip(columns[name], values[1:]))
                for key in _materials(name, row):
                    check(key[:2] in ("m:", "d:"))
                    target = "memories" if key[:2] == "m:" else "import_items"
                    check(owners[target].get(key[2:], owner) == owner)
        for name in ("grants", "account_grants", "memory_grant_revisions"):
            for values in group.get(name, ()):
                row = dict(zip(columns[name], values[1:]))
                if row["kind"] != "collection":
                    target = owners[TARGETS[row["kind"]]]
                    if name == "memory_grant_revisions" and row["target"] not in target:
                        continue
                    check(target.get(row["target"]) == owner)
        for values in group.get("records", ()):
            row = dict(zip(columns["records"], values[1:]))
            payload = json.loads(row["payload"] or "{}")
            check(type(payload) is dict)
            if payload.get("corrects"):
                check(records.get(payload["corrects"]) == row["project"])
        for values in group.get("decisions", ()):
            row = dict(zip(columns["decisions"], values[1:]))
            if row["supersedes"]:
                check(decisions.get(row["supersedes"]) == row["project"])
        for name, field, parent in (
            ("model_scopes", "batch", "import_batches"),
            ("model_checks", "advice", "model_advice"),
            ("import_results", "change_id", "memory_changes"),
            ("confirmations", "target", "memories"),
            ("calls", "service", "services"),
            ("audit", "host", "hosts"),
        ):
            for values in group.get(name, ()):
                row = dict(zip(columns[name], values[1:]))
                if row[field] in owners[parent]:
                    check(owners[parent][row[field]] == owner)
    return groups
