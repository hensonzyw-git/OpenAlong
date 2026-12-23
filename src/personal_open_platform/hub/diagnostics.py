"""Local operator only. No owner login, web route, model client or worker."""

import argparse
import asyncio
import hashlib
import json
import logging
import os
import re
import sqlite3
import stat
import time
from contextlib import asynccontextmanager, closing, contextmanager, suppress
from pathlib import Path

from . import entry, operations, review_mcp, services
from .release_info import PRODUCT_VERSION
from .store import uid

ACTIONS = {
    *entry.TOOLS,
    *entry.daily_tools.DAILY_PROJECT_TOOLS,
    *review_mcp.SPECS,
    "project.create",
    "unrecognized",
    "authorization",
    "console",
    "console.login",
    "console.approval",
    "console.transfer",
    "memory.migrate",
    "memory.weekly",
}.union(*services.READ.values(), *services.WRITE.values())
RESULTS = {
    "committed",
    "verified",
    "not_confirmed",
    "pending_readback",
    "retired",
    "conversation_incomplete",
    "conversation_too_large",
    "conversation_changed",
    "submission_expired",
    "idempotency_conflict",
    "branch_changed",
    "branched",
    "daily_capacity_exceeded",
    "source_unverified",
    "copy_not_permitted",
    "event_retired",
    "storage_declined",
    "available",
    "invalid_anchor",
    "request_too_large",
    "ok",
    "miss",
    "hit",
    "invalid_token",
    "unknown_or_denied_tool",
    "read_only",
    "key_mismatch",
    "key_required",
    "integrity_failed",
    "provider_rejected",
    "provider_forbidden",
    "invalid_json",
    "authentication_failed",
    "upstream_unavailable",
    "provider_unavailable",
    "invalid_response",
    "role_required",
    "host_inactive",
    "access_expired",
    "open",
    "budget",
    "done",
    "resumed",
    "not_sent",
    "pending",
    "sending",
    "partial",
    "unknown",
    "stale",
    "settled",
    "cancelled",
    "expired",
    "invalid_output",
    "auth_failed",
    "usage_mismatch",
    "rate_limited",
    "service_error",
    "insufficient_balance",
    "some_stale",
    "billing_mismatch",
    "failed_requeued",
    "rate_expired",
    "not_configured",
    "business_unsuccessful",
    "internal_error",
    "forbidden",
    "invalid_arguments",
    "version_conflict",
    "owner_confirmation_required",
    "invalid_input",
    "unavailable_tool",
    "method",
    "wrong_host",
    "failed",
    "operations_denied",
    "operations_unavailable",
    "operation_outcome_unknown",
    "service_reauthorization_required",
    "login_required",
    "signin_unavailable",
    "invalid_scope",
    "missing_scope",
    "invalid_grant",
    "wrong_audience",
}
REQUEST = re.compile(r"[0-9a-f]{32}")


def readiness(db):
    """Counts only. The loopback callback state is process-local, not in SQLite."""

    def count(table, condition):
        return db.execute(f"SELECT count(*) FROM {table} WHERE {condition}").fetchone()[
            0
        ]

    return {
        "memory_totals": {
            "entries_including_inactive": count("memories", "1"),
            "versions": count("history", "1"),
            "aliases": count("memory_names", "alias IS NOT NULL"),
            "exceptions": count("memory_details", "scene<>''"),
            "permissions": count("grants", "kind IN ('collection','memory')"),
            "candidates": count("memory_candidates", "1"),
            "deferred": count("memory_deferred", "1"),
            "batches": count("import_batches", "1"),
            "receipts": count("model_checks", "1"),
            "weekly_rules": count("rule_reviews", "1")
            if count("sqlite_master", "type='table' AND name='rule_reviews'")
            else None,
        },
        "model_pending": count("model_tasks", "state='pending'"),
        "model_sending": count("model_tasks", "state='sending'"),
        "model_unsettled": count(
            "model_tasks",
            "state IN ('unknown','usage_mismatch') OR problem='billing_mismatch'",
        ),
        "model_plans": count("model_scopes", "state='active'"),
        "model_advice": count("model_advice", "state IN ('open','defer')"),
        "drafts": count("import_items", "state IN ('pending','sensitive')"),
        "save_confirmations": count("confirmations", "status='pending'")
        if count("sqlite_master", "type='table' AND name='confirmations'")
        else None,
        "service_requests": {
            state: db.execute(
                "SELECT count(*) FROM requests WHERE state=?", (state,)
            ).fetchone()[0]
            for state in ("pending", "in_progress", "unknown", "sent_for_review")
        },
        "legacy_callbacks": None,
        "manual_checks": [
            "停止发起新授权，另行核实在途回调已完成或明确作废。数据库无法提供在途回调数。",
            "核对账号、授权、费用、原任务、项目维护与恢复能力。本报告不能批准切换。",
        ],
    }


# No SELECT * or payloads. Never export owner/host identity or untrusted labels.
LOG = """
WITH events AS (
  SELECT id, created, action, result, NULL problem, NULL reserved, NULL cost, 'mcp' stage, owner FROM audit
  WHERE owner IS NOT NULL AND rowid > :after
  UNION ALL
  SELECT t.id, coalesce(t.started, r.created),
         CASE WHEN s.batch='' THEN 'memory.weekly' ELSE 'memory.migrate' END,
         t.state, t.problem,t.reserved,t.cost,r.state,s.owner
  FROM model_tasks t JOIN model_runs r ON r.id=t.run JOIN model_scopes s ON s.id=r.scope
)
SELECT e.id,e.created,e.action,e.result,e.problem,e.reserved,e.cost,m.elapsed_ms,m.comparisons,e.stage,e.owner
FROM events e LEFT JOIN request_metrics m ON m.id=e.id
WHERE (:since IS NULL OR e.created>=:since) AND (:until IS NULL OR e.created<:until)
AND (:request_id IS NULL OR e.id=:request_id) AND (:action IS NULL OR e.action=:action)
ORDER BY e.created,e.id
"""


def sanitized(db, filters):
    """Only the business process runs this query, against its in-memory view."""
    for (
        request,
        created,
        action,
        result,
        problem,
        reserve,
        cost,
        elapsed,
        pairs,
        stage,
        owner,
    ) in db.execute(LOG, {"after": 0, **filters}):
        if (
            action not in ACTIONS
            or not isinstance(request, str)
            or not REQUEST.fullmatch(request)
            or type(created) is not int
        ):
            continue
        billing = None
        if action in ("memory.weekly", "memory.migrate"):
            if result in ("unknown", "usage_mismatch") or problem == "billing_mismatch":
                billing = "unsettled"
            elif result == "sending":
                billing = "reserved"
            elif result == "pending" or problem == "not_sent":
                billing = "not_sent"
            elif type(cost) is int:
                billing = "recorded"
        row = {
            "request_id": request,
            "operation": action,
            "stage": stage if stage == "mcp" or stage in RESULTS else "other",
            "billing": billing,
            "result": result if result in RESULTS else "other",
            "error": problem if problem is None or problem in RESULTS else "other",
            "time": created,
            "elapsed_ms": elapsed,
            "comparisons": pairs,
            "reserved_micro_cny": reserve,
            "cost_micro_cny": cost,
        }
        # Even an old malformed ledger must not pass arbitrary strings through
        # fields declared INTEGER (SQLite permits values of other types).
        yield (
            owner,
            {
                k: v
                if k
                in ("request_id", "operation", "result", "error", "stage", "billing")
                or type(v) is int
                else None
                for k, v in row.items()
            },
        )


LIFETIME = 14 * 86400
STAGES = RESULTS | {
    "mcp",
    "identity",
    "console",
    "approval",
    "storage",
    "upstream",
    "model",
    "other",
}
BILLING = {"unsettled", "reserved", "not_sent", "recorded"}
COUNTS = ("elapsed_ms", "comparisons", "reserved_micro_cny", "cost_micro_cny")
DB_FILE = ".diagnostics.sqlite3"
STARTED = int(time.time())


def failure(exc):
    from cryptography.exceptions import InvalidTag
    from httpx import HTTPError

    from .protected import ProtectionError
    from .vault_schema import VaultError

    if isinstance(exc, operations.Fault):
        if exc.code in RESULTS:
            return exc.code
        if exc.status in (401, 403):
            return "forbidden"
    if isinstance(exc, (ProtectionError, VaultError, InvalidTag, sqlite3.Error)):
        return "integrity_failed"
    if isinstance(exc, HTTPError):
        return "upstream_unavailable"
    return "internal_error"


def safe_logging():
    """Installed at service startup, including before third-party debug logging."""
    original = logging.getLogRecordFactory()
    if getattr(original, "_oa_safe", False):
        return

    def clean(*a, **kw):
        record = original(*a, **kw)
        if not (
            record.name == operations.__name__
            and record.msg == "OpenAlong operations: %s"
            and type(record.args) is tuple
            and len(record.args) == 1
            and record.args[0] in operations.ALERTS
        ):
            record.msg, record.args = "OpenAlong runtime event", ()
        record.exc_info = record.exc_text = record.stack_info = None
        return record

    clean._oa_safe = True
    logging.setLogRecordFactory(clean)


def _safe(row):
    """Check again at the read boundary. Never pass arbitrary strings through."""
    req = row.get("request_id")
    op = row.get("operation")
    if (
        type(req) is not str
        or not REQUEST.fullmatch(req)
        or op not in ACTIONS
        or type(row.get("time")) is not int
    ):
        return None
    result = {"request_id": req, "operation": op, "time": row["time"]}
    for field, choices in (
        ("result", RESULTS),
        ("error", RESULTS),
        ("stage", STAGES),
        ("billing", BILLING),
    ):
        value = row.get(field)
        result[field] = (
            value if value in choices else None if value is None else "other"
        )
    for field in COUNTS:
        value = row.get(field)
        result[field] = value if type(value) is int and value >= 0 else None
    version = row.get("version")
    result["version"] = (
        version
        if type(version) is str
        and re.fullmatch(r"[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}", version)
        else None
    )
    return result


def path_for(hub):
    return Path(os.environ.get("OPENALONG_OPS_PROJECTION", hub.path.parent / DB_FILE))


def _verify_binding(db, identity):
    if db.execute("SELECT instance FROM binding").fetchall() != [(identity,)]:
        raise OSError("different_projection_instance")


@contextmanager
def _create(hub):
    path = path_for(hub)
    identity = operations.instance(hub.path.parent)
    shared = "OPENALONG_OPS_PROJECTION" in os.environ
    if shared:
        # The deployer must provision the dedicated group, directory and file.
        # Never infer the audit reader from the Hub's current group or umask.
        folder = path.parent.lstat()
        if (
            not path.is_absolute()
            or path.resolve().is_relative_to(hub.path.parent.resolve())
            or not stat.S_ISDIR(folder.st_mode)
            or folder.st_uid != os.getuid()
            or stat.S_IMODE(folder.st_mode) & 0o777 != 0o750
        ):
            raise OSError("unsafe_projection_directory")
    elif not path.exists():
        try:
            os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600))
        except FileExistsError:
            pass
    info = path.lstat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.getuid()
        or info.st_nlink != 1
        or stat.S_IMODE(info.st_mode) != (0o640 if shared else 0o600)
        or (shared and info.st_gid != folder.st_gid)
    ):
        raise OSError("unsafe_projection")
    with (
        closing(
            sqlite3.connect(
                path.absolute().as_uri() + "?mode=rw", uri=True, timeout=0.2
            )
        ) as out,
        out,
    ):
        out.execute("PRAGMA trusted_schema=OFF")
        out.execute("PRAGMA secure_delete=ON")
        out.execute("BEGIN IMMEDIATE")
        if not out.execute("SELECT 1 FROM sqlite_schema LIMIT 1").fetchone():
            out.execute("CREATE TABLE binding(instance TEXT PRIMARY KEY)")
            out.execute("INSERT INTO binding VALUES(?)", (identity,))
            out.execute("""CREATE TABLE projection(
                id TEXT PRIMARY KEY, at INTEGER, owner TEXT, row TEXT)""")
            out.execute(
                "CREATE TABLE totals(id INTEGER PRIMARY KEY, at INTEGER, row TEXT)"
            )
            out.execute("CREATE INDEX projection_time ON projection(at)")
        _verify_binding(out, identity)
        yield out


def _owner(owner):
    return hashlib.sha256(("account/" + owner).encode()).hexdigest() if owner else ""


def _write(out, rows, now):
    out.execute("DELETE FROM projection WHERE at<=?", (now - LIFETIME,))
    out.execute("DELETE FROM totals WHERE at<=?", (now - LIFETIME,))
    for owner, row in rows:
        if row["time"] <= now - LIFETIME or row["time"] > now:
            continue
        record = _safe(row)
        if record is None:
            continue
        if "version" not in row:
            record["version"] = PRODUCT_VERSION if row["time"] >= STARTED else None
            if record["operation"] in review_mcp.SPECS:
                record["stage"] = "approval"
            if record["result"] in (
                "forbidden",
                "role_required",
                "provider_forbidden",
                "read_only",
                "unknown_or_denied_tool",
                "missing_scope",
                "invalid_scope",
                "service_reauthorization_required",
            ):
                record["error"] = "forbidden"
            if record["result"] in ("key_required", "key_mismatch", "integrity_failed"):
                record["stage"] = "storage"
                record["error"] = "integrity_failed"
            if record["result"] in (
                "provider_rejected",
                "provider_unavailable",
                "upstream_unavailable",
            ):
                record["stage"] = "upstream"
                record["error"] = record["result"]
        out.execute(
            """INSERT INTO projection VALUES(?,?,?,?)
            ON CONFLICT(id) DO UPDATE SET row=json_set(excluded.row,'$.version',json_extract(projection.row,'$.version'))
            WHERE row<>excluded.row
            AND projection.owner=excluded.owner""",
            (row["request_id"], row["time"], _owner(owner), json.dumps(record)),
        )


def project(hub, db):
    """Post-commit, best effort only. Never join the business transaction."""
    try:
        now = int(time.time())
        with _create(hub) as out:
            metrics = db.execute(
                "SELECT 1 FROM sqlite_master WHERE name='request_metrics'"
            ).fetchone()
            if not metrics:
                return
            filters = {
                "since": now - LIFETIME + 1,
                "until": None,
                "request_id": None,
                "action": None,
            }
            # Audit events are immutable. Reuse the high-water mark only if its
            # id still exists on both sides (projection replacement/restoration).
            after, previous = getattr(hub, "_diagnostics_cursor", (0, None))
            if (
                previous
                and db.execute(
                    "SELECT 1 FROM audit WHERE rowid=? AND id=?", (after, previous)
                ).fetchone()
                and out.execute(
                    "SELECT 1 FROM projection WHERE id=?", (previous,)
                ).fetchone()
            ):
                filters["after"] = after
            rows = sanitized(db, filters)
            _write(out, rows, now)
            counts = readiness(db)
            counts.pop("manual_checks")
            out.execute(
                "INSERT OR REPLACE INTO totals VALUES(1,?,?)", (now, json.dumps(counts))
            )
            latest = db.execute(
                "SELECT rowid,id FROM audit ORDER BY rowid DESC LIMIT 1"
            ).fetchone()
        if latest:
            hub._diagnostics_cursor = tuple(latest)
    except Exception:  # noqa: BLE001 -- after commit, diagnostics must never invite a repeated write.
        operations.alert("diagnostic_projection_failed")


def record(hub, owner, action, stage, result, *, ref=None, elapsed=None, error=None):
    ref = ref or uid()
    try:
        now = int(time.time())
        row = {
            "request_id": ref,
            "time": now,
            "stage": stage,
            "operation": action if action in ACTIONS else "unrecognized",
            "result": result,
            "error": error,
            "elapsed_ms": elapsed,
            "version": PRODUCT_VERSION,
        }
        with _create(hub) as out:
            _write(out, [(owner, row)], now)
    except Exception:  # noqa: BLE001 -- preserve the original request outcome.
        operations.alert("diagnostic_projection_failed")
    return ref


def query_projection(
    path, filters, *, identity, readiness=False, owner=None, limit=None
):
    if (
        path.is_symlink()
        or not path.is_file()
        or path.stat().st_mode & 0o027
        or path.stat().st_nlink != 1
    ):
        raise OSError("unsafe_projection")
    now = int(time.time())
    start = max(filters.get("since", 0), now - LIFETIME + 1)
    end = min(filters.get("until", now + 1), now + 1)
    with closing(
        sqlite3.connect(path.absolute().as_uri() + "?mode=ro", uri=True)
    ) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        _verify_binding(db, identity)
        if readiness:
            found = db.execute(
                "SELECT row FROM totals WHERE at>=? AND at<?", (start, end)
            ).fetchone()
            if not found:
                return []
            # Fixed keys, scalar counts. Never accept strings from the projection.
            raw = json.loads(found[0])

            def counts(data, fields):
                return {
                    k: data[k] if type(data.get(k)) is int else None for k in fields
                }

            report = counts(
                raw,
                (
                    "model_pending",
                    "model_sending",
                    "model_unsettled",
                    "model_plans",
                    "model_advice",
                    "drafts",
                    "save_confirmations",
                ),
            )
            report["memory_totals"] = counts(
                raw.get("memory_totals", {}),
                (
                    "entries_including_inactive",
                    "versions",
                    "aliases",
                    "exceptions",
                    "permissions",
                    "candidates",
                    "deferred",
                    "batches",
                    "receipts",
                    "weekly_rules",
                ),
            )
            report["service_requests"] = counts(
                raw.get("service_requests", {}),
                ("pending", "in_progress", "unknown", "sent_for_review"),
            )
            report["legacy_callbacks"] = None
            report["manual_checks"] = [
                "停止发起新授权，另行核实在途回调、权限与费用。此报告不能批准切换。"
            ]
            return [report]
        records = db.execute(
            """SELECT row FROM projection WHERE at>=? AND at<?
            AND (? IS NULL OR id=?) AND (? IS NULL OR owner=?) ORDER BY at DESC,rowid DESC""",
            (
                start,
                end,
                filters.get("request_id"),
                filters.get("request_id"),
                owner,
                owner,
            ),
        )
        results = []
        for (raw,) in records:
            row = _safe(json.loads(raw))
            if (
                not row
                or not start <= row["time"] < end
                or filters.get("action", row["operation"]) != row["operation"]
            ):
                continue
            if filters.get("request_id", row["request_id"]) != row["request_id"]:
                continue
            results.append(row)
            if limit and len(results) >= limit:
                break
        return results


def personal(hub, owner):
    try:
        return query_projection(
            path_for(hub),
            {},
            identity=operations.instance(hub.path.parent),
            owner=_owner(owner),
            limit=10,
        )
    except (OSError, ValueError, TypeError, AttributeError, sqlite3.Error):
        return []


def housekeeping(hub):
    """Run on startup and through idle periods. Never replay a business action."""
    now = int(time.time())
    try:
        with _create(hub) as out:
            _write(out, (), now)
        with hub.db() as db:
            due = db.execute(
                "SELECT 1 FROM audit WHERE created<=? LIMIT 1", (now - LIFETIME,)
            ).fetchone()
            stale = db.execute(
                """SELECT 1 FROM request_metrics m JOIN model_tasks t ON t.id=m.id
                JOIN model_runs r ON r.id=t.run WHERE coalesce(t.started,r.created)<=? LIMIT 1""",
                (now - LIFETIME,),
            ).fetchone()
        if due or stale:
            with hub.db(True) as db:
                db.execute(
                    """DELETE FROM request_metrics WHERE id IN (
                    SELECT id FROM audit WHERE created<=?
                    UNION SELECT t.id FROM model_tasks t JOIN model_runs r ON r.id=t.run
                    WHERE coalesce(t.started,r.created)<=?)""",
                    (now - LIFETIME, now - LIFETIME),
                )
                db.execute("DELETE FROM audit WHERE created<=?", (now - LIFETIME,))
    except Exception:  # noqa: BLE001 -- a failed cleanup must alert even when the Hub is frozen.
        operations.alert("diagnostic_cleanup_failed")
    if os.environ.get("OPENALONG_OPS_QUEUE"):
        try:
            with hub.db() as db:
                operations.reconcile(hub.path.parent, db)
        except Exception:  # noqa: BLE001 -- retain the queue for verification on recovery.
            operations.alert("emergency_needs_review")


@asynccontextmanager
async def running(hub):
    await asyncio.to_thread(housekeeping, hub)

    async def run():
        while True:
            await asyncio.sleep(60)
            await asyncio.to_thread(housekeeping, hub)

    task = asyncio.create_task(run())
    try:
        yield
    finally:
        task.cancel()
        with suppress(asyncio.CancelledError):
            await task


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--readiness", action="store_true")
    parser.add_argument("--since", type=int)
    parser.add_argument("--until", type=int)
    parser.add_argument("--action", choices=sorted(ACTIONS))
    parser.add_argument("--request-id")
    args = parser.parse_args()
    filters = {
        k: v
        for k, v in vars(args).items()
        if k not in ("root", "readiness") and v is not None
    }
    if (
        args.readiness
        and filters
        or args.request_id is not None
        and not REQUEST.fullmatch(args.request_id)
        or args.since is not None
        and args.until is not None
        and args.until <= args.since
    ):
        parser.error("Invalid filter")
    try:
        with operations.privileged(
            args.root,
            "diagnostics.readiness" if args.readiness else "diagnostics.export",
            filters=filters,
        ) as receipt:
            for row in receipt.rows:
                print(json.dumps(row, ensure_ascii=False), flush=True)
                receipt.count += 1
    except (OSError, operations.Fault):
        parser.error("未能核验授权或交付结果，请先核对审计记录。")


if __name__ == "__main__":
    main()
