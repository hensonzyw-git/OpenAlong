"""Local operator only. No owner login, web route, model client or worker."""

import argparse
import json
import os
import re
import sqlite3
from contextlib import closing
from pathlib import Path

from . import entry, review_mcp, services
from .store import uid

ACTIONS = {
    *entry.TOOLS,
    *review_mcp.SPECS,
    "project.create",
    "unrecognized",
    "memory.migrate",
    "memory.weekly",
}.union(*services.READ.values(), *services.WRITE.values())
RESULTS = {
    "ok",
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
}
REQUEST = re.compile(r"[0-9a-f]{32}")


def readiness(db):
    """Counts only. The loopback callback state is process-local, not in SQLite."""

    def count(table, condition):
        return db.execute(f"SELECT count(*) FROM {table} WHERE {condition}").fetchone()[
            0
        ]

    db.execute("BEGIN")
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
  SELECT id, created, action, result, NULL problem, NULL reserved, NULL cost, 'mcp' stage FROM audit
  WHERE owner IS NOT NULL
  UNION ALL
  SELECT t.id, coalesce(t.started, r.created),
         CASE WHEN s.batch='' THEN 'memory.weekly' ELSE 'memory.migrate' END,
         t.state, t.problem,t.reserved,t.cost,r.state
  FROM model_tasks t JOIN model_runs r ON r.id=t.run JOIN model_scopes s ON s.id=r.scope
)
SELECT e.id,e.created,e.action,e.result,e.problem,e.reserved,e.cost,m.elapsed_ms,m.comparisons,e.stage
FROM events e LEFT JOIN request_metrics m ON m.id=e.id
WHERE (:since IS NULL OR e.created>=:since) AND (:until IS NULL OR e.created<:until)
AND (:request_id IS NULL OR e.id=:request_id) AND (:action IS NULL OR e.action=:action)
ORDER BY e.created,e.id
"""


def export(db, filters):
    # Record access before yielding any rows. This short transaction must not
    # retain a writer lock while the operator consumes a large export.
    with db:
        db.execute(
            "INSERT INTO audit VALUES(?,NULL,?,'diagnostics.export','started',unixepoch())",
            (uid(), f"uid:{os.getuid()}"),
        )
    if not db.execute(
        "SELECT 1 FROM sqlite_master WHERE name='request_metrics'"
    ).fetchone():
        # Exports from the previous Hub version have no measured durations.
        db.execute(
            "CREATE TEMP VIEW request_metrics(id,elapsed_ms,comparisons) AS SELECT NULL,NULL,NULL WHERE 0"
        )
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
    ) in db.execute(LOG, filters):
        if (
            action not in ACTIONS
            or not isinstance(request, str)
            or not REQUEST.fullmatch(request)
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
        yield {
            k: v
            if k in ("request_id", "operation", "result", "error", "stage", "billing")
            or type(v) is int
            else None
            for k, v in row.items()
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument(
        "--readiness", action="store_true", help="Read-only preflight, no export"
    )
    parser.add_argument("--since", type=int, help="Inclusive Unix seconds")
    parser.add_argument("--until", type=int, help="Exclusive Unix seconds")
    parser.add_argument("--action", choices=sorted(ACTIONS))
    parser.add_argument("--request-id")
    args = parser.parse_args()
    filters = {k: getattr(args, k) for k in ("since", "until", "action", "request_id")}
    if args.readiness and any(v is not None for v in filters.values()):
        parser.error("Readiness covers all pending work and cannot be filtered")
    if args.request_id is not None and not REQUEST.fullmatch(args.request_id):
        parser.error("Use the complete request ID")
    if args.since is not None and args.until is not None and args.until <= args.since:
        parser.error("The time range is empty")
    path = args.root / "hub.sqlite3"
    if (
        not path.is_file()
        or path.is_symlink()
        or path.stat().st_uid != os.getuid()
        or path.stat().st_mode & 0o077
        or args.root.is_symlink()
        or args.root.stat().st_mode & 0o022
    ):
        parser.error("Run as the Hub file owner using a private local database")
    mode = "ro" if args.readiness else "rw"
    with closing(
        sqlite3.connect(path.absolute().as_uri() + "?mode=" + mode, uri=True)
    ) as db:
        if args.readiness:
            print(json.dumps(readiness(db), ensure_ascii=False))
        else:
            for item in export(db, filters):
                print(json.dumps(item))


if __name__ == "__main__":
    main()
