"""Read-time views of project records; the source ledger stays append-only."""

import json
from itertools import islice

from .store import clean, require

WHEN = "coalesce(json_extract(payload,'$.occurred_at'),submitted)"


def serialize(row):
    return dict(
        id=row["id"],
        actor=row["actor"],
        submitted=row["submitted"],
        **json.loads(row["payload"]),
    )


def latest(db, pid):
    # The project list only needs one row, never a rescan or an analysis run.
    row = db.execute(
        f"SELECT *, {WHEN} AS at FROM records WHERE project=? ORDER BY at DESC,rowid DESC LIMIT 1",
        (pid,),
    ).fetchone()
    imported = db.execute(
        "SELECT max(last_commit_at) FROM project_bindings WHERE project=? AND detached IS NULL",
        (pid,),
    ).fetchone()[0]
    if imported and (row is None or imported > row["at"]):
        return {
            "at": imported,
            "source": "git_preview",
            "summary": "迁入时的最近 Git 提交，内容未整理",
        }
    if row is None:
        return None
    payload = json.loads(row["payload"])
    return {
        "at": row["at"],
        "record_id": row["id"],
        "topic": payload.get("topic"),
        "summary": payload["text"][:160],
    }


def page(db, pid, data, *, search=False):
    """Stable keyset cursor for equal timestamps and late historical imports."""
    filters = ["project=?"]
    args = [pid]
    if "topic" in data:
        filters.append("json_extract(payload,'$.topic')=?")
        args.append(clean(data["topic"]))
    if "before_id" in data:
        before = db.execute(
            f"SELECT {WHEN},rowid FROM records WHERE project=? AND id=?",
            (pid, data["before_id"]),
        ).fetchone()
        require(before, "invalid_cursor", 400)
        filters.append(f"({WHEN},rowid)<(?,?)")
        args.extend(before)
    rows = db.execute(
        f"SELECT * FROM records WHERE {' AND '.join(filters)} ORDER BY {WHEN} DESC,rowid DESC",
        args,
    )
    limit = 50 if search else 12
    if search:
        query = clean(data["query"]).casefold()
        rows = (r for r in rows if query in r["payload"].casefold())
    batch = list(islice(rows, limit + 1))
    cursor = batch[limit - 1]["id"] if len(batch) > limit else None
    return [serialize(r) for r in batch[:limit]], cursor


def commit_reports(db, pid, batch, topic):
    """A commit on the current page may have other reports on older pages."""
    events = {
        (r["repository_id"], r["commit"]): {
            "repository_id": r["repository_id"],
            "commit": r["commit"],
            "records": [],
        }
        for r in batch
        if r.get("commit")
    }
    outcomes = {}
    if events:
        reports = db.execute(
            f"""SELECT id, json_extract(payload,'$.repository_id') AS repo,
              json_extract(payload,'$.commit') AS sha, json_extract(payload,'$.outcome') AS outcome
            FROM records WHERE project=? AND (? IS NULL OR json_extract(payload,'$.topic')=?)
              AND json_extract(payload,'$.commit') IN (SELECT value FROM json_each(?))
            ORDER BY {WHEN} DESC,rowid DESC""",
            (pid, topic, topic, json.dumps([sha for _, sha in events])),
        )
        for r in reports:
            key = r["repo"], r["sha"]
            if key in events:
                events[key]["records"].append(r["id"])
                if r["outcome"]:
                    outcomes.setdefault(key, set()).add(r["outcome"])
    return list(events.values()), [
        events[k]["records"] for k, values in outcomes.items() if len(values) > 1
    ]


def summary(db, pid, batch, topic):
    """Keep reports distinct; group evidence of one Git commit in this page."""
    topics = [
        dict(r)
        for r in db.execute(
            f"""SELECT json_extract(payload,'$.topic') AS topic, count(*) AS records,
            min({WHEN}) AS first_activity,max({WHEN}) AS last_activity
            FROM records WHERE project=? GROUP BY topic ORDER BY last_activity DESC,topic""",
            (pid,),
        )
    ]
    events, conflicts = commit_reports(db, pid, batch, topic)
    missing = [
        r["id"] for r in batch if not r.get("commit") and not r.get("source_ref")
    ]
    pending = [r["id"] for r in batch if r["kind"] == "question"]
    if pending:
        superseded = {
            row[0]
            for row in db.execute(
                """SELECT json_extract(payload,'$.corrects') FROM records
              WHERE project=? AND json_extract(payload,'$.corrects') IN (SELECT value FROM json_each(?))""",
                (pid, json.dumps(pending)),
            )
        }
        pending = [rid for rid in pending if rid not in superseded]
    return {
        "topic": topic,
        "topics": topics,
        "coverage": "recorded_only",
        "page": {
            "commits": events,
            "unverified_sources": missing,
            "open_questions": pending,
            "different_outcomes": conflicts,
        },
    }
