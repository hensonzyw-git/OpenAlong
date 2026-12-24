"""Append-only work records. Owner decisions are separate from agent assertions."""

import json
import os
import subprocess

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter

from . import project_history, project_index
from .account_policy import proactive
from .project_history import serialize
from .store import (
    active,
    clean,
    encode,
    is_daily_project,
    now,
    permissions,
    require,
    require_regular_project,
    uid,
)


def create(hub, owner, title, goal, stage, *, git_reviews=False):
    project = uid()
    with hub.db(True) as db:
        db.execute(
            "INSERT INTO projects VALUES(?,?,?,?,?)",
            (project, owner, clean(title), clean(goal, 2000), clean(stage)),
        )
        if git_reviews:
            db.execute("INSERT INTO git_reviews VALUES(?)", (project,))
    return project


def update(hub, owner, project, goal, stage):
    with hub.db(True) as db:
        require_regular_project(db, project)
        require(
            db.execute(
                "UPDATE projects SET goal=?,stage=? WHERE owner=? AND id=?",
                (clean(goal, 2000), clean(stage), owner, project),
            ).rowcount
        )


def approve(
    hub, owner, project, record, topic, stage, version, expires=None, supersedes=None
):
    decision = uid()
    with hub.db(True) as db:
        require_regular_project(db, project)
        require(
            db.execute(
                "SELECT 1 FROM projects p JOIN records r ON p.id=r.project WHERE p.owner=? AND p.id=? AND r.id=?",
                (owner, project, record),
            ).fetchone()
        )
        require(not uses_git(db, project), "git_approval_required", 409)
        if supersedes:
            require(
                db.execute(
                    "SELECT 1 FROM decisions WHERE id=? AND project=? AND topic=? AND stage=?",
                    (supersedes, project, topic, stage),
                ).fetchone()
            )
        db.execute(
            "INSERT INTO decisions VALUES(?,?,?,?,?,?,?,?,?)",
            (
                decision,
                project,
                record,
                clean(topic),
                clean(stage),
                clean(version),
                now(),
                expires,
                supersedes,
            ),
        )
    return decision


class GitDecision(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", str_min_length=1)
    id: str
    record: str
    topic: str
    stage: str
    version: str
    text: str
    approved: int = Field(gt=0, le=253402214399)
    expires: int | None = None
    supersedes: str | None = None


def uses_git(db, project):
    return (
        db.execute("SELECT 1 FROM git_reviews WHERE project=?", (project,)).fetchone()
        is not None
    )


def reviews(hub, db, pid):
    """Read only the selected project's dedicated, owner-managed review source."""
    require_regular_project(db, pid)
    if not uses_git(db, pid):
        rows = db.execute(
            "SELECT * FROM decisions WHERE project=? ORDER BY rowid", (pid,)
        )
        return [dict(row) for row in rows], {"kind": "owner"}

    repo = f"reviews/{pid}.git"
    source = {
        "kind": "git",
        "repository": repo,
        "ref": "refs/heads/main",
        "path": "decisions.json",
    }

    def git(*args):
        return subprocess.check_output(
            ["git", "--git-dir", str(hub.path.parent / repo), *args],
            env={
                "PATH": os.environ.get("PATH", os.defpath),
                "GIT_ALLOW_PROTOCOL": "",
                "GIT_NO_LAZY_FETCH": "1",
            },
            stderr=subprocess.DEVNULL,
            timeout=3,
        )

    try:
        commit = (
            git("rev-parse", "--verify", "refs/heads/main^{commit}").decode().strip()
        )
        source["commit"] = commit
        raw = git("cat-file", "blob", commit + ":decisions.json")
        entries = TypeAdapter(list[GitDecision]).validate_json(raw)
    except (OSError, subprocess.SubprocessError):
        return [], dict(source, error="source_unavailable")
    except ValueError:
        return [], dict(source, error="invalid_manifest")

    indexed = {}
    for entry in entries:
        previous = indexed.get(entry.supersedes)
        row = db.execute(
            "SELECT payload FROM records WHERE project=? AND id=?", (pid, entry.record)
        ).fetchone()
        if (
            entry.id in indexed
            or not row
            or json.loads(row[0])["text"] != entry.text
            or (
                entry.supersedes
                and (
                    not previous
                    or previous["topic"] != entry.topic
                    or previous["stage"] != entry.stage
                )
            )
        ):
            return [], dict(source, error="unverified_decision")
        indexed[entry.id] = dict(entry.model_dump(exclude={"text"}), project=pid)
    return list(indexed.values()), source


def context(db, p, approvals, source, topic=None):
    require_regular_project(db, p["id"])
    rows = [
        item
        for item in approvals
        if item["stage"] == p["stage"] and (not topic or item["topic"] == topic)
    ]
    superseded = {r["supersedes"] for r in rows}
    grouped = {}
    for row in rows:
        if row["id"] in superseded or (
            row["expires"] is not None and row["expires"] <= now()
        ):
            continue
        grouped.setdefault(row["topic"], []).append(dict(row))
    decisions = []
    conflict = [source["error"]] if "error" in source else []
    for subject, options in grouped.items():
        if len(options) > 1:
            conflict.append(subject)
            continue
        d = options[0]
        record = db.execute(
            "SELECT * FROM records WHERE project=? AND id=?", (p["id"], d["record"])
        ).fetchone()
        if record:
            decisions.append(dict(d, basis=serialize(record), authority=source["kind"]))
        else:
            conflict.append(subject)
    return {
        "id": p["id"],
        "title": p["title"],
        "stage": p["stage"],
        "goal": p["goal"],
        "review_source": source,
        "current_decisions": decisions,
        "needs_review": conflict,
    }


def list_projects(db, host, enabled, writable):
    items = []
    for row in db.execute("SELECT * FROM projects WHERE owner=?", (host.owner,)):
        if is_daily_project(db, row["id"]):
            continue
        pid = row["id"]
        rights = permissions(db, host, "project", pid)
        if not {"read", "project.list"} & rights:
            continue
        item = {
            "id": pid,
            "title": row["title"],
            "stage": row["stage"],
            "can_append": writable and "append" in rights,
            "bindings": project_index.bindings(db, pid),
        }
        # A legacy list-only grant does not confer access to record contents.
        if (enabled is None or "project.context" in enabled) and {
            "read",
            "project.context",
        } & rights:
            item.update(goal=row["goal"], last_activity=project_history.latest(db, pid))
        items.append(item)
    return {"projects": items, "proactive": proactive(db, host)}


def project_call(hub, host, tool, data, *, entry=None):
    write = tool == "project.append"
    with hub.db(write) as db:
        active(db, host)
        require(host.audience in ("project", "hub"))
        granular = getattr(hub.continuous, "multi", False)
        enabled = None
        if granular:
            from .accounts import effective

            enabled = effective(db, host)
            require(enabled is None or tool in enabled)
        writable = (enabled is None or "project.append" in enabled) and (
            host.scopes is None or "project.append" in host.scopes
        )
        if tool == "project.list":
            from .daily_project import lookup_capability

            return list_projects(db, host, enabled, writable) | lookup_capability(
                db, hub, host, entry
            )
        pid = data["project_id"]
        require_regular_project(db, pid)
        allowed = permissions(db, host, "project", pid)
        require(
            ("append" if write else "read") in allowed or (granular and tool in allowed)
        )
        p = db.execute(
            "SELECT * FROM projects WHERE owner=? AND id=?", (host.owner, pid)
        ).fetchone()
        require(p)
        if write:
            args = dict(data)
            idem = clean(args.pop("idempotency_key"))
            args.pop("project_id")
            idem = project_index.validate_source(
                db, host.owner, pid, args, idem, proactive(db, host)
            )
            if "topic" in args:
                args["topic"] = clean(args["topic"])
            if args.get("corrects"):
                original = db.execute(
                    "SELECT json_extract(payload,'$.topic') FROM records WHERE project=? AND id=?",
                    (pid, args["corrects"]),
                ).fetchone()
                require(original)
                if original[0]:
                    args.setdefault("topic", original[0])
            payload = encode(args)
            previous = db.execute(
                "SELECT * FROM records WHERE project=? AND actor=? AND idem=?",
                (pid, host.id, idem),
            ).fetchone()
            if previous:
                require(previous["payload"] == payload, "idempotency_conflict", 409)
                return {"record_id": previous["id"], "status": "recorded"}
            rid = uid()
            db.execute(
                "INSERT INTO records VALUES(?,?,?,?,?,?)",
                (rid, pid, host.id, now(), idem, payload),
            )
            return {"record_id": rid, "status": "recorded"}
        if tool == "project.read":
            row = db.execute(
                "SELECT * FROM records WHERE project=? AND id=?",
                (pid, data["record_id"]),
            ).fetchone()
            require(row)
            changes = [
                r[0]
                for r in db.execute(
                    "SELECT id FROM records WHERE project=? AND json_extract(payload,'$.corrects')=?",
                    (pid, row["id"]),
                )
            ]
            approvals, source = reviews(hub, db, pid)
            return dict(
                serialize(row),
                corrections=changes,
                review_source=source,
                approvals=[item for item in approvals if item["record"] == row["id"]],
            )
        batch, cursor = project_history.page(
            db, pid, data, search=tool == "project.search"
        )
        if tool == "project.search":
            return {"records": batch, "before_id": cursor}
        topic = clean(data["topic"]) if "topic" in data else None
        return dict(
            context(db, p, *reviews(hub, db, pid), topic=topic),
            bindings=project_index.bindings(db, pid),
            can_append=writable and "append" in allowed,
            proactive=writable and "append" in allowed and proactive(db, host),
            recent_records=batch,
            before_id=cursor,
            history=project_history.summary(db, pid, batch, topic),
        )


def export_project(hub, owner, pid):
    with hub.db() as db:
        require_regular_project(db, pid)
        p = db.execute(
            "SELECT * FROM projects WHERE id=? AND owner=?", (pid, owner)
        ).fetchone()
        require(p)
        approvals, source = reviews(hub, db, pid)
        return {
            "format": "pop.project/1",
            "project": context(db, p, approvals, source),
            "binding_history": [
                dict(row)
                for row in db.execute(
                    "SELECT repository_id,alias,actor,attached,detached FROM project_bindings WHERE project=? ORDER BY rowid",
                    (pid,),
                )
            ],
            "records": [
                serialize(r)
                for r in db.execute("SELECT * FROM records WHERE project=?", (pid,))
            ],
            "decisions": approvals,
        }
