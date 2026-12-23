"""Per-account repository bindings. Identities are digests, never remote URLs."""

import re

from .account_policy import grant_new_project
from .store import (
    clean,
    digest,
    encode,
    is_daily_project,
    now,
    permissions,
    require,
    uid,
)

REVIEW = "repository_needs_review"


def _access(db, host, enabled, pid, *, writing):
    rights = permissions(db, host, "project", pid)
    reads = {
        "project.list",
        "project.context",
        "project.read",
        "project.search",
    } & enabled
    require(
        not is_daily_project(db, pid)
        and db.execute(
            "SELECT 1 FROM projects WHERE id=? AND owner=?", (pid, host.owner)
        ).fetchone()
        and reads
        and ("read" in rights or reads & rights)
        and (not writing or ("append" in rights and "project.append" in enabled)),
        REVIEW,
        409,
    )


def register(
    db,
    host,
    enabled,
    title,
    idempotency_key,
    goal,
    repository_id=None,
    project_id=None,
    previous_project_id=None,
    last_commit_at=None,
):
    """A confirmed import is a sequence of independently repeatable transactions."""
    name = clean(title)
    goal = clean(goal, 2000) if goal else ""
    idem = clean(idempotency_key)
    signature = [name, goal]  # Preserve receipts created before imports existed.
    if last_commit_at is not None:
        require(repository_id and 0 < last_commit_at <= now(), "invalid_activity", 400)
        signature.append(last_commit_at)
    if repository_id:
        require(
            re.fullmatch(r"(git|workspace):[a-f0-9]{64}", repository_id)
            and not name.startswith(("/", "~", "\\"))
            and not any(x in name for x in ("://", "@", "\\", "\n"))
            and not (previous_project_id and previous_project_id == project_id)
            and not (project_id and goal),
            "invalid_binding",
            400,
        )
        signature.extend([repository_id, project_id, previous_project_id])
    else:
        require(not project_id and not previous_project_id, "missing_repository", 400)
    sig = digest(encode(signature))
    old = db.execute(
        "SELECT signature,project FROM creations WHERE host=? AND idem=?",
        (host.id, idem),
    ).fetchone()
    current = (
        db.execute(
            "SELECT project FROM project_bindings WHERE owner=? AND repository_id=? AND detached IS NULL",
            (host.owner, repository_id),
        ).fetchone()
        if repository_id
        else None
    )
    if previous_project_id:
        _access(db, host, enabled, previous_project_id, writing=True)
    if project_id:
        _access(db, host, enabled, project_id, writing=True)
    status = "linked" if project_id else "created"
    if old:
        pid = old["project"]
        _access(db, host, enabled, pid, writing=bool(project_id))
        require(sig == old["signature"], "idempotency_conflict", 409)
        require(not repository_id or (current and current[0] == pid), REVIEW, 409)
        return {"status": status, "project_id": pid}

    # No implicit transfer, even on a name match. Stale or inaccessible bindings
    # return the same error and never include the actual owner, project or alias.
    if previous_project_id:
        require(current and current[0] == previous_project_id, REVIEW, 409)
    elif current:
        require(current[0] == project_id, REVIEW, 409)
    pid = project_id or uid()
    if not project_id:
        db.execute(
            "INSERT INTO projects VALUES(?,?,?,?,?)",
            (pid, host.owner, name, goal, "进行中"),
        )
        grant_new_project(db, host, pid)
    if repository_id and (not current or previous_project_id):
        at = now()
        if current:
            db.execute(
                "UPDATE project_bindings SET detached=? WHERE owner=? AND repository_id=? AND detached IS NULL",
                (at, host.owner, repository_id),
            )
        db.execute(
            "INSERT INTO project_bindings VALUES(?,?,?,?,?,?,NULL,?)",
            (host.owner, repository_id, pid, name, host.id, at, last_commit_at),
        )
    db.execute("INSERT INTO creations VALUES(?,?,?,?)", (host.id, idem, sig, pid))
    return {"status": status, "project_id": pid}


def bindings(db, pid):
    return [
        dict(row)
        for row in db.execute(
            """SELECT repository_id,alias,attached FROM project_bindings
        WHERE project=? AND detached IS NULL ORDER BY rowid""",
            (pid,),
        )
    ]


def validate_source(db, owner, pid, args, idem, proactive):
    """Validate commit identity and, after reassignment, its original project."""
    repo = args.get("repository_id")
    commit = args.get("commit")
    at = args.get("occurred_at")
    mode = args.get("mode")
    require(
        mode in ("requested", "automatic", "backfill"),
        "missing_project_append_mode",
        400,
    )
    hook = "event_id" in args or idem.startswith("hook:")
    if hook or mode == "automatic":
        require(proactive, "proactive_disabled", 403)
    if commit and re.fullmatch(r"hook:[0-9a-f]{24}", idem):
        # This checksum selects a binding, never an authorization. Resolve only
        # in the already authorized project, then retain the full key for replay.
        candidates = [
            entry["repository_id"]
            for entry in bindings(db, pid)
            if digest(entry["repository_id"] + "\n" + commit).startswith(idem[5:])
        ]
        require(
            len(candidates) == 1 and (not repo or repo == candidates[0]),
            "invalid_hook_event",
            400,
        )
        repo = args["repository_id"] = candidates[0]
        idem = "hook:" + digest(repo + "\n" + commit)
        args.setdefault("event_id", idem)
    if hook:
        require(
            mode == "automatic"
            and repo
            and commit
            and at
            and idem
            == args.get("event_id", idem)
            == "hook:" + digest(repo + "\n" + commit),
            "invalid_hook_event",
            400,
        )
    require(at is None or 0 < at <= now(), "invalid_occurred_at", 400)
    require(mode != "backfill" or at, "missing_occurred_at", 400)
    require(not commit or repo, "missing_repository", 400)
    if not repo:
        return idem
    periods = db.execute(
        """SELECT project,attached,detached FROM project_bindings
        WHERE owner=? AND repository_id=? ORDER BY rowid""",
        (owner, repo),
    ).fetchall()
    require(periods, REVIEW, 409)
    # The first confirmed import includes that repository's earlier history.
    # A correction changes future attribution, never the historical records.
    candidate = periods[-1]
    if len(periods) > 1:
        if commit or mode == "backfill":
            require(at, REVIEW, 409)
        if at:
            require(all(at != row["attached"] for row in periods[1:]), REVIEW, 409)
            candidate = next(
                row
                for row in periods
                if row["detached"] is None or at < row["detached"]
            )
    require(
        candidate["project"] == pid
        and (mode == "backfill" or candidate["detached"] is None),
        REVIEW,
        409,
    )
    return idem
