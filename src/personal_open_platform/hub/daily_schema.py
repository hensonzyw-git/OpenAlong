"""Profile 5. Only the authorized maintenance command installs this schema."""

import json
import sqlite3
from contextlib import contextmanager
from functools import lru_cache

from .store import digest, encode
from .vault_schema import check

DAY = 86400
RETENTION = 30 * DAY
WINDOW = 7 * DAY
DELIVERY_ROLES = ("main", "original", "annotation", "checklist", "reference")
STATIC = ("daily_projects", "daily_access", "daily_model_grants")
PAYLOAD = encode(
    {"kind": "daily_delivery", "text": "日常交付记录", "schema_version": 1}
)

SCHEMA = """
CREATE TABLE daily_projects(
    owner TEXT NOT NULL PRIMARY KEY REFERENCES members(owner),
    project TEXT NOT NULL UNIQUE REFERENCES projects(id),
    state TEXT NOT NULL
        CHECK(state IN ('active','paused','closed')),
    revision TEXT NOT NULL,
    access_epoch TEXT NOT NULL,
    submit_epoch TEXT NOT NULL,
    retention_days INTEGER NOT NULL CHECK(retention_days = 30),
    created INTEGER NOT NULL,
    changed INTEGER NOT NULL
);
CREATE TABLE daily_access(
 owner TEXT NOT NULL REFERENCES members, project TEXT NOT NULL REFERENCES daily_projects(project),
 host TEXT NOT NULL REFERENCES hosts, binding_version INTEGER NOT NULL,
 member_generation INTEGER NOT NULL, access_epoch TEXT NOT NULL,
 rights TEXT NOT NULL, revision TEXT NOT NULL UNIQUE, granted_at INTEGER NOT NULL,
 PRIMARY KEY(project,host));
CREATE TABLE daily_conversations(
 id TEXT PRIMARY KEY NOT NULL, project TEXT NOT NULL REFERENCES daily_projects(project),
 origin_host TEXT NOT NULL REFERENCES hosts, binding_version INTEGER NOT NULL,
 created INTEGER NOT NULL, expires INTEGER NOT NULL CHECK(expires=created+2592000));
CREATE TABLE daily_messages(
 id TEXT PRIMARY KEY NOT NULL, conversation TEXT NOT NULL REFERENCES daily_conversations,
 seq INTEGER NOT NULL, role TEXT NOT NULL CHECK(role IN ('user','assistant')),
 body TEXT NOT NULL, byte_length INTEGER NOT NULL, sha256 TEXT NOT NULL,
 protected INTEGER NOT NULL CHECK(protected IN (0,1)), UNIQUE(conversation,seq));
CREATE TABLE daily_snapshots(
 id TEXT PRIMARY KEY NOT NULL, record TEXT NOT NULL UNIQUE REFERENCES records,
 conversation TEXT NOT NULL REFERENCES daily_conversations, first_seq INTEGER NOT NULL,
 through_seq INTEGER NOT NULL, transcript_hash TEXT NOT NULL, request_hash TEXT NOT NULL,
 delivered_at INTEGER, stored_at INTEGER NOT NULL, UNIQUE(conversation,through_seq));
CREATE TABLE daily_versions(
    id TEXT NOT NULL PRIMARY KEY,
    project TEXT NOT NULL REFERENCES daily_projects(project),
    work_id TEXT NOT NULL,
    parent_id TEXT REFERENCES daily_versions(id),
    duplicate_of TEXT REFERENCES daily_versions(id),
    created INTEGER NOT NULL,
    retired INTEGER NOT NULL DEFAULT 0
        CHECK(retired IN (0,1))
);
CREATE INDEX daily_work ON daily_versions(project,work_id);
CREATE INDEX daily_parent ON daily_versions(parent_id);
CREATE TABLE daily_deliveries(
 id TEXT PRIMARY KEY NOT NULL, snapshot TEXT NOT NULL REFERENCES daily_snapshots,
 version TEXT NOT NULL UNIQUE REFERENCES daily_versions, slot TEXT NOT NULL,
 kind TEXT NOT NULL CHECK(kind IN ('answer','markdown','text')), title TEXT NOT NULL,
 filename TEXT, body TEXT NOT NULL, byte_length INTEGER NOT NULL, sha256 TEXT NOT NULL,
 anchor TEXT NOT NULL, source_binding TEXT, UNIQUE(snapshot,slot));
CREATE TABLE daily_branch_resolutions(
    version TEXT NOT NULL REFERENCES daily_versions(id),
    superseded_tip TEXT NOT NULL REFERENCES daily_versions(id),
    PRIMARY KEY(version,superseded_tip),
    UNIQUE(superseded_tip),
    CHECK(version<>superseded_tip)
);
CREATE TABLE daily_model_grants(
 owner TEXT PRIMARY KEY NOT NULL REFERENCES members, project TEXT NOT NULL UNIQUE REFERENCES daily_projects(project),
 grant_epoch TEXT NOT NULL, model TEXT NOT NULL, billing_ref TEXT NOT NULL,
 cap INTEGER NOT NULL CHECK(cap BETWEEN 1 AND 5000000), created INTEGER NOT NULL);
CREATE TABLE daily_model_runtime(
 owner TEXT PRIMARY KEY NOT NULL REFERENCES members, project TEXT NOT NULL REFERENCES daily_projects(project),
 grant_epoch TEXT NOT NULL, paused_reason TEXT, last_served INTEGER, changed INTEGER NOT NULL);
CREATE TABLE daily_jobs(
 id TEXT PRIMARY KEY NOT NULL, project TEXT NOT NULL REFERENCES daily_projects(project),
 snapshot TEXT REFERENCES daily_snapshots(id), unit INTEGER NOT NULL, input_hash TEXT NOT NULL,
 grant_epoch TEXT NOT NULL, access_revision TEXT NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('pending','claimed','deferred','sending','unknown','completed',
 'invalid_output','discarded','cancelled','dead','skipped_oversize','blocked_budget')),
 attempts INTEGER NOT NULL DEFAULT 0, next_at INTEGER NOT NULL, lease_until INTEGER, worker TEXT,
 UNIQUE(snapshot,unit),
 CHECK(snapshot IS NOT NULL OR state IN ('unknown','completed','invalid_output','discarded','cancelled','dead')));
CREATE INDEX daily_ready ON daily_jobs(state,next_at);
CREATE TABLE daily_job_messages(
    job TEXT NOT NULL REFERENCES daily_jobs(id),
    message TEXT NOT NULL UNIQUE REFERENCES daily_messages(id),
    PRIMARY KEY(job,message)
);

CREATE TABLE daily_folds(
    id TEXT NOT NULL PRIMARY KEY,
    conversation TEXT NOT NULL
        REFERENCES daily_conversations(id),
    message TEXT NOT NULL UNIQUE,
    job TEXT NOT NULL,
    reason TEXT NOT NULL
        CHECK(reason IN (
            'greeting','duplicate','discarded_trial'
        )),
    folded_at INTEGER NOT NULL,
    restored_at INTEGER,
    revision INTEGER NOT NULL,
    FOREIGN KEY(job,message)
        REFERENCES daily_job_messages(job,message),
    CHECK(
        (restored_at IS NULL AND revision=1)
        OR (
            restored_at IS NOT NULL
            AND restored_at>=folded_at
            AND revision=2
        )
    )
);
CREATE TABLE daily_attempts(
 id TEXT PRIMARY KEY NOT NULL, owner TEXT NOT NULL REFERENCES members,
 project TEXT NOT NULL REFERENCES daily_projects(project), job TEXT REFERENCES daily_jobs(id),
 run_slot INTEGER NOT NULL, call_no INTEGER NOT NULL CHECK(call_no >= 1) CHECK(call_no <= 4),
 billing_ref TEXT NOT NULL, month TEXT NOT NULL, status TEXT NOT NULL,
 reserved INTEGER NOT NULL CHECK(reserved BETWEEN 0 AND 5000000),
 cost INTEGER CHECK(cost>=0), started INTEGER NOT NULL, finished INTEGER, reason TEXT);
CREATE INDEX daily_attempt_billing ON daily_attempts(billing_ref,month);
CREATE INDEX daily_attempt_owner ON daily_attempts(owner,month);
CREATE UNIQUE INDEX daily_attempt_slot ON daily_attempts(run_slot,call_no);
CREATE TABLE daily_tombstones(
    id TEXT NOT NULL PRIMARY KEY,
    project TEXT NOT NULL REFERENCES daily_projects(project),
    kind TEXT NOT NULL
        CHECK(kind IN ('conversation','submission','record','version')),
    ref TEXT NOT NULL,
    conversation TEXT NOT NULL,
    deleted_at INTEGER NOT NULL,
    reject_until INTEGER NOT NULL,
    UNIQUE(project,kind,ref)
);

CREATE TABLE daily_delete_scopes(
    project TEXT NOT NULL,
    conversation TEXT NOT NULL,
    PRIMARY KEY(project,conversation)
);
CREATE TRIGGER daily_host_revoke
AFTER UPDATE OF revoked ON hosts
WHEN NEW.revoked IS NOT NULL
BEGIN
    DELETE FROM daily_access WHERE host=NEW.id;
END;

CREATE TRIGGER daily_host_rebind
AFTER UPDATE OF version ON sessions
WHEN NEW.version<>OLD.version
BEGIN
    DELETE FROM daily_access WHERE host=NEW.host;
END;
CREATE TRIGGER dp_scope
BEFORE INSERT ON daily_delete_scopes
WHEN NOT EXISTS(
    SELECT 1
    FROM daily_conversations c
    JOIN daily_tombstones t
      ON t.project=c.project
     AND t.kind='conversation'
     AND t.ref=c.id
     AND t.conversation=c.id
    WHERE c.project=NEW.project
      AND c.id=NEW.conversation
)
BEGIN
    SELECT RAISE(ABORT,'invalid_scope');
END;

CREATE TRIGGER dp_scope_u
BEFORE UPDATE ON daily_delete_scopes
BEGIN
    SELECT RAISE(ABORT,'invalid_scope');
END;
CREATE TRIGGER dp_retire
BEFORE UPDATE ON daily_versions
WHEN NEW.rowid IS NOT OLD.rowid
  OR NEW.id IS NOT OLD.id
  OR NEW.project IS NOT OLD.project
  OR NEW.work_id IS NOT OLD.work_id
  OR NEW.parent_id IS NOT OLD.parent_id
  OR NEW.duplicate_of IS NOT OLD.duplicate_of
  OR NEW.created IS NOT OLD.created
  OR OLD.retired<>0
  OR NEW.retired<>1
  OR NOT EXISTS(
      SELECT 1
      FROM daily_deliveries d
      JOIN daily_snapshots s ON s.id=d.snapshot
      JOIN daily_delete_scopes x
        ON x.conversation=s.conversation
       AND x.project=OLD.project
      JOIN daily_tombstones t
        ON t.project=x.project
       AND t.kind='version'
       AND t.ref=OLD.id
       AND t.conversation=x.conversation
      WHERE d.version=OLD.id
  )
BEGIN
    SELECT RAISE(ABORT,'immutable_version');
END;
CREATE TRIGGER dp_du
BEFORE UPDATE ON daily_deliveries
BEGIN
    SELECT RAISE(ABORT,'immutable_delivery');
END;

CREATE TRIGGER dp_dd
BEFORE DELETE ON daily_deliveries
WHEN NOT EXISTS(
    SELECT 1
    FROM daily_snapshots s
    JOIN daily_delete_scopes x
      ON x.conversation=s.conversation
    JOIN daily_versions v
      ON v.project=x.project
    WHERE s.id=OLD.snapshot
      AND v.id=OLD.version
      AND v.retired=1
)
BEGIN
    SELECT RAISE(ABORT,'immutable_delivery');
END;
CREATE TRIGGER dp_sealed
BEFORE INSERT ON daily_deliveries
WHEN EXISTS(
    SELECT 1 FROM daily_deliveries d
    WHERE d.id=NEW.id
       OR d.version=NEW.version
       OR (d.snapshot=NEW.snapshot AND d.slot=NEW.slot)
       OR d.rowid=NEW.rowid
)
OR NOT EXISTS(
    SELECT 1 FROM daily_versions v
    WHERE v.id=NEW.version AND v.retired=0
)
BEGIN
    SELECT RAISE(ABORT,'duplicate_or_retired');
END;
CREATE TRIGGER dp_message_u
BEFORE UPDATE ON daily_messages
BEGIN
    SELECT RAISE(ABORT,'immutable_message');
END;

CREATE TRIGGER dp_message_d
BEFORE DELETE ON daily_messages
WHEN NOT EXISTS(
    SELECT 1
    FROM daily_conversations c
    JOIN daily_delete_scopes x
      ON x.conversation=c.id AND x.project=c.project
    WHERE c.id=OLD.conversation
)
BEGIN
    SELECT RAISE(ABORT,'immutable_message');
END;
CREATE TRIGGER dp_record_u
BEFORE UPDATE ON records
WHEN EXISTS(
    SELECT 1 FROM daily_projects
    WHERE project IN (OLD.project,NEW.project)
)
BEGIN
    SELECT RAISE(ABORT,'immutable_record');
END;

CREATE TRIGGER dp_record_d
BEFORE DELETE ON records
WHEN EXISTS(
    SELECT 1 FROM daily_projects WHERE project=OLD.project
)
AND NOT EXISTS(
    SELECT 1
    FROM daily_delete_scopes x
    JOIN daily_tombstones t
      ON t.project=x.project
     AND t.conversation=x.conversation
    WHERE x.project=OLD.project
      AND t.kind='record'
      AND t.ref=OLD.id
)
BEGIN
    SELECT RAISE(ABORT,'immutable_record');
END;
CREATE TRIGGER dp_fi
BEFORE INSERT ON daily_folds
WHEN NEW.restored_at IS NOT NULL
  OR NEW.revision<>1
  OR EXISTS(
      SELECT 1 FROM daily_folds
      WHERE id=NEW.id OR message=NEW.message
  )
  OR NOT EXISTS(
      SELECT 1
      FROM daily_messages m
      JOIN daily_job_messages u ON u.message=m.id
      JOIN daily_jobs j ON j.id=u.job
      JOIN daily_snapshots s ON s.id=j.snapshot
      WHERE m.id=NEW.message
        AND j.id=NEW.job
        AND j.state='sending'
        AND m.protected=0
        AND m.conversation=NEW.conversation
        AND s.conversation=m.conversation
        AND EXISTS(SELECT 1 FROM daily_conversations c WHERE c.id=m.conversation
           AND NEW.folded_at BETWEEN c.created AND c.expires-604800)
        AND m.seq BETWEEN s.first_seq AND s.through_seq
  )
BEGIN
    SELECT RAISE(ABORT,'invalid_fold');
END;
CREATE TRIGGER dp_fu
BEFORE UPDATE ON daily_folds
WHEN NEW.rowid IS NOT OLD.rowid
  OR NEW.id IS NOT OLD.id
  OR NEW.message IS NOT OLD.message
  OR NEW.job IS NOT OLD.job
  OR NEW.conversation IS NOT OLD.conversation
  OR NEW.reason IS NOT OLD.reason
  OR NEW.folded_at IS NOT OLD.folded_at
  OR OLD.restored_at IS NOT NULL
  OR NEW.restored_at IS NULL
  OR OLD.revision<>1
  OR NEW.revision<>2
BEGIN
    SELECT RAISE(ABORT,'invalid_restore');
END;
CREATE TRIGGER dp_vd
BEFORE DELETE ON daily_versions
WHEN OLD.retired<>1
  OR EXISTS(
      SELECT 1 FROM daily_versions v
      WHERE v.project=OLD.project
        AND v.work_id=OLD.work_id
        AND v.retired=0
  )
  OR NOT EXISTS(
      SELECT 1 FROM daily_tombstones t
      WHERE t.project=OLD.project
        AND t.kind='version'
        AND t.ref=OLD.id
        AND t.reject_until<=unixepoch()
  )
BEGIN
    SELECT RAISE(ABORT,'immutable_version');
END;
CREATE TRIGGER dp_tu BEFORE UPDATE ON daily_tombstones
BEGIN SELECT RAISE(ABORT,'immutable_tombstone'); END;
CREATE TRIGGER dp_td BEFORE DELETE ON daily_tombstones
WHEN OLD.reject_until>unixepoch() OR (OLD.kind='version' AND EXISTS(
 SELECT 1 FROM daily_versions WHERE id=OLD.ref))
BEGIN SELECT RAISE(ABORT,'immutable_tombstone'); END;
CREATE TRIGGER dp_bu BEFORE UPDATE ON daily_branch_resolutions
BEGIN SELECT RAISE(ABORT,'immutable_resolution'); END;
CREATE TRIGGER dp_bd BEFORE DELETE ON daily_branch_resolutions
WHEN NOT EXISTS(
 SELECT 1 FROM daily_versions v JOIN daily_tombstones t
 ON t.project=v.project AND t.kind='version' AND t.ref=v.id
 WHERE v.id=OLD.version AND v.retired=1 AND t.reject_until<=unixepoch()
 AND NOT EXISTS(SELECT 1 FROM daily_versions n LEFT JOIN daily_tombstones x
 ON x.project=n.project AND x.kind='version' AND x.ref=n.id
 WHERE n.project=v.project AND n.work_id=v.work_id
 AND (n.retired=0 OR x.reject_until IS NULL OR x.reject_until>unixepoch())))
BEGIN SELECT RAISE(ABORT,'immutable_resolution'); END;
CREATE TRIGGER dp_member AFTER UPDATE OF generation ON members WHEN NEW.generation<>OLD.generation
BEGIN DELETE FROM daily_access WHERE owner=OLD.owner; END;
CREATE TRIGGER dp_access_cancel AFTER DELETE ON daily_access
BEGIN
 UPDATE daily_attempts SET status='cancelled',cost=0,finished=unixepoch()
 WHERE status='claimed' AND job IN (SELECT id FROM daily_jobs WHERE access_revision=OLD.revision);
 UPDATE daily_attempts SET status='unknown'
 WHERE status='sending' AND job IN (SELECT id FROM daily_jobs WHERE access_revision=OLD.revision);
 UPDATE daily_jobs SET state=CASE WHEN state='sending' THEN 'unknown' ELSE 'cancelled' END
 WHERE access_revision=OLD.revision AND state IN ('pending','deferred','claimed','sending','blocked_budget');
END;
CREATE TRIGGER dp_access_immutable BEFORE UPDATE ON daily_access
BEGIN SELECT RAISE(ABORT,'replace_grant'); END;
CREATE TRIGGER dp_record_i BEFORE INSERT ON records
WHEN EXISTS(SELECT 1 FROM records r JOIN daily_projects p ON p.project=r.project
 WHERE r.rowid=NEW.rowid OR r.id=NEW.id OR
 (r.project=NEW.project AND r.actor=NEW.actor AND r.idem=NEW.idem))
BEGIN SELECT RAISE(ABORT,'immutable_record'); END;
"""

for table in STATIC:
    for verb in ("INSERT", "UPDATE", "DELETE"):
        SCHEMA += f"""
CREATE TRIGGER {table}_checkpoint_{verb.lower()} AFTER {verb} ON {table}
BEGIN UPDATE checkpoint SET marker=hex(randomblob(32)); END;
"""

# REPLACE may delete without firing delete triggers. Reject every conflicting
# key explicitly, including an explicitly supplied rowid.
for table, keys in {
    "conversations": ("id",),
    "messages": ("id", "conversation seq"),
    "snapshots": ("id", "record", "conversation through_seq"),
    "versions": ("id",),
    "branch_resolutions": ("superseded_tip",),
    "tombstones": ("id", "project kind ref"),
    "job_messages": ("message",),
    "folds": ("message", "id"),
}.items():
    conflicts = " OR ".join(
        "(" + " AND ".join(f"t.{k}=NEW.{k}" for k in key.split()) + ")"
        for key in (*keys, "rowid")
    )
    SCHEMA += f"""
CREATE TRIGGER dp_lock_{table} BEFORE INSERT ON daily_{table}
WHEN EXISTS(SELECT 1 FROM daily_{table} t WHERE {conflicts})
BEGIN SELECT RAISE(ABORT,'immutable_key'); END;
"""

for table, cid in {
    "conversations": "OLD.id",
    "snapshots": "OLD.conversation",
    "job_messages": "(SELECT conversation FROM daily_messages WHERE id=OLD.message)",
    "folds": "OLD.conversation",
}.items():
    if table != "folds":
        SCHEMA += f"""
CREATE TRIGGER dp_{table}_u BEFORE UPDATE ON daily_{table}
BEGIN SELECT RAISE(ABORT,'immutable_{table}'); END;
"""
    SCHEMA += f"""
CREATE TRIGGER dp_{table}_d BEFORE DELETE ON daily_{table}
WHEN NOT EXISTS(SELECT 1 FROM daily_delete_scopes WHERE conversation={cid})
BEGIN SELECT RAISE(ABORT,'immutable_{table}'); END;
"""


def installed(db):
    return bool(
        db.execute(
            "SELECT 1 FROM sqlite_schema WHERE type='table' AND name='daily_projects'"
        ).fetchone()
    )


def _catalog(db):
    return [
        tuple(r)
        for r in db.execute("""SELECT type,name,sql FROM sqlite_schema
    WHERE type IN ('trigger','index') AND (name GLOB 'dp_*' OR name GLOB 'daily_*'
    OR tbl_name GLOB 'daily_*') ORDER BY type,name""")
    ]


@lru_cache
def _trusted():
    from contextlib import closing

    from .vault_schema import connect, registry, template

    raw, triggers = template(frozenset(registry()[2]))
    with closing(connect()) as db:
        db.deserialize(raw)
        for sql in triggers:
            db.execute(sql)
        return _catalog(db)


def transcript(rows):
    return digest(encode([[r["seq"], r["role"], r["body"]] for r in rows]))


def verify_text(row):
    body = row["body"]
    check(isinstance(body, str) and body.strip() and "\0" not in body)
    check(len(body.encode()) == row["byte_length"] and digest(body) == row["sha256"])


def verify_conversation(db, conversation):
    rows = list(
        db.execute(
            "SELECT * FROM daily_messages WHERE conversation=? ORDER BY seq",
            (conversation["id"],),
        )
    )
    for n, r in enumerate(rows, 1):
        verify_text(r)
        check(r["seq"] == n)
    end = 0
    for snap in db.execute(
        "SELECT * FROM daily_snapshots WHERE conversation=? ORDER BY through_seq",
        (conversation["id"],),
    ):
        start, end = end + 1, snap["through_seq"]
        check(start == snap["first_seq"] and start <= end <= len(rows))
        check(
            rows[start - 1]["role"] == "user" and rows[end - 1]["role"] == "assistant"
        )
        check(conversation["created"] <= snap["stored_at"] < conversation["expires"])
        check(transcript(rows[:end]) == snap["transcript_hash"])
        check(
            db.execute(
                """SELECT 1 FROM records WHERE id=? AND actor=? AND project=?
        AND idem=? AND payload=? AND submitted=?""",
                (
                    snap["record"],
                    conversation["origin_host"],
                    conversation["project"],
                    "daily:" + snap["id"],
                    PAYLOAD,
                    snap["stored_at"],
                ),
            ).fetchone()
        )
        batch = {r["id"]: r for r in rows[start - 1 : end]}
        spans = {}
        anchored = set()
        for d in db.execute(
            """SELECT d.*,v.project FROM daily_deliveries d JOIN daily_versions v ON d.version=v.id
                              WHERE snapshot=?""",
            (snap["id"],),
        ):
            verify_text(d)
            check(
                d["project"] == conversation["project"]
                and d["title"].strip()
                and len(d["title"]) <= 256
            )
            a = json.loads(d["anchor"])
            if "delivery_role" in a:
                role = a["delivery_role"]
                check(isinstance(role, str) and role in DELIVERY_ROLES)
            m = batch.get(a["message_id"])
            check(m and m["protected"] and m["role"] == "assistant")
            anchored.add(m["id"])
            if d["kind"] == "answer":
                lo, hi = a["start_byte"], a["end_byte"]
                check(
                    a["type"] == "answer_span"
                    and d["filename"] is None
                    and 0 <= lo < hi <= m["byte_length"]
                )
                check(m["body"].encode()[lo:hi] == d["body"].encode())
                ranges = spans.setdefault(m["id"], [])
                check(all(hi <= x or lo >= y for x, y in ranges))
                ranges.append((lo, hi))
            else:
                check(
                    a["type"] == "file_delivery"
                    and a["seq"] == m["seq"]
                    and a["filename"] == d["filename"]
                    and d["filename"]
                )
        check(
            anchored and anchored == {mid for mid, r in batch.items() if r["protected"]}
        )
    check(end == len(rows) > 0)
    return rows


def check_integrity(db):
    if not installed(db):
        return
    try:
        _verify(db)
    except (KeyError, IndexError, ValueError, TypeError, sqlite3.Error):
        check(False)


def _verify(db):
    check(_catalog(db) == _trusted())
    check(not db.execute("PRAGMA foreign_key_check").fetchone())
    for query in (
        "SELECT 1 FROM daily_delete_scopes",
        """SELECT 1 FROM daily_jobs j LEFT JOIN daily_snapshots s ON s.id=j.snapshot
        LEFT JOIN daily_conversations c ON c.id=s.conversation
        WHERE j.project<>c.project OR (j.snapshot IS NULL AND
        (EXISTS(SELECT 1 FROM daily_job_messages u WHERE u.job=j.id)
         OR EXISTS(SELECT 1 FROM daily_folds f WHERE f.job=j.id)))""",
        """SELECT 1 FROM daily_job_messages u JOIN daily_jobs j ON j.id=u.job
        JOIN daily_snapshots s ON s.id=j.snapshot JOIN daily_messages m ON u.message=m.id
        LEFT JOIN daily_folds f ON f.message=m.id WHERE m.protected OR m.conversation<>s.conversation
        OR m.seq NOT BETWEEN s.first_seq AND s.through_seq OR f.conversation<>m.conversation
        OR f.job<>j.id OR (f.id IS NOT NULL AND j.state<>'completed')""",
        """SELECT 1 FROM daily_attempts a JOIN daily_jobs j ON a.job=j.id WHERE a.project<>j.project""",
        """SELECT 1 FROM daily_conversations c JOIN daily_projects p ON p.project=c.project
        JOIN hosts h ON c.origin_host=h.id WHERE p.owner<>h.owner""",
        """SELECT 1 FROM daily_access a JOIN hosts h ON a.host=h.id WHERE a.owner<>h.owner""",
        *(
            f"SELECT 1 FROM {t} a JOIN daily_projects p ON p.project=a.project WHERE a.owner<>p.owner"
            for t in (
                "daily_access",
                "daily_attempts",
                "daily_model_grants",
                "daily_model_runtime",
            )
        ),
        """SELECT 1 FROM daily_folds f JOIN daily_conversations c ON c.id=f.conversation
        WHERE f.folded_at<c.created OR f.folded_at+604800>c.expires""",
        """SELECT 1 FROM daily_versions v LEFT JOIN daily_deliveries d ON d.version=v.id
        WHERE v.retired<>(d.id IS NULL) OR (v.retired AND NOT EXISTS(
        SELECT 1 FROM daily_tombstones t WHERE t.project=v.project AND t.ref=v.id AND t.kind='version'))""",
        """SELECT 1 FROM records r JOIN daily_projects p ON p.project=r.project
        LEFT JOIN daily_snapshots s ON s.record=r.id WHERE s.id IS NULL""",
        """SELECT 1 FROM daily_projects p JOIN projects a ON a.id=p.project
        WHERE a.owner<>p.owner OR a.title<>'日常项目'""",
        *(
            f"SELECT 1 FROM {t} JOIN daily_projects p ON {t}.project=p.project"
            for t in ("creations", "git_reviews", "project_bindings", "decisions")
        ),
        *(
            f"SELECT 1 FROM {t} JOIN daily_projects p ON target=p.project WHERE kind='project'"
            for t in ("grants", "account_grants")
        ),
    ):
        check(not db.execute(query).fetchone())
    # Every edge points to a previously inserted version. Snapshot restore
    # preserves rowids, so this also rules out cycles without recursive SQL.
    seen = {}
    for v in db.execute("SELECT * FROM daily_versions ORDER BY rowid"):
        work = (v["project"], v["work_id"])
        for ref in (v["parent_id"], v["duplicate_of"]):
            if ref is not None:
                check(seen.get(ref) == work)
        seen[v["id"]] = work
    for a, b in db.execute("SELECT * FROM daily_branch_resolutions"):
        check(seen[a] == seen[b])
    for c in db.execute("SELECT * FROM daily_conversations"):
        verify_conversation(db, c)


WRITE = {
    "submit": {"records"}
    | {
        "daily_" + t
        for t in (
            "messages",
            "conversations",
            "snapshots",
            "versions",
            "deliveries",
            "branch_resolutions",
            "jobs",
            "job_messages",
        )
    },
    "worker": {"daily_jobs", "daily_attempts", "daily_model_runtime", "daily_folds"},
    "restore": {"daily_folds"},
    "manage": set(STATIC)
    | {"projects", "daily_jobs", "daily_attempts", "daily_model_runtime", "checkpoint"},
    "delete": {"records"}
    | {
        "daily_" + t
        for t in (
            "delete_scopes",
            "tombstones",
            "messages",
            "conversations",
            "snapshots",
            "versions",
            "deliveries",
            "branch_resolutions",
            "jobs",
            "job_messages",
            "folds",
            "attempts",
        )
    },
}


def authorizer(mode):
    def authorize(op, table, column, db, trigger):
        if op in (sqlite3.SQLITE_READ, sqlite3.SQLITE_SELECT, sqlite3.SQLITE_FUNCTION):
            allowed = not (
                op == sqlite3.SQLITE_READ
                and mode == "worker"
                and table in {"memories", "history", "confirmations", "services"}
            )
        elif op in (
            sqlite3.SQLITE_INSERT,
            sqlite3.SQLITE_UPDATE,
            sqlite3.SQLITE_DELETE,
        ):
            allowed = table in WRITE[mode]
            if mode == "submit" or (mode == "worker" and table == "daily_folds"):
                allowed &= op == sqlite3.SQLITE_INSERT
            if mode == "restore":
                allowed &= op == sqlite3.SQLITE_UPDATE and column in (
                    "revision",
                    "restored_at",
                )
        else:
            allowed = False
        return sqlite3.SQLITE_OK if allowed else sqlite3.SQLITE_DENY

    return authorize


@contextmanager
def restricted(db, mode):
    old = db.execute("PRAGMA recursive_triggers").fetchone()[0]
    db.execute("PRAGMA trusted_schema=OFF")
    db.execute("PRAGMA recursive_triggers=ON")
    check(
        db.execute("PRAGMA recursive_triggers").fetchone()[0]
        and not db.execute("PRAGMA trusted_schema").fetchone()[0]
    )
    db.set_authorizer(authorizer(mode))
    try:
        yield
    finally:
        db.set_authorizer(None)
        db.execute(f"PRAGMA recursive_triggers={old}")
