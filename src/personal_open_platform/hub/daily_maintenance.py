"""Checkpoint-neutral worker transactions and whole-conversation retirement."""

import base64
import os
import time
from contextlib import contextmanager
from pathlib import Path

from . import daily_schema as schema
from . import protected
from .store import now, require, uid


def credential(name):
    path = Path(os.environ.get("CREDENTIALS_DIRECTORY", ""))
    require(
        path.is_absolute()
        and path.resolve() == path
        and path.is_dir()
        and path.stat().st_uid in (0, os.getuid())
        and not path.stat().st_mode & 0o077,
        "unsafe_credentials",
    )
    from .operations import private_file

    return private_file(path / name).decode("ascii").strip()


def repository():
    root = Path(os.environ["OPENALONG_DAILY_ROOT"])
    recovery = Path(os.environ["OPENALONG_DAILY_RECOVERY"])
    require(
        all(
            p.is_absolute()
            and p.is_dir()
            and p.resolve() == p
            and not p.stat().st_mode & 0o022
            for p in (root, recovery)
        )
    )
    key = base64.b64decode(credential("openalong-content-key"), validate=True)
    return protected.Repository(
        root, key, recovery=recovery, managed=True, create=False
    )


def daily_worker_authorizer(db):
    return schema.restricted(db, "worker")


@contextmanager
def transaction(repo, *, expire=False):
    marker = repo.root / ".oa-maintenance"
    require(not marker.exists())
    with repo.transaction(write=True, after=None) as db:
        head = repo.state()
        require(
            not marker.exists()
            and schema.installed(db)
            and head["verified"]
            and head["instance"] == os.environ["OPENALONG_DAILY_INSTANCE"]
            and head["term"] == os.environ["OPENALONG_DAILY_TERM"]
            and db.execute("SELECT identity FROM domain").fetchone()[0]
            == os.environ["OPENALONG_DAILY_DOMAIN"]
        )

        def checkpoint():
            current = db.execute("SELECT marker FROM checkpoint").fetchone()[0]
            require(
                protected.read(repo.root / ".authorization-checkpoint")
                == current.encode(),
                "authorization_checkpoint_mismatch",
            )
            return current

        before = checkpoint()
        with schema.restricted(db, "delete") if expire else daily_worker_authorizer(db):
            yield db
        require(checkpoint() == before and not marker.exists())
        schema.check_integrity(db)


def remove(db, pid, cid, at):
    require(
        db.execute(
            "SELECT 1 FROM daily_conversations WHERE id=? AND project=?", (cid, pid)
        ).fetchone()
    )
    snaps = list(
        db.execute("SELECT id,record FROM daily_snapshots WHERE conversation=?", (cid,))
    )
    versions = [
        r[0]
        for r in db.execute(
            """SELECT version FROM daily_deliveries d JOIN daily_snapshots s
                               ON s.id=d.snapshot WHERE s.conversation=?""",
            (cid,),
        )
    ]
    refs = [("conversation", cid)] + [("version", vid) for vid in versions]
    for sid, rid in snaps:
        refs.extend([("submission", sid), ("record", rid)])
    db.executemany(
        "INSERT INTO daily_tombstones VALUES(?,?,?,?,?,?,?)",
        [(uid(), pid, kind, ref, cid, at, at + schema.RETENTION) for kind, ref in refs],
    )
    db.execute("INSERT INTO daily_delete_scopes VALUES(?,?)", (pid, cid))
    db.executemany(
        "UPDATE daily_versions SET retired=1 WHERE id=?", [(v,) for v in versions]
    )
    db.execute("DELETE FROM daily_folds WHERE conversation=?", (cid,))
    for sid, rid in snaps:
        jobs = db.execute(
            "SELECT id,state FROM daily_jobs WHERE snapshot=?", (sid,)
        ).fetchall()
        for jid, state in jobs:
            db.execute("DELETE FROM daily_job_messages WHERE job=?", (jid,))
            if state in ("sending", "unknown"):
                db.execute(
                    "UPDATE daily_jobs SET state='unknown',snapshot=NULL WHERE id=?",
                    (jid,),
                )
                db.execute(
                    "UPDATE daily_attempts SET status='unknown' WHERE job=? AND status='sending'",
                    (jid,),
                )
            else:
                db.execute(
                    "UPDATE daily_attempts SET cost=0,status='cancelled',finished=? WHERE job=? AND status='claimed'",
                    (at, jid),
                )
                db.execute("UPDATE daily_attempts SET job=NULL WHERE job=?", (jid,))
                db.execute("DELETE FROM daily_jobs WHERE id=?", (jid,))
        db.execute("DELETE FROM daily_deliveries WHERE snapshot=?", (sid,))
        db.execute("DELETE FROM daily_snapshots WHERE id=?", (sid,))
        db.execute("DELETE FROM records WHERE id=? AND project=?", (rid, pid))
    db.execute("DELETE FROM daily_messages WHERE conversation=?", (cid,))
    db.execute("DELETE FROM daily_conversations WHERE id=?", (cid,))
    db.execute("DELETE FROM daily_delete_scopes WHERE conversation=?", (cid,))


def expire(repo):
    deadline = time.monotonic() + 100
    with transaction(repo, expire=True) as db:
        at = now()
        rows = db.execute(
            "SELECT project,id FROM daily_conversations WHERE expires<=? ORDER BY expires LIMIT 50",
            (at,),
        ).fetchall()
        for pid, cid in rows:
            if time.monotonic() >= deadline:
                break
            remove(db, pid, cid, at)
        # Retain the entire ancestry until every node can be purged.
        for pid, work in db.execute("""SELECT v.project,v.work_id FROM daily_versions v
        LEFT JOIN daily_tombstones t ON t.project=v.project AND t.ref=v.id AND t.kind='version'
        GROUP BY v.project,v.work_id HAVING min(v.retired)=1 AND count(t.id)=count(*)
        AND max(t.reject_until)<=unixepoch() LIMIT 50""").fetchall():
            if time.monotonic() >= deadline:
                break
            ids = db.execute(
                "SELECT id FROM daily_versions WHERE project=? AND work_id=? ORDER BY rowid DESC",
                (pid, work),
            ).fetchall()
            db.executemany("DELETE FROM daily_branch_resolutions WHERE version=?", ids)
            db.executemany("DELETE FROM daily_versions WHERE id=?", ids)
        db.execute("""DELETE FROM daily_tombstones WHERE id IN (SELECT id FROM daily_tombstones t
        WHERE reject_until<=unixepoch() AND (kind<>'version' OR NOT EXISTS(
        SELECT 1 FROM daily_versions v WHERE v.id=t.ref)) LIMIT 2000)""")


if __name__ == "__main__":
    expire(repository())
