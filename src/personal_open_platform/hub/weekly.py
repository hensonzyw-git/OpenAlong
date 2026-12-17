"""Account-local rule review. No credentials, external calls or stored plaintext."""

import asyncio
import logging
import sqlite3
from contextlib import asynccontextmanager, suppress

from . import memory, semantic
from .store import Fault, encode, now, require, uid

SCHEMA = """
CREATE TABLE IF NOT EXISTS rule_reviews(
 owner TEXT PRIMARY KEY, revision TEXT NOT NULL, collections TEXT NOT NULL,
 due INTEGER NOT NULL, checked INTEGER, unresolved INTEGER
);
CREATE INDEX IF NOT EXISTS rule_due ON rule_reviews(due);
"""


def generation(db, owner):
    row = db.execute(
        "SELECT revision FROM rule_reviews WHERE owner=?", (owner,)
    ).fetchone()
    return row[0] if row else None


def disable(db, owner):
    db.execute("DELETE FROM rule_reviews WHERE owner=?", (owner,))


def model(db, owner):
    return db.execute(
        """SELECT id,due FROM model_scopes
           WHERE owner=? AND batch='' AND state='active'""",
        (owner,),
    ).fetchone()


def next_due(db, owner, timestamp):
    row = db.execute("SELECT due FROM rule_reviews WHERE owner=?", (owner,)).fetchone()
    if row:
        return row["due"]
    row = model(db, owner)
    return row["due"] if row and row["due"] else timestamp + semantic.WEEK


def change(hub, owner, expected, groups, timestamp):
    """Replace one existing plan or stop it. Never touch a one-off import."""
    with hub.db(True) as db:
        old = model(db, owner)
        require(
            (old["id"] if old else generation(db, owner) or "") == expected,
            "stale_plan",
            409,
        )
        due = next_due(db, owner, timestamp)
        if groups:
            available = {"个人"} | {
                row[0]
                for row in db.execute(
                    "SELECT DISTINCT collection FROM memories WHERE owner=? AND sensitive=0",
                    (owner,),
                )
            }
            require(set(groups) <= available, "invalid_collection", 400)
        if old:
            semantic._stop(db, old["id"])
        disable(db, owner)
        if groups:
            db.execute(
                """INSERT INTO rule_reviews(owner,revision,collections,due)
                       VALUES(?,?,?,?)""",
                (owner, uid(), encode(sorted(set(groups))), due),
            )


def check_due(hub, timestamp):
    with hub.db() as db:
        due = db.execute(
            "SELECT owner,revision FROM rule_reviews WHERE due<=?", (timestamp,)
        ).fetchall()
    completed = 0
    for owner, revision in due:
        with hub.db(True) as db:
            row = db.execute(
                "SELECT * FROM rule_reviews WHERE owner=? AND revision=? AND due<=?",
                (owner, revision, timestamp),
            ).fetchone()
            if not row:
                continue
            if not db.execute(
                "SELECT 1 FROM members WHERE owner=? AND enabled=1", (owner,)
            ).fetchone():
                disable(db, owner)
                continue
            # Recompute against live versions and grants. Never resurface deferred
            # or superseded issues solely because another week passed.
            pending = 0
            for m in db.execute(
                """SELECT * FROM memories WHERE owner=? AND sensitive=0
                   AND collection IN (SELECT value FROM json_each(?))
                   AND id IN (SELECT memory FROM memory_candidates)""",
                (owner, row["collections"]),
            ):
                q = memory._question(db, owner, m)
                if q and not q["deferred"]:
                    pending += 1
            next_check = (
                row["due"]
                + ((timestamp - row["due"]) // semantic.WEEK + 1) * semantic.WEEK
            )
            db.execute(
                "UPDATE rule_reviews SET checked=?,unresolved=?,due=? WHERE owner=?",
                (timestamp, pending, next_check, owner),
            )
            completed += 1
    return completed


@asynccontextmanager
async def running(hub):
    async def worker():
        while True:
            try:
                await asyncio.to_thread(check_due, hub, now())
            except (Fault, sqlite3.Error) as exc:
                logging.getLogger(__name__).error(
                    "Weekly review paused (%s)", type(exc).__name__
                )
            await asyncio.sleep(60)

    task = asyncio.create_task(worker())
    try:
        yield
    finally:
        task.cancel()
        with suppress(asyncio.CancelledError):
            await task
