"""One finite UTC-day batch. No background network tasks and no automatic resend."""

import asyncio
import fcntl
import json
import os
import re
import signal
import time
from datetime import datetime, timedelta, timezone

from . import daily_maintenance as maintenance
from . import daily_model as model
from .daily_schema import DAY, WINDOW
from .store import Fault, digest, now, require, uid

# Only entire, unambiguous pieces of process chatter may leave this database.
NOISE = re.compile(
    r"(?:你好呀?|您好|早上好|早安|晚上好|谢谢你?|不客气|辛苦了|收到|好[的嘞]?|明白了|再见|"
    r"重复发送|刚才发重了|测试失败|这次尝试作废|上次试错已放弃|hi|hello|thanks?|ok)[，,。.!！~\s]*",
    re.IGNORECASE,
)


def candidates(db, sid):
    texts = [
        r[0]
        for r in db.execute(
            """SELECT body FROM daily_deliveries d JOIN daily_versions v ON v.id=d.version
           WHERE v.project=(SELECT c.project FROM daily_snapshots s JOIN daily_conversations c ON c.id=s.conversation
           WHERE s.id=?)""",
            (sid,),
        )
    ]
    for r in db.execute(
        """SELECT m.* FROM daily_messages m JOIN daily_snapshots s ON s.conversation=m.conversation
            WHERE s.id=? AND m.seq BETWEEN s.first_seq AND s.through_seq AND m.protected=0 ORDER BY m.seq""",
        (sid,),
    ):
        body = r["body"].strip()
        if NOISE.fullmatch(body) and not any(
            body in text or text.strip() in body for text in texts
        ):
            yield r


def enqueue(db, a, sid, expires):
    grant = db.execute(
        """SELECT g.* FROM daily_model_grants g JOIN daily_model_runtime r
      ON r.owner=g.owner AND r.grant_epoch=g.grant_epoch WHERE g.project=? AND r.paused_reason IS NULL""",
        (a.project,),
    ).fetchone()
    if (
        not grant
        or grant["billing_ref"] != model.billing()
        or not model.ready()
        or expires - now() < WINDOW
    ):
        return
    batch = list(candidates(db, sid))
    for unit in range(0, len(batch), 16):
        rows = batch[unit : unit + 16]
        job = uid()
        raw = model.request(rows)
        state = "pending" if len(raw) <= model.LIMIT else "skipped_oversize"
        db.execute(
            """INSERT INTO daily_jobs(id,project,snapshot,unit,input_hash,grant_epoch,access_revision,state,next_at)
        VALUES(?,?,?,?,?,?,?,?,?)""",
            (
                job,
                a.project,
                sid,
                unit // 16,
                digest(raw.decode()),
                grant["grant_epoch"],
                a.scope["grant_revision"],
                state,
                now(),
            ),
        )
        db.executemany(
            "INSERT INTO daily_job_messages VALUES(?,?)", [(job, r["id"]) for r in rows]
        )


ELIGIBLE = """SELECT j.*, p.owner, m.subject, h.id AS host, s.client, s.registration,
    g.billing_ref,g.cap,r.last_served,c.id AS conversation
    FROM daily_jobs j JOIN daily_projects p ON j.project=p.project
    JOIN daily_snapshots d ON d.id=j.snapshot JOIN daily_conversations c ON c.id=d.conversation
    JOIN daily_access a ON a.project=p.project AND a.host=c.origin_host AND a.revision=j.access_revision
    JOIN hosts h ON h.id=a.host JOIN sessions s ON s.host=h.id JOIN members m ON m.owner=p.owner
    JOIN policies y ON y.host=h.id
    JOIN daily_model_grants g ON g.project=j.project AND g.grant_epoch=j.grant_epoch
    JOIN daily_model_runtime r ON r.owner=p.owner AND r.grant_epoch=g.grant_epoch
    WHERE m.enabled=1 AND p.state='active' AND p.access_epoch=a.access_epoch
    AND h.revoked IS NULL AND h.expires>:at AND h.audience='hub' AND h.owner=m.owner
    AND a.owner=m.owner AND g.owner=m.owner AND r.project=p.project
    AND s.version=a.binding_version AND s.version=c.binding_version AND m.generation=a.member_generation
    AND s.delegated=0 AND s.client NOT IN (':console',':muse')
    AND 'submit' IN (SELECT value FROM json_each(a.rights))
    AND 'read' IN (SELECT value FROM json_each(a.rights))
    AND 'project.append' IN (SELECT value FROM json_each(s.scopes))
    AND 'platform.use' IN (SELECT value FROM json_each(s.scopes))
    AND 'project.append' IN (SELECT value FROM json_each(y.enabled))
    AND 'project.append' IN (SELECT value FROM json_each(y.ceiling))
    AND 'project.read' IN (SELECT value FROM json_each(y.enabled))
    AND 'project.read' IN (SELECT value FROM json_each(y.ceiling))
    AND r.paused_reason IS NULL AND g.billing_ref=:billing AND g.model=:model
    AND g.cap>=:reserve AND c.expires>=:at+:window AND j.next_at<=:at
    AND NOT EXISTS(SELECT 1 FROM daily_folds f WHERE f.job=j.id)
    AND EXISTS(SELECT 1 FROM daily_job_messages u WHERE u.job=j.id)"""


def params(at=None):
    return {
        "at": now() if at is None else at,
        "window": WINDOW,
        "billing": model.billing(),
        "model": model.MODEL,
        "reserve": model.RESERVE,
    }


def eligible(db, jid, state, *, at=None):
    return db.execute(
        ELIGIBLE + " AND j.id=:jid AND j.state=:state",
        dict(params(at), jid=jid, state=state),
    ).fetchone()


def recover(db, at):
    for jid, state, tries in db.execute(
        """SELECT id,state,attempts FROM daily_jobs
        WHERE state IN ('claimed','sending') AND lease_until<=? LIMIT 32""",
        (at,),
    ).fetchall():
        if state == "sending":
            db.execute("UPDATE daily_jobs SET state='unknown' WHERE id=?", (jid,))
            db.execute(
                "UPDATE daily_attempts SET status='unknown' WHERE job=? AND status='sending'",
                (jid,),
            )
        else:
            defer(db, jid, tries, at)


def defer(db, jid, tries, at):
    db.execute(
        "UPDATE daily_jobs SET state=?,next_at=? WHERE id=? AND state='claimed'",
        ("dead" if tries >= 3 else "deferred", at + DAY, jid),
    )
    db.execute(
        "UPDATE daily_attempts SET status='not_sent',finished=?,cost=0 WHERE job=? AND status='claimed'",
        (at, jid),
    )


def select(db, slot):
    recover(db, now())
    return list(
        db.execute(
            f"""WITH eligible AS ({ELIGIBLE}
       AND j.state IN ('pending','deferred','blocked_budget')
       AND (SELECT count(*) FROM daily_attempts t WHERE t.run_slot=:slot AND t.owner=p.owner)<2),
       ranked AS (SELECT *,row_number() OVER(PARTITION BY owner ORDER BY next_at,id) AS pos FROM eligible)
       SELECT * FROM ranked WHERE pos<=2 ORDER BY pos,coalesce(last_served,0),owner,next_at,id LIMIT 8""",
            dict(params(), slot=slot),
        )
    )


def claim(db, row, slot):
    at = now()
    j = eligible(db, row["id"], row["state"])
    if not j or at // DAY != slot or not model.ready():
        return
    num, spent, owner_count = db.execute(
        """SELECT coalesce(max(call_no),0),coalesce(sum(coalesce(cost,reserved)),0),
        coalesce(sum(owner=?),0) FROM daily_attempts WHERE run_slot=?""",
        (j["owner"], slot),
    ).fetchone()
    if num >= model.CALLS or owner_count >= 2 or spent + model.RESERVE > model.RUN_CAP:
        return
    aid = uid()
    month = datetime.fromtimestamp(at, timezone(timedelta(hours=8))).strftime("%Y-%m")
    db.execute(
        """INSERT INTO daily_attempts(id,owner,project,job,run_slot,call_no,billing_ref,month,status,reserved,started)
        VALUES(?,?,?,?,?,?,?,?,'claimed',?,?)""",
        (
            aid,
            j["owner"],
            j["project"],
            j["id"],
            slot,
            num + 1,
            j["billing_ref"],
            month,
            model.RESERVE,
            at,
        ),
    )
    db.execute(
        "UPDATE daily_jobs SET state='claimed',worker=?,attempts=attempts+1,lease_until=? WHERE id=?",
        (aid, at + 120, j["id"]),
    )
    db.execute(
        "UPDATE daily_model_runtime SET last_served=?,changed=? WHERE owner=?",
        (at, at, j["owner"]),
    )
    return aid


def inputs(db, j):
    allowed = {r["id"]: r for r in candidates(db, j["snapshot"])}
    rows = [
        allowed.get(r[0])
        for r in db.execute(
            """SELECT u.message FROM daily_job_messages u JOIN daily_messages m
        ON u.message=m.id WHERE u.job=? ORDER BY m.seq""",
            (j["id"],),
        )
    ]
    if rows and all(rows):
        raw = model.request(rows)
        if len(raw) <= model.LIMIT and digest(raw.decode()) == j["input_hash"]:
            return rows, raw
    return [], None


def prepare(db, jid, aid, slot):
    j = eligible(db, jid, "claimed")
    if (
        not j
        or j["worker"] != aid
        or j["lease_until"] <= now()
        or now() // DAY != slot
        or not model.ready()
    ):
        return
    rows, raw = inputs(db, j)
    if not raw:
        return
    db.execute("UPDATE daily_jobs SET state='sending' WHERE id=?", (jid,))
    db.execute("UPDATE daily_attempts SET status='sending' WHERE id=?", (aid,))
    return raw, len(rows)


def settle(db, jid, aid, result):
    # Eligibility and the fold trigger must agree at the seven-day cutoff.
    at = now()
    j = eligible(db, jid, "sending", at=at)
    state = result.status
    if not j or j["worker"] != aid or j["lease_until"] <= at:
        state = "discarded"
    elif result.status == "completed":
        rows, raw = inputs(db, j)
        if not raw:
            state = "discarded"
        else:

            def originals():
                return [
                    tuple(r)
                    for r in db.execute(
                        """SELECT d.version,d.body,d.sha256 FROM daily_deliveries d
                JOIN daily_snapshots s ON s.id=d.snapshot WHERE s.conversation=? ORDER BY d.id""",
                        (j["conversation"],),
                    )
                ]

            before = originals()
            for i, reason in result.folds:
                db.execute(
                    "INSERT INTO daily_folds VALUES(?,?,?,?,?,?,NULL,1)",
                    (uid(), j["conversation"], rows[i]["id"], jid, reason, at),
                )
            require(before == originals())
    elif state not in ("unknown", "invalid_output", "discarded"):
        db.execute(
            "UPDATE daily_model_runtime SET paused_reason=?,changed=? WHERE owner=?",
            (state, at, j["owner"]),
        )
        state = "unknown"
    db.execute(
        "UPDATE daily_attempts SET status=?,cost=?,finished=?,reason=? WHERE id=? AND status IN ('sending','unknown')",
        (state, result.cost, at, result.status, aid),
    )
    db.execute(
        "UPDATE daily_jobs SET state=? WHERE id=? AND worker=? AND state IN ('sending','unknown')",
        (state, jid, aid),
    )


async def run(repo, roles, factory, registrations, *, stop=lambda: False):
    slot = now() // DAY
    deadline = time.monotonic() + 110
    client = None
    calls = 0

    def stopping():
        return stop() or deadline - time.monotonic() < 25 or now() // DAY != slot

    with maintenance.transaction(repo) as db:
        batch = select(db, slot)
    for row in batch:
        if calls >= model.CALLS or stopping():
            break
        if registrations.get(row["client"]) != row["registration"]:
            continue
        with maintenance.transaction(repo) as db:
            aid = claim(db, row, slot)
        if not aid:
            continue
        jid = row["id"]
        try:
            scopes = roles(
                row["subject"], json.loads(os.environ["OPENALONG_DAILY_DOMAIN"])[2]
            )
            require(scopes and {"platform.use", "project.append"} <= set(scopes))
            if not client:
                client = factory()
        except (Fault, OSError, ValueError):
            with maintenance.transaction(repo) as db:
                defer(db, jid, row["attempts"] + 1, now())
            continue
        with maintenance.transaction(repo) as db:
            payload = None if stopping() else prepare(db, jid, aid, slot)
            if not payload:
                defer(db, jid, row["attempts"] + 1, now())
                continue
        with maintenance.transaction(repo) as db:
            current = eligible(db, jid, "sending")
            stopped = stopping()
            if (
                not current
                or current["worker"] != aid
                or current["lease_until"] <= now()
                or stopped
            ):
                settle(db, jid, aid, model.Result("discarded", 0))
                if stopped:
                    break
                continue
        if stopping():
            with maintenance.transaction(repo) as db:
                settle(db, jid, aid, model.Result("discarded", 0))
            break
        calls += 1
        try:
            async with asyncio.timeout(20):
                result = await client.send(*payload)
        except (OSError, TimeoutError):
            result = model.Result("unknown")
        with maintenance.transaction(repo) as db:
            settle(db, jid, aid, result)
        if result.status in (
            "auth_failed",
            "billing_unverified",
            "billing_mismatch",
            "insufficient_balance",
            "rate_expired",
        ):
            break
    return calls


def main():
    from .identity import RoleView

    stopped = False

    def halt(*args):
        nonlocal stopped
        stopped = True

    signal.signal(signal.SIGTERM, halt)
    repo = maintenance.repository()
    fd = os.open(
        repo.root / ".oa-daily-lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600
    )
    with os.fdopen(fd, "rb"):
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        roles = RoleView(
            maintenance.credential("openalong-role-dsn"),
            os.environ["OPENALONG_DAILY_ROLE_SCHEMA"],
            multi=True,
        )
        asyncio.run(
            run(
                repo,
                roles,
                lambda: model.Model(maintenance.credential("openalong-daily-model")),
                json.loads(os.environ["OPENALONG_DAILY_REGISTRATIONS"]),
                stop=lambda: stopped,
            )
        )


if __name__ == "__main__":
    main()
