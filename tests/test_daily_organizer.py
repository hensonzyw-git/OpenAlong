import asyncio
from contextlib import contextmanager

import pytest
from daily_fixture import (
    Daily,
    daily_domain,  # noqa: F401
)

from personal_open_platform.hub import daily_model as m
from personal_open_platform.hub import daily_organizer as worker
from personal_open_platform.hub.store import digest, encode, now, uid


def test_no_model_no_backfill_no_client(daily):
    x = daily
    x.save()
    x.post("model_enable")
    args = x.request()
    args["conversation"]["messages"] = args["conversation"]["messages"][-2:]
    assert x.call("submit", **args)["verification"] == "verified"

    def fail(*args):
        raise AssertionError

    assert asyncio.run(worker.run(x.hub.storage, fail, fail, {})) == 0
    with x.hub.db() as db:
        assert not db.execute("SELECT 1 FROM daily_jobs").fetchone()
        assert not db.execute("SELECT 1 FROM daily_attempts").fetchone()


def test_daily_slot_hard_limits_no_monthly_block(daily, monkeypatch):
    x = daily
    other = Daily(x.d, "other")
    for user in (x, other):
        user.post("model_enable")
        for _ in range(3):
            user.save()
    day = now() // 86400
    with x.hub.db(True) as db:
        row = db.execute(
            "SELECT owner,project FROM daily_projects WHERE owner=?", (x.owner,)
        ).fetchone()
        for i in range(1, 7):
            db.execute(
                """INSERT INTO daily_attempts VALUES(?,?,?,NULL,?,1,'synthetic',?,'completed',
                    5000000,5000000,1,1,NULL)""",
                (
                    uid(),
                    *row,
                    day - i,
                    worker.datetime.fromtimestamp(
                        now(), worker.timezone(worker.timedelta(hours=8))
                    ).strftime("%Y-%m"),
                ),
            )
    assert m.RUN_CAP == 5_000_000 and m.CALLS == 4
    assert x.run() == 4 and x.run() == 0 and len(x.stub.calls) == 4
    assert all(len(b) <= 16384 for b in x.stub.calls)
    with x.hub.db() as db:
        assert [
            r[0]
            for r in db.execute(
                "SELECT count(*) FROM daily_attempts WHERE run_slot=? GROUP BY owner",
                (day,),
            )
        ] == [2, 2]


def test_budget_reservations_include_unknown(daily):
    x = daily
    x.post("model_enable")
    x.save()
    with x.hub.db(True) as db:
        owner, pid = db.execute("SELECT owner,project FROM daily_projects").fetchone()
        db.execute(
            """INSERT INTO daily_attempts VALUES(?,?,?,NULL,?,1,'synthetic','2026-12','unknown',
                    ?,NULL,1,NULL,NULL)""",
            (uid(), owner, pid, now() // 86400, m.RUN_CAP - m.RESERVE + 1),
        )
    assert x.run() == 0 and not x.stub.calls
    with x.hub.db(True) as db:
        db.execute("UPDATE daily_attempts SET reserved=reserved-1")
    assert x.run() == 1


def test_timeout_does_not_resend(daily):
    x = daily
    x.post("model_enable")
    x.save()

    async def fail(*args):
        raise TimeoutError

    x.stub.send = fail
    assert x.run() == 1 and x.run() == 0
    with x.hub.db() as db:
        assert tuple(
            db.execute("SELECT status,cost,reserved FROM daily_attempts").fetchone()
        ) == ("unknown", None, m.RESERVE)


@pytest.mark.parametrize("stage", ["recheck", "after_commit"])
def test_stop_after_prepare_settles_without_pausing(daily, monkeypatch, stage):
    x = daily
    x.post("model_enable")
    x.save()
    transaction = worker.maintenance.transaction
    stopped = False

    @contextmanager
    def stop_at_recheck(repo):
        nonlocal stopped
        with transaction(repo) as db:
            # The first transaction entered with a durable sending job is the recheck.
            sending = db.execute(
                "SELECT 1 FROM daily_jobs WHERE state='sending'"
            ).fetchone()
            if sending and stage == "recheck":
                stopped = True
            yield db
        if sending and stage == "after_commit":
            stopped = True

    with monkeypatch.context() as patch:
        patch.setattr(worker.maintenance, "transaction", stop_at_recheck)
        calls = asyncio.run(
            worker.run(
                x.hub.storage,
                lambda *_: x.d.allowed,
                lambda: x.stub,
                {k: digest(encode(v)) for k, v in x.d.sessions.clients.items()},
                stop=lambda: stopped,
            )
        )
    assert stopped and calls == 0 and not x.stub.calls
    with x.hub.db() as db:
        assert (
            db.execute("SELECT paused_reason FROM daily_model_runtime").fetchone()[0]
            is None
        )
        assert [r[0] for r in db.execute("SELECT state FROM daily_jobs")] == [
            "discarded"
        ]
        assert [
            tuple(r)
            for r in db.execute(
                "SELECT status,cost,finished IS NOT NULL FROM daily_attempts"
            )
        ] == [("discarded", 0, 1)]
        assert not db.execute("SELECT 1 FROM daily_folds").fetchone()
    x.save()
    assert x.run() == 1 and len(x.stub.calls) == 1
    with x.hub.db() as db:
        assert db.execute("SELECT count(*) FROM daily_folds").fetchone()[0] == 1


def test_settlement_uses_one_time_at_fold_cutoff(daily, monkeypatch):
    x = daily
    x.post("model_enable")
    saved = x.call("submit", **x.request())
    cutoff = saved["expires_at"] - worker.WINDOW
    monkeypatch.setattr(worker, "now", lambda: cutoff)

    async def send(*args):
        times = iter([cutoff])
        monkeypatch.setattr(worker, "now", lambda: next(times, cutoff + 1))
        return m.Result("completed", 7, ((0, "greeting"),))

    x.stub.send = send
    assert x.run() == 1
    with x.hub.db() as db:
        assert tuple(
            db.execute(
                """SELECT state,status,cost,finished,folded_at FROM daily_jobs j
                JOIN daily_attempts a ON a.job=j.id JOIN daily_folds f ON f.job=j.id"""
            ).fetchone()
        ) == ("completed", "completed", 7, cutoff, cutoff)


def test_pause_inflight_preserves_cost(daily):
    x = daily
    x.post("model_enable")
    x.save()

    async def pause(*args):
        x.post("pause")
        return m.Result("completed", 7, ((0, "duplicate"),))

    x.stub.send = pause
    assert x.run() == 1
    with x.hub.db() as db:
        assert tuple(
            db.execute(
                "SELECT state,cost FROM daily_jobs JOIN daily_attempts ON job=daily_jobs.id"
            ).fetchone()
        ) == ("discarded", 7)
        assert not db.execute("SELECT * FROM daily_folds").fetchone()


def test_three_day_rotation_beyond_selection_limit(daily, monkeypatch):
    x = daily
    users = [x, *(Daily(x.d, f"other{i}") for i in range(8))]
    for user in users:
        user.post("model_enable")
        req = user.request()
        req["conversation"]["messages"][:0] = req["conversation"]["messages"][:2] * 16
        assert user.call("submit", **req)["status"] == "committed"
    at = now()
    for day in range(3):
        monkeypatch.setattr(worker, "now", lambda day=day: at + 86400 * day)
        assert x.run() == 4 and x.run() == 0
    with x.hub.db() as db:
        seen = db.execute(
            "SELECT owner, count(*) FROM daily_attempts GROUP BY owner"
        ).fetchall()
        assert {r[0] for r in seen} == {u.owner for u in users}
        assert max(r[1] for r in seen) <= 2
        assert not db.execute(
            "SELECT 1 FROM daily_jobs WHERE state='sending'"
        ).fetchone()


def test_grant_revoke_during_call_and_account_stop(daily):
    x = daily
    host = x.d.sessions.authenticate(x.a)
    x.post("model_enable")
    x.save()
    x.save()

    async def revoke(*args):
        x.post("revoke", host=host.id)
        with x.hub.db() as db:
            assert (
                db.execute("SELECT status FROM daily_attempts").fetchone()[0]
                == "unknown"
            )
            assert {r[0] for r in db.execute("SELECT state FROM daily_jobs")} == {
                "cancelled",
                "unknown",
            }
        return m.Result("completed", 12, ((0, "greeting"),))

    x.stub.send = revoke
    assert x.run() == 1 and not x.run()
    with x.hub.db() as db:
        assert tuple(
            db.execute("SELECT status,cost FROM daily_attempts").fetchone()
        ) == ("discarded", 12)
        assert not db.execute("SELECT * FROM daily_folds").fetchone()


def test_role_and_stop_before_handoff(daily):
    x = daily
    x.post("model_enable")
    x.save()
    roles = []

    def check(subject, resource):
        roles.append(subject)
        return x.d.allowed

    def forbidden():
        raise AssertionError("unverified account must not read credentials")

    def run(view, factory, stop):
        return asyncio.run(
            worker.run(
                x.hub.storage,
                view,
                factory,
                {k: digest(encode(v)) for k, v in x.d.sessions.clients.items()},
                stop=stop,
            )
        )

    assert run(check, forbidden, lambda: True) == 0 and not roles
    assert run(lambda *_: None, forbidden, lambda: False) == 0
    x.save()
    assert run(check, lambda: x.stub, lambda: bool(roles)) == 0
    assert roles and not x.stub.calls
    with x.hub.db() as db:
        assert not db.execute(
            "SELECT 1 FROM daily_attempts WHERE status <> 'not_sent' OR cost IS NOT 0"
        ).fetchone()
