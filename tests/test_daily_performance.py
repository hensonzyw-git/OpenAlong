"""Use real encryption, storage, ASGI audits and a local stub, even under contention."""

import json
import os
import resource
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from statistics import median
from time import monotonic

import pytest
from daily_fixture import Daily, daily_domain  # noqa: F401
from test_hub import rpc
from test_web_console import Browser

from personal_open_platform.hub import (
    daily_delivery,
    daily_project,
    daily_tools,
    diagnostics,
    protected,
    vault,
)
from personal_open_platform.hub.store import Fault, encode


def measure(x, patch):
    stats = defaultdict(float)
    repo = x.hub.storage
    lock, atom = protected.locked, protected.atomic

    @contextmanager
    def wait(path):
        start = monotonic()
        with lock(path):
            acquired = monotonic()
            if path == repo.root:
                stats["wait_s"] += acquired - start
            yield
            if path == repo.root:
                stats["hold_s"] += monotonic() - acquired

    def write(path, data, **kwargs):
        atom(path, data, **kwargs)
        if path == repo.stage:
            stats["primary_bytes"] += len(data)
        if path.parent == repo.recovery and path != repo.head:
            stats["replica_bytes"] += len(data)

    def wrap(module, key):
        original = getattr(module, key)

        def measured(*args, **kw):
            start = monotonic()
            result = original(*args, **kw)
            stats[key + "_s"] += monotonic() - start
            stats[key + "_count"] += 1
            return result

        patch.setattr(module, key, measured)

    for module, name in (
        (vault, "seal"),
        (vault, "inventory"),
        (os, "fsync"),
        (diagnostics, "project"),
    ):
        wrap(module, name)
    patch.setattr(protected, "locked", wait)
    patch.setattr(protected, "atomic", write)

    def report(label, samples):
        head = repo.state()
        stats.update(
            head_bytes=repo.head.stat().st_size,
            seven_day_changes_bytes=len(encode(head["changes"]).encode()),
            peak_rss=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
            p50=median(samples),
            p95=sorted(samples)[(95 * len(samples) - 1) // 100],
        )
        print(label, json.dumps(stats, sort_keys=True))
        stats.clear()

    return stats, report


def test_bounded_reads_and_capacity(daily, monkeypatch):
    x = daily
    stats, report = measure(x, monkeypatch)
    for size in (4096, 131072):
        samples = []
        for _ in range(3):
            start = monotonic()
            data = x.request(body="a" * size, user="写作" + "b" * min(130990, size))
            result = x.call("submit", **data)
            vid = result["versions"][0]["version_id"]
            parts = x.call("read", x.b, version_id=vid)
            body = parts["body"]
            while parts["next_cursor"]:
                parts = x.call("read", x.b, version_id=vid, cursor=parts["next_cursor"])
                body += parts["body"]
            assert parts["base_proof"] and body == "a" * size
            samples.append(monotonic() - start)
        assert 0 < stats["seal_count"] <= 8 * len(samples)
        assert stats["primary_bytes"] == stats["replica_bytes"] > 0
        report("P1" if size == 4096 else "P2", samples)


def bulk(db, a, template, count, size):
    # Populate through the actual submission path in one encrypted transaction.
    items = [
        dict(template["deliveries"][0], slot=str(n), body="z" * size)
        for n in range(count)
    ]
    messages = template["conversation"]["messages"] = template["conversation"][
        "messages"
    ][-2:]
    messages[-1]["parts"] = [{"delivery": i["slot"]} for i in items]
    event = daily_tools.status(a, "delivery")
    data = dict(
        template,
        deliveries=items,
        submission_id=event["submission_id"],
        submission_proof=event["submission_proof"],
    )
    assert daily_delivery.submit(db, a, {}, data)


def test_instance_limits_and_concurrent_business(daily, monkeypatch):
    x = daily
    # P0 is a separate owner with no daily project or daily grant.
    reader = Browser(x.d).login("baseline", x.d.admin.invite())
    key = reader.key()[1]
    stats, report = measure(x, monkeypatch)

    def ordinary():
        start = monotonic()
        assert rpc(x.d.http, key, "project_list", {})["projects"] == []
        assert (
            rpc(x.d.http, key, "recall_memory", {"query": "synthetic"})["matches"] == []
        )
        return monotonic() - start

    report("P0", [ordinary() for _ in range(3)])
    y = Daily(x.d, "secondary")
    z = Daily(x.d, "third")
    x.post("model_enable")
    x.save()
    owners = (x, y, z)
    templates = [u.request() for u in owners]
    hosts = [x.d.sessions.authenticate(u.a) for u in owners]
    stats.clear()
    start = monotonic()
    with x.hub.db(True) as db:
        a, b, c = (
            daily_project.access(db, x.hub, h, daily_project.OAUTH) for h in hosts
        )
        for count in [8] * 62 + [3]:
            bulk(db, a, templates[0], count, 7500)
        assert (
            db.execute(
                "SELECT count(*) FROM daily_versions WHERE project=?", (a.project,)
            ).fetchone()[0]
            == 500
        )

        def full(owner, template, count, size):
            db.execute("SAVEPOINT capacity")
            with pytest.raises(Fault, match="daily_capacity_exceeded"):
                bulk(db, owner, template, count, size)
            db.execute("ROLLBACK TO capacity")
            db.execute("RELEASE capacity")

        full(a, templates[0], 1, 1)
        for _ in range(31):
            bulk(db, b, templates[1], 1, 131072)
        full(b, templates[1], 1, 131072)
        # Fill the remaining shared quota with a third, small account.
        for _ in range(8):
            db.execute("SAVEPOINT instance")
            try:
                bulk(db, c, templates[2], 1, 131072)
            except Fault as exc:
                assert exc.code == "daily_capacity_exceeded"
                db.execute("ROLLBACK TO instance")
                db.execute("RELEASE instance")
                break
            db.execute("RELEASE instance")
        else:
            pytest.fail("instance limit not enforced")
    report("P3", [monotonic() - start])
    report("P4", [ordinary() for _ in range(3)])
    with ThreadPoolExecutor(2) as pool:
        worker = pool.submit(x.run)
        report_time = ordinary()
        assert worker.result(timeout=110) == 1
    report("P5", [report_time])
    with x.hub.db() as db:
        assert x.hub.checkpoint_matches(db)
        assert db.execute("SELECT count(*) FROM daily_folds").fetchone()[0] == 1
        assert db.execute("SELECT count(*) FROM daily_attempts").fetchone()[0] == 1
