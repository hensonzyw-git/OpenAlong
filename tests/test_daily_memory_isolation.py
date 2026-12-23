import sqlite3

import pytest
from daily_fixture import daily_domain  # noqa: F401
from test_daily_recovery import preview
from test_hub import rpc
from test_web_console import extract

from personal_open_platform.hub import daily_maintenance, vault_schema


def test_memory_rows_and_grants_unchanged(daily):
    x = daily
    key = x.browser.key()[1]
    draft = rpc(x.d.http, key, "save_memory", {"value": "先写时间", "topic": "文档"})
    assert draft["status"] == "pending_confirmation"
    from test_daily_archive import setup
    from test_organizer import Stub

    from personal_open_platform.hub import consolidation, memory, semantic

    memory.manage(
        x.hub, x.owner, operation="save", collection="个人", topic="早餐", value="面包"
    )
    hid, _ = x.browser.key("second")
    from test_account_policy import set_rule

    set_rule(x.browser, "collection", "个人", ["read", "update", "auto"])
    with x.hub.db() as db:
        host = x.hub.requesting_host(db, hid, x.owner)
    mid = memory.save(x.hub, host, "个人", "汇报顺序", "先报结论")["id"]
    memory.save(x.hub, host, "个人", "汇报顺序", "先列出结论", memory_id=mid, version=1)
    from personal_open_platform.hub.store import Fault

    with pytest.raises(Fault, match="version_conflict"):
        memory.save(
            x.hub, host, "个人", "汇报顺序", "先报预算", memory_id=mid, version=1
        )
    consolidation.stage(x.hub, x.owner, "小结｜先列出结论", lines=True, source="合成")
    api = Stub()
    at = 1797321600
    organizer = semantic.Organizer(
        x.hub, x.owner, "memory-stub", api, lambda: at
    )
    plan = organizer.preview(cap=1_000_000, monthly=1_000_000, collections=["个人"])
    organizer.approve(plan["payload"], plan["proof"])
    at += semantic.WEEK
    import asyncio

    assert asyncio.run(organizer.step())
    memory_calls = api.count
    _, read = setup(x)
    x.post("model_enable")

    def rows():
        with x.hub.db() as db:
            tables = [
                t
                for t in vault_schema.tables(db)
                if t.startswith(("memor", "import_", "model_"))
                or t
                in (
                    "history",
                    "confirmations",
                    "rule_reviews",
                    "grants",
                    "account_grants",
                )
            ]
            return vault_schema.read(db, tables)

    before = rows()
    assert before["memories"] and before["confirmations"] and before["grants"]
    assert all(
        before[t]
        for t in (
            "history",
            "memory_candidates",
            "import_batches",
            "model_tasks",
            "account_grants",
        )
    )
    assert read()["archive_match_proof"]
    assert rows() == before
    marker = "DP33-PREF-7F3A-TEST"
    req = x.request(user="平时喜欢靠窗 " + marker)
    saved = x.call("submit", **req)
    assert rows() == before
    assert (
        x.call(
            "receipt", **{k: v for k, v in req.items() if k.startswith("submission_")}
        )["status"]
        == "verified"
    )
    assert rows() == before
    assert x.run() == 1 and rows() == before
    assert (
        marker.encode() not in x.stub.calls[0]
        and "周日".encode() not in x.stub.calls[0]
    )
    page = x.browser.http.get("/console/daily-project?view=folds")
    x.post(
        "restore_fold", fold_id=extract(page, "fold_id"), fold_revision="1", status=200
    )
    assert rows() == before
    x.post("delete_confirm", status=200, **preview(x, saved["conversation_id"]))
    assert rows() == before
    assert not rpc(x.d.http, key, "recall_memory", {"query": marker})["matches"]
    assert api.count == memory_calls


def test_authorizer_blocks_reads_writes_and_control(daily):
    with daily.hub.db(True) as db, daily_maintenance.daily_worker_authorizer(db):
        for t in ("memories", "history", "confirmations", "services"):
            with pytest.raises(sqlite3.DatabaseError):
                db.execute(f"SELECT * FROM {t}")
        for q in (
            "DELETE FROM daily_folds",
            "DELETE FROM grants",
            "DELETE FROM checkpoint",
            "DELETE FROM daily_projects",
            "DELETE FROM daily_messages",
            "PRAGMA writable_schema=ON",
            "DROP TABLE services",
            "COMMIT",
        ):
            with pytest.raises(sqlite3.DatabaseError):
                db.execute(q)
