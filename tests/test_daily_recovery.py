import pytest
from daily_fixture import daily_domain  # noqa: F401
from test_web_console import extract

from personal_open_platform.hub import (
    daily_maintenance,
    daily_model,
    daily_schema,
    vault,
)


def preview(x, cid):
    page = x.post("delete_preview", conversation=cid, status=200)
    assert "确认删除整段对话" in page.text
    return {
        "conversation": cid,
        "expires": extract(page, "expires"),
        "proof": extract(page, "proof"),
    }


def test_restore_stale_preview_and_retire(daily):
    x = daily
    x.post("model_enable")
    req = x.request()
    saved = x.call("submit", **req)
    cid = saved["conversation_id"]
    assert x.run() == 1
    assert x.call("context", conversation_id=cid)["messages"][0]["body"] is None
    change = preview(x, cid)
    page = x.browser.http.get("/console/daily-project?view=folds")
    assert "你好" in page.text
    fields = {"fold_id": extract(page, "fold_id"), "fold_revision": "1"}
    for _ in range(2):
        x.post("restore_fold", status=200, **fields)
    assert x.call("context", conversation_id=cid)["messages"][0]["body"] == "你好"
    assert x.run() == 0
    x.post("delete_confirm", status=409, **change)
    x.post("delete_confirm", status=200, **preview(x, cid))
    assert x.call("submit", **req)["error"] == "event_retired"
    assert (
        x.call(
            "receipt", **{k: v for k, v in req.items() if k.startswith("submission_")}
        )["status"]
        == "retired"
    )
    assert x.call("search")["matches"] == []
    with x.hub.db() as db:
        assert db.execute("SELECT job FROM daily_attempts").fetchone()[0] is None
        assert not db.execute("SELECT * FROM daily_jobs").fetchone()
        copy = vault.clone(db)
        assert copy.execute("SELECT count(*) FROM daily_tombstones").fetchone()[0] == 4
        copy.close()


@pytest.mark.parametrize("expire", [False, True])
def test_delete_during_send_only_settles(daily, monkeypatch, expire):
    x = daily
    x.post("model_enable")
    saved = x.call("submit", **x.request())

    async def send(*args):
        if expire:
            monkeypatch.setattr(daily_maintenance, "now", lambda: saved["expires_at"])
            daily_maintenance.expire(x.hub.storage)
        else:
            x.post("delete_confirm", status=200, **preview(x, saved["conversation_id"]))
        with x.hub.db() as db:
            assert tuple(
                db.execute("SELECT state,snapshot FROM daily_jobs").fetchone()
            ) == ("unknown", None)
            daily_schema.check_integrity(db)
            vault.clone(db).close()
        return daily_model.Result("completed", 21, ((0, "greeting"),))

    x.stub.send = send
    assert x.run() == 1
    with x.hub.db() as db:
        assert tuple(
            db.execute("SELECT state,snapshot FROM daily_jobs").fetchone()
        ) == ("discarded", None)
        assert db.execute("SELECT cost FROM daily_attempts").fetchone()[0] == 21
        for table in (
            "daily_deliveries",
            "daily_folds",
            "daily_job_messages",
            "daily_messages",
            "daily_snapshots",
            "daily_delete_scopes",
        ):
            assert not db.execute(f"SELECT * FROM {table}").fetchone()
    assert not x.run()


def test_seven_day_cutoff_and_immediate_expiry(daily, monkeypatch):
    from personal_open_platform.hub import (
        daily_delivery,
        daily_organizer,
        daily_versions,
    )

    x = daily
    x.post("model_enable")
    saved = x.call("submit", **x.request())
    monkeypatch.setattr(
        daily_organizer, "now", lambda: saved["expires_at"] - daily_schema.WINDOW + 1
    )
    assert not x.run()
    for m in daily_delivery, daily_versions:
        monkeypatch.setattr(m, "now", lambda: saved["expires_at"])
    assert not x.call("search")["matches"]
    assert x.call("read", version_id=saved["versions"][0]["version_id"]).get("error")
