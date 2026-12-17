"""Owner control surface, scheduler leases and financial invariants, offline only."""

import asyncio
import html
import json
import re
import sqlite3

import pytest
from fastapi.testclient import TestClient
from test_continuous import Domain
from test_hub import OWNER

from personal_open_platform.hub import (
    admin,
    cli,
    consolidation,
    deepseek,
    entry,
    memory,
    semantic,
)
from personal_open_platform.hub.store import Fault, Hub

ORIGIN = "http://127.0.0.1:8021"
PASSWORD = "local-test-password"
LIMIT = 1_000_000


class Stub:
    def __init__(self):
        self.count = 0
        self.watched = None
        self.release = None
        self.result = deepseek.Result("ok", 1000)

    def ready(self):
        return True

    async def send(self, prepared):
        self.count += 1
        if self.watched:
            self.watched.set()
            await self.release.wait()
        return self.result


class Case:
    def __init__(self, hub):
        self.hub = hub
        self.t = 1797321600
        self.api = Stub()
        self.w = hub.organizer = self.worker()
        self.m = memory.manage(
            hub,
            OWNER,
            operation="save",
            collection="个人",
            topic="汇报顺序",
            value="先报结论",
        )

    def worker(self):
        return semantic.Organizer(
            self.hub, OWNER, "test-account", self.api, lambda: self.t
        )

    def draft(self):
        batch = consolidation.stage(
            self.hub, OWNER, "小结｜先列重点", lines=True, source="模拟"
        )
        with self.hub.db() as db:
            d = consolidation.materials(db, OWNER, batch)[0]
        return {"batch": batch, "ids": ["d:" + d["id"]]}

    def approve(self, cap=LIMIT, monthly=LIMIT, **opts):
        p = self.w.preview(
            cap=cap, monthly=monthly, **(opts or {"collections": ["个人"]})
        )
        return self.w.approve(p["payload"], p["proof"])

    def row(self, table="model_tasks"):
        with self.hub.db() as db:
            return dict(
                db.execute(
                    f"SELECT * FROM {table} ORDER BY rowid DESC LIMIT 1"
                ).fetchone()
            )


@pytest.fixture
def example(tmp_path):
    return Case(Hub(tmp_path))


def check_redirect(response, notice):
    (submitted,) = response.history
    assert submitted.status_code == 303
    assert submitted.headers["location"] == "/?tab=organize"
    assert response.request.method == "GET" and notice in response.text


def organizer_form(client):
    def post(op, **data):
        return client.post(
            "/",
            headers={"Origin": ORIGIN},
            data={"op": op, "tab": "organize", **data},
        )

    return post


def hidden(text, key):
    return html.unescape(re.search(f'name="{key}" value="([^"]+)"', text)[1])


def test_signed_scope_and_status_are_owner_only(example):
    e = example
    with TestClient(admin.create_admin(e.hub, OWNER, PASSWORD), base_url=ORIGIN) as c:
        post = organizer_form(c)
        assert post("ai_preview").status_code == 401
        post("login", login=PASSWORD)
        assert "尚未授权" in c.get("/?tab=organize").text
        r = post("ai_preview", collections="个人", cap="0.1", monthly="1")
        assert not r.history and r.status_code == 200
        assert "每七天持续整理" in r.text
        proof = hidden(r.text, "proof")
        selected = hidden(r.text, "selection")
        assert "先报结论" not in selected
        assert (
            "confirmation_required"
            in post("ai_confirm", proof=proof, selection=selected).text
        )

        def confirm(payload):
            return post("ai_confirm", proof=proof, selection=payload, confirmed="yes")

        assert (
            "preview_required"
            in confirm(json.dumps({**json.loads(selected), "cap": LIMIT})).text
        )
        check_redirect(confirm(selected), "已确认授权")
        assert "已确认授权" not in c.get("/?tab=organize").text
        assert "preview_required" in confirm(selected).text
        for _ in range(2):
            assert "持续整理" in c.get("/?tab=organize").text
        assert e.api.count == 0
        e.t += semantic.WEEK
        asyncio.run(e.w.step())
        assert "1 项比较未提出建议" in c.get("/?tab=organize").text
        check_redirect(post("ai_stop", scope=e.row("model_scopes")["id"]), "已停用")
        assert e.api.count == 1
    with TestClient(
        admin.create_admin(e.hub, OWNER, PASSWORD, personal_service="kb"),
        base_url=ORIGIN,
    ) as c:
        post = organizer_form(c)
        post("login", login=PASSWORD)
        assert c.get("/?tab=organize").status_code == 404
        assert (
            c.post(
                "/",
                headers={"Origin": ORIGIN},
                data={"op": "ai_preview", "tab": "hosts"},
            ).status_code
            == 403
        )


@pytest.mark.parametrize("weekly", [False, True])
def test_retry_in_new_scope_requires_preview_and_explicit_confirmation(example, weekly):
    e = example
    opts = {"collections": ["个人"]} if weekly else e.draft()
    e.approve(**opts)
    if weekly:
        e.t += semantic.WEEK
    e.api.result = deepseek.Result("invalid_output", 1000)
    assert asyncio.run(e.w.step())
    with TestClient(admin.create_admin(e.hub, OWNER, PASSWORD), base_url=ORIGIN) as c:
        post = organizer_form(c)
        post("login", login=PASSWORD)
        form = {"cap": "1", "monthly": "1", **opts}
        default = post("ai_preview", **form)
        assert 'name="retry_unreviewed" value="yes">' in default.text
        assert "1 项比较已有请求" in default.text and "预计 0 次请求" in default.text
        retry = post("ai_preview", retry_unreviewed="yes", **form)
        assert not retry.history and "1 项重试比较" in retry.text
        assert "可能再次收费" in retry.text and "预计 1 次请求" in retry.text
        selection = hidden(retry.text, "selection")
        assert (
            "preview_required"
            in post(
                "ai_confirm",
                selection=selection,
                proof=hidden(default.text, "proof"),
                confirmed="yes",
            ).text
        )
        assert e.api.count == 1
        check_redirect(
            post(
                "ai_confirm",
                selection=selection,
                proof=hidden(retry.text, "proof"),
                confirmed="yes",
            ),
            "已确认授权",
        )
        if weekly:
            e.t += semantic.WEEK
        e.api.result = deepseek.Result("ok", 1000)
        assert asyncio.run(e.w.step()) and e.api.count == 2
        assert (
            "预计 0 次请求" in post("ai_preview", retry_unreviewed="yes", **form).text
        )


def test_billing_and_retry_refresh_only_read_progress(example):
    e = example
    draft = e.draft()
    e.approve(**draft)
    tid, _, _ = e.w._claim()
    e.w._finish(tid, deepseek.Result("service_error", None))
    with TestClient(admin.create_admin(e.hub, OWNER, PASSWORD), base_url=ORIGIN) as c:
        post = organizer_form(c)
        post("login", login=PASSWORD)
        before = post(
            "ai_preview", cap="1", monthly="1", retry_unreviewed="yes", **draft
        )
        assert "1 项比较已有请求" in before.text and "预计 0 次请求" in before.text
        check_redirect(
            post("ai_settle", task=tid, verified="yes", cost="0.001"),
            "费用已结清",
        )
        assert e.row()["cost"] == 1000
        response = post("ai_continue", run=e.row()["run"], retry=tid, confirmed="yes")
        check_redirect(response, "已核对本批剩余额度")
        for _ in range(2):
            assert "已核对本批剩余额度" not in c.get(response.url).text
        assert e.api.count == 0
        with e.hub.db() as db:
            assert (
                db.execute(
                    "SELECT count(*) FROM model_tasks WHERE state='pending'"
                ).fetchone()[0]
                == 1
            )
        assert asyncio.run(e.w.step())
        assert c.get(response.url).status_code == 200
        assert not asyncio.run(e.w.step()) and e.api.count == 1


def test_preview_invalidated_by_version_or_exposure_change(example):
    e = example
    p = e.w.preview(collections=["个人"], cap=LIMIT, monthly=LIMIT)
    hid, _ = e.hub.connect(OWNER, "another")
    e.hub.grant(OWNER, hid, "collection", "个人", ["read"])
    with pytest.raises(Fault, match="changed_material"):
        e.w.approve(p["payload"], p["proof"])
    p = e.w.preview(collections=["个人"], cap=LIMIT, monthly=LIMIT)
    memory.manage(
        e.hub, OWNER, operation="save", mid=e.m["id"], version=1, value="先写风险"
    )
    with pytest.raises(Fault, match="changed_material"):
        e.w.approve(p["payload"], p["proof"])
    assert e.api.count == 0


def test_lifespan_catchup_once_without_host_or_console(example):
    e = example
    e.approve()
    e.t += 21 * 86400

    async def run():
        app = entry.create_entry(e.hub, read_only=True)
        async with app.router.lifespan_context(app):
            assert e.w._loop is None
        app = entry.create_entry(
            e.hub,
            issuer="https://issuer.invalid",
            jwks="https://issuer.invalid/jwks",
            origin="https://test.invalid",
            complete=True,
        )
        e.api.watched, e.api.release = asyncio.Event(), asyncio.Event()
        async with app.router.lifespan_context(app):
            await asyncio.wait_for(e.api.watched.wait(), 3)
            # A delayed response does not keep a SQLite writer or event loop busy.
            with e.hub.db(True) as db:
                assert db.execute("SELECT count(*) FROM model_runs").fetchone()[0] == 1
            assert not await e.worker().step()
            e.api.release.set()
            async with asyncio.timeout(3):
                while e.row()["state"] != "ok":
                    await asyncio.sleep(0.01)
        assert e.row("model_scopes")["due"] == e.t + semantic.WEEK
        assert not await e.worker().step()
        assert e.api.count == 1

    asyncio.run(run())


def test_concurrent_claim_and_changed_draft(example):
    e = example
    opts = e.draft()
    e.approve(**opts)

    async def run():
        await asyncio.gather(e.w.step(), e.worker().step(), e.worker().step())

    asyncio.run(run())
    assert e.api.count == 1 and e.row()["state"] == "ok"
    opts = e.draft()
    e.approve(**opts)
    e.w._enqueue(e.t)
    with e.hub.db() as db:
        row = consolidation.materials(db, OWNER, opts["batch"])[0]
    consolidation.edit(
        e.hub, OWNER, opts["batch"], row["id"], row["revision"], value="先报结论"
    )
    asyncio.run(e.w.step())
    assert e.api.count == 1


def test_charge_unknown_blocks_both_and_closes_exactly_once(example):
    e = example
    e.approve()
    e.approve(**e.draft())
    job = e.w._claim()
    tid, prepared, deadline = job
    assert e.row()["reserved"] == prepared.reserve
    other = e.worker()
    e.t = deadline - 1
    assert other._claim() is None and e.row()["state"] == "sending"
    e.t += semantic.WEEK
    assert other._claim() is None and e.row()["state"] == "unknown"
    with pytest.raises(Fault):
        semantic.settle(e.hub, "different", tid, 0)
    semantic.settle(e.hub, OWNER, tid, 101)
    semantic.settle(e.hub, OWNER, tid, 101)
    with pytest.raises(Fault):
        semantic.settle(e.hub, OWNER, tid, 102)
    e.w._finish(tid, deepseek.Result("ok", 103))
    assert e.row()["problem"] == "billing_mismatch" and e.row()["cost"] == 101
    assert other._claim() is None and e.api.count == 0
    semantic.settle(e.hub, OWNER, tid, 103)
    assert e.api.count == 0
    asyncio.run(other.step())
    assert e.api.count == 1
    with e.hub.db() as db:
        assert semantic._spent(db, OWNER, semantic._month(e.t)) == 1103


def test_shared_budget_and_low_cap_never_send(example):
    e = example
    opts = e.draft()
    p = e.w.preview(collections=["个人"], cap=LIMIT, monthly=LIMIT)
    cap = p["reserve"]
    e.approve(cap=cap, monthly=cap)
    e.approve(cap=cap, monthly=cap, **opts)
    asyncio.run(e.w.step())
    assert e.api.count == 1
    e.t += semantic.WEEK
    asyncio.run(e.w.step())
    assert e.api.count == 1 and e.row("model_runs")["state"] == "budget"
    e.approve(cap=1)
    e.t += semantic.WEEK
    asyncio.run(e.w.step())
    assert e.api.count == 1


@pytest.mark.parametrize("continuous", [True, False])
def test_backup_never_replays_authorization_or_preview(tmp_path, continuous):
    hub = Domain(tmp_path).hub if continuous else Hub(tmp_path / "local")
    e = Case(hub)
    draft = e.draft()
    e.approve(**draft)
    e.approve()
    with hub.db() as db:
        stamp = memory.details(db, e.m["id"])
    job = e.w._claim()
    assert job
    dest = tmp_path / "snapshot"
    dest.mkdir()
    cli.backup(hub.path.parent, dest / "hub.sqlite3")
    with sqlite3.connect(dest / "hub.sqlite3") as db:
        assert db.execute("SELECT DISTINCT state FROM model_scopes").fetchall() == [
            ("restored",)
        ]
        assert db.execute("SELECT state,refs,pairs FROM model_tasks").fetchone() == (
            "unknown",
            None,
            None,
        )
    assert e.row()["state"] == "sending"
    copy = Hub(dest)
    worker = semantic.Organizer(
        copy, OWNER, "test-account", e.api, lambda: e.t + semantic.WEEK
    )
    assert not asyncio.run(worker.step()) and e.api.count == 0
    with copy.db() as db:
        assert memory.details(db, e.m["id"]) == stamp


def test_deleting_last_pending_input_closes_one_off(example):
    e = example
    opts = e.draft()
    e.approve(batch=opts["batch"], ids=opts["ids"] + ["m:" + e.m["id"]])
    assert e.w._enqueue(e.t)
    memory.manage(e.hub, OWNER, operation="delete", mid=e.m["id"], version=1)
    assert e.row()["state"] == "cancelled"
    assert e.row("model_runs")["state"] == "partial"
    assert e.row("model_scopes")["state"] == "done"
    assert not asyncio.run(e.w.step()) and e.api.count == 0


def test_preview_and_backup_release_only_unsent_units(example, tmp_path):
    e = example
    opts = e.draft()
    e.approve(**opts)
    assert e.w._enqueue(e.t)
    quote = e.w.preview(cap=LIMIT, monthly=LIMIT, **opts)
    assert quote["requests"] == quote["covered"] == 1
    dest = tmp_path / "snapshot"
    dest.mkdir()
    cli.backup(e.hub.path.parent, dest / "hub.sqlite3")
    copied = Hub(dest)
    worker = semantic.Organizer(copied, OWNER, "test-account", e.api, lambda: e.t)
    assert not asyncio.run(worker.step())
    p = worker.preview(cap=LIMIT, monthly=LIMIT, **opts)
    assert p["requests"] == 1
    worker.approve(p["payload"], p["proof"])
    assert asyncio.run(worker.step())
    assert e.row()["state"] == "pending" and e.api.count == 1


def test_quote_expires_on_claim_and_receipt_while_scope_stays_active(example):
    e = example
    draft = e.draft()
    e.approve(**draft)
    e.w._enqueue(e.t)

    def quote():
        return e.w.preview(collections=["个人"], cap=LIMIT, monthly=LIMIT)

    def reject(old):
        with pytest.raises(Fault, match="preview_required"):
            e.w.approve(old["payload"], old["proof"])

    before = quote()
    tid, _, _ = e.w._claim()
    reject(before)
    sending = quote()
    e.w._finish(tid, deepseek.Result("invalid_output", 100))
    reject(sending)
    settled = quote()
    e.w.approve(settled["payload"], settled["proof"])
    assert e.api.count == 0
