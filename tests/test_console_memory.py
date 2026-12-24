"""Exercise the actual signed-in UI routes without any external model or login."""

import asyncio

import pytest
import test_web_console as web
from test_continuous import rpc
from test_memory_multi_integration import agent
from test_organizer import Case

from personal_open_platform.hub import memory, semantic, weekly
from personal_open_platform.hub.release_info import PRODUCT_VERSION
from personal_open_platform.hub.store import Fault, now

domain = web.domain


def post(u, op, **data):
    return u.post(op, tab="memory", **data)


def page(u):
    response = u.http.get("/console/memory")
    assert response.status_code == 200, response.text[:300]
    return response


def test_account_history_permissions_and_restore(domain):
    d = domain
    u = web.Browser(d).login("sample", d.admin.invite())
    assert (
        post(
            u, "mem_add", topic="合成主题", value="先确认例外", owner=d.admin.owner
        ).status_code
        == 303
    )
    with d.hub.db() as db:
        (mid,) = db.execute(
            "SELECT id FROM memories WHERE owner=?", (u.owner,)
        ).fetchone()
    assert (
        post(
            u, "mr_details", mid=mid, version=1, revision=0, aliases="主题别称"
        ).status_code
        == 303
    )
    assert 'data-alias="主题别称"' in page(u).text
    assert "合成主题" not in page(d.admin).text
    assert (
        post(d.admin, "mem_delete", mid=mid, version=1, confirm="yes").status_code
        == 403
    )
    assert post(u, "correct", target=mid, version=1, value="第二版").status_code == 303
    assert "第二版" in page(u).text and "先确认例外" in page(u).text
    params = {"mid": mid, "version": "2", "restore": "1"}
    assert post(u, "mem_restore", **params).status_code == 409
    assert post(u, "mem_restore", **params, confirm="yes").status_code == 303
    assert post(u, "mem_restore", **params, confirm="yes").status_code == 409
    with d.hub.db() as db:
        assert tuple(
            db.execute(
                "SELECT version,value FROM memories WHERE id=?", (mid,)
            ).fetchone()
        ) == (3, "先确认例外")
    assert post(u, "mem_delete", mid=mid, version=3, confirm="yes").status_code == 409
    stamp = web.extract(page(u), "preview")
    assert (
        post(
            u, "mem_delete", mid=mid, version=3, confirm="yes", preview=stamp
        ).status_code
        == 303
    )
    assert "先确认例外" not in page(u).text
    with d.hub.db() as db:
        assert (
            db.execute(
                "SELECT COUNT(*) FROM history WHERE memory=?", (mid,)
            ).fetchone()[0]
            == 0
        )


def test_rules_weekly_and_deferred_decision(domain):
    d = domain
    u, hid, key = agent(d, auto=True)
    mid = rpc(d.http, key, "save_memory", {"topic": "周报", "value": "列风险"})["id"]
    with d.hub.db() as db:
        host = d.hub.requesting_host(db, hid, u.owner)
    post(u, "correct", target=mid, version=1, value="列进度")
    with pytest.raises(Fault, match="version_conflict"):
        memory.save(
            d.hub, host, "个人", topic="周报", value="列案例", memory_id=mid, version=1
        )
    overview = u.http.get("/console").text
    assert "1 项待核对" in overview and "列案例" not in overview
    assert "列案例" in page(u).text and "列案例" not in page(d.admin).text
    assert post(u, "mem_rule", groups="个人", plan="", confirm="yes").status_code == 303
    with d.hub.db() as db:
        (q,) = memory.review(db, u.owner)["pending"]
        due = db.execute(
            "SELECT due FROM rule_reviews WHERE owner=?", (u.owner,)
        ).fetchone()[0]
        assert abs(due - now() - semantic.WEEK) < 10
    assert weekly.check_due(d.hub, due - 1) == 0
    assert weekly.check_due(d.hub, due) == 1
    assert "当时有 1 项待复核" in page(u).text
    choice = {"mid": mid, "revision": q["revision"], "choice": "defer"}
    assert post(u, "mr_resolve", **choice).status_code == 303
    assert "记忆有分歧" not in u.http.get("/console").text
    assert weekly.check_due(d.hub, due + 4 * semantic.WEEK) == 1
    assert weekly.check_due(d.hub, due + 4 * semantic.WEEK) == 0
    assert "当时有 0 项待复核" in page(u).text
    assert post(u, "correct", target=mid, version=2, value="列重点").status_code == 303
    assert post(u, "mr_resolve", **choice).status_code == 409
    assert d.admin.post("disable", target=u.owner, confirm="1").status_code == 303
    assert d.admin.post("enable", target=u.owner, confirm="1").status_code == 303
    with d.hub.db() as db:
        assert weekly.generation(db, u.owner) is None


def test_model_quote_is_one_time_account_and_browser_bound(domain):
    d, u = domain, domain.admin
    case = Case(d.hub)
    other = web.Browser(d).login("member", u.invite())
    assert "让 DeepSeek" not in page(other).text
    args = {"collections": "个人", "monthly": "0.05"}
    assert post(other, "ai_preview", **args).status_code == 409
    assert post(u, "ai_preview", csrf=other.csrf, **args).status_code == 403

    def quote():
        response = post(u, "ai_preview", **args)
        assert response.status_code == 200, response.text[:400]
        assert "尚未授权" in response.text and "先报结论" in response.text
        assert 'name="selection"' not in response.text
        return web.extract(response, "key")

    def confirm(browser, key):
        return post(browser, "ai_confirm", confirmed="yes", key=key)

    same = quote()
    assert confirm(other, same).status_code == 400
    assert confirm(web.Browser(d).login(web.SUB), same).status_code == 400
    key = quote()
    assert post(u, "mem_rule", groups="个人", plan="", confirm="yes").status_code == 303
    assert confirm(u, key).status_code == 409
    old = web.extract(page(u), "plan")
    case.t += 75
    key = quote()
    assert confirm(other, key).status_code == 400
    assert confirm(u, key).status_code == 303
    assert confirm(u, key).status_code >= 400
    sid = web.extract(page(u), "plan")
    assert sid != old and case.row("model_scopes")["due"] == case.t - 75 + semantic.WEEK
    assert post(u, "mem_stop", plan=old, confirm="yes").status_code == 409
    assert post(u, "ai_preview", collections="个人", monthly="0.2").status_code == 409
    assert (
        post(u, "ai_monthly", old="50000", monthly="0.2", confirm="yes").status_code
        == 303
    )
    assert (
        post(u, "ai_monthly", old="50000", monthly="0.9", confirm="yes").status_code
        == 409
    )
    assert case.api.count == 0
    case.t += semantic.WEEK
    assert asyncio.run(case.w.step())
    assert case.api.count == 1
    assert "整理进度与费用" in page(u).text
    assert "整理进度与费用" not in page(other).text
    assert post(u, "mem_stop", plan=sid, confirm="yes").status_code == 303
    assert "持续整理 · 未开启" in page(u).text


def test_approved_import_survives_console_handoff_without_rebilling(domain, tmp_path):
    from test_admin_retirement import client, login
    from test_console_transfer import multipart, reviewed, view
    from test_semantic_flow import Flow

    from personal_open_platform.hub import consolidation

    d, u = domain, domain.admin
    api = Flow(tmp_path / "offline")
    api.hub = d.hub
    api.worker = d.hub.organizer = semantic.Organizer(
        d.hub, u.owner, "fixture", api.worker.client, api.clock
    )
    # Populate exactly the old one-off execution path, with no weekly scope.
    bid = consolidation.stage(
        d.hub,
        u.owner,
        "报告排版｜多用图表\n表达｜保持简短",
        source="合成来源",
        lines=True,
    )
    with d.hub.db() as db:
        ids = ["d:" + row["id"] for row in consolidation.materials(db, u.owner, bid)]
    api.approve(batch=bid, ids=ids)
    api.drain()
    assert len(api.calls) == 1 and len(api.calls[0]["groups"]) == 3
    old = client(d.hub, restricted=False)
    login(old)
    new = client(d.hub, restricted=True)
    new.cookies.update(old.cookies)
    assert new.get("/?tab=transfer").status_code == 410
    assert new.post("/", data={"op": "import", "batch": bid}).status_code == 401
    assert "持续整理 · 未开启" in page(u).text
    assert "报告排版" in post(u, "tr_open", batch=bid).text
    groups = view(u)["groups"]
    assert len(groups) == 2 and all(g["status"] == "ready" for g in groups)
    assert (
        post(u, "tr_discard", batch=bid, revision=view(u)["revision"]).status_code
        == 409
    )
    for _ in range(2):
        r = multipart(u, "commit", batch=bid, reviewed=[reviewed(g) for g in groups])
        assert "已处理 2 组" in r.text
    api.drain(weeks=1)
    assert len(api.calls) == 1
    q = post(u, "ai_preview", collections="个人", future="yes")
    assert "预计 0 次请求" in q.text and "本次计划分析" not in q.text
    assert (
        post(u, "ai_confirm", confirmed="yes", key=web.extract(q, "key")).status_code
        == 303
    )
    api.drain(weeks=1)
    assert len(api.calls) == 1
    assert post(u, "mem_add", topic="示例", value="需要示例").status_code == 303
    api.drain(weeks=1)
    assert len(api.calls) == 2 and len(api.calls[-1]["groups"]) == 3
    api.drain(weeks=1)
    assert len(api.calls) == 2
    assert "整理进度与费用" in page(u).text


def test_unknown_charge_requires_owner_settlement_and_separate_retry(domain, tmp_path):
    from test_semantic_flow import Flow

    d, u = domain, domain.admin
    other = web.Browser(d).login("second", u.invite())
    api = Flow(tmp_path / "offline")
    api.hub = d.hub
    api.worker = d.hub.organizer = semantic.Organizer(
        d.hub, u.owner, "fixture", api.worker.client, api.clock
    )
    api.save("语言", "英文", owner=u.owner)
    api.approve(collections=["个人"])
    api.error = "no_usage"
    api.drain(weeks=1)
    (task,) = api.tasks()
    assert task["state"] == "unknown"
    for _ in range(2):
        assert "仅结清费用" in page(u).text
        assert "仅结清费用" not in page(other).text
    assert post(u, "ai_preview", collections="个人").status_code == 409
    assert post(u, "ai_settle", task=task["id"], cost="0.0012").status_code == 409

    def settle(user):
        return post(user, "ai_settle", task=task["id"], verified="yes", cost="0.0012")

    assert settle(other).status_code == 409
    assert settle(u).status_code == settle(u).status_code == 303
    assert len(api.calls) == 1 and api.tasks()[0]["cost"] == 1200
    assert (
        post(
            u, "ai_continue", confirmed="yes", run=task["run"], retry=task["id"]
        ).status_code
        == 409
    )
    normal = post(u, "ai_preview", collections="个人")
    assert "预计 0 次请求" in normal.text
    explicit = post(u, "ai_preview", collections="个人", retry_unreviewed="yes")
    assert "重试可能重复计费" in explicit.text and "预计 1 次请求" in explicit.text
    assert len(api.calls) == 1


def test_stopped_entry_text_requires_deliberate_archive_access(domain):
    d, u = domain, domain.admin
    also = web.Browser(d).login("second", u.invite())
    for t, v in (("汇报顺序", "突出重点"), ("写作顺序", "开篇提要")):
        assert post(u, "mem_add", topic=t, value=v).status_code == 303
    with d.hub.db() as db:
        mid, other = [
            r[0] for r in db.execute("SELECT id FROM memories ORDER BY rowid")
        ]
    merged = post(u, "mr_merge_preview", mid=mid, other=other)
    assert "确认合并" in merged.text
    with d.hub.db() as db:
        revision = memory.merge_revision(db, u.owner, mid, other)
    assert (
        post(u, "mr_merge", mid=mid, other=other, revision=revision).status_code == 303
    )
    assert "开篇提要" not in page(u).text
    assert "开篇提要" in post(u, "mem_archive").text
    assert "开篇提要" not in post(also, "mem_archive").text


def test_protection_and_changed_details_invalidate_confirmation(domain):
    import re

    u = web.Browser(domain).login("sample", domain.admin.invite())
    assert post(u, "mem_add", topic="合成主题", value="示例内容").status_code == 303
    info = u.http.get("/console/protection")
    assert info.status_code == 200
    assert f"<h2>OpenAlong {PRODUCT_VERSION}</h2>" in info.text
    assert "本地插件分发版本" not in info.text
    assert "请在各客户端核对实际生效情况" in info.text
    assert "已获授权的服务端可以解密" in info.text
    assert "尚未核实" in info.text and "示例内容" not in info.text
    with domain.hub.db() as db:
        (mid,) = db.execute(
            "SELECT id FROM memories WHERE owner=?", (u.owner,)
        ).fetchone()
    old = page(u)
    stamp = web.extract(old, "preview")
    selected = re.search(mid + r"\.1\.[a-f0-9]{64}", old.text)[0]
    assert (
        post(
            u, "mr_details", mid=mid, version=1, revision=0, aliases="新别名"
        ).status_code
        == 303
    )
    assert (
        post(
            u, "mem_delete", mid=mid, version=1, confirm="yes", preview=stamp
        ).status_code
        == 409
    )
    assert post(u, "tr_export", mid=selected).status_code == 409
    assert "新别名" in page(u).text
