"""User Console migration with synthetic accounts, copies and local model stub."""

import json
import re

import pytest
import test_web_console as web
from test_consolidation import original
from test_continuous import rpc
from test_semantic_flow import FIRST, LAST, Flow, assert_alias

from personal_open_platform.hub import console_transfer, memory, semantic
from personal_open_platform.hub import consolidation as c

domain = web.domain
UPLOAD = "/actions/transfer"


def post(u, op, **fields):
    return u.post("tr_" + op, tab="memory", **fields)


def multipart(u, op, **fields):
    form = {"csrf": u.csrf, "op": "tr_" + op, "tab": "memory", **fields}
    return u.http.post(
        UPLOAD,
        headers=web.HEAD,
        files=[
            (name, (None, value))
            for name, items in form.items()
            for value in (items if isinstance(items, list) else [items])
        ],
    )


def upload(u, data, **fields):
    return u.http.post(
        UPLOAD,
        files={"file": ("test.json", data, "application/json")},
        headers=web.HEAD,
        data={"csrf": u.csrf, "tab": "memory", "op": "tr_stage", **fields},
    )


def reviewed(group):
    return group["id"] + "." + group["revision"]


def batch(u):
    return c.batches(u.d.hub, u.owner)[0]["id"]


def view(u):
    return c.preview(u.d.hub, u.owner, batch(u))


def host(u):
    hid, key = u.key("电脑")
    u.change(hid, tools=["recall_memory"])
    u.change(hid, kind="collection", target="个人", rights=["read"])
    return key


def read(d, key, topic):
    return rpc(d.http, key, "recall_memory", {"query": topic})["matches"]


@pytest.mark.parametrize("reverse", [False, True])
def test_private_preview_and_partial_confirmation(domain, reverse):
    d, u = domain, domain.admin
    key = host(u)
    rows = [
        original("结论", "2026-01-05"),
        original("风险", "2026-01-07"),
        {"topic": "周报开头", "scene": "培训讲义", "value": "案例"},
        {"topic": "旅行", "value": "留白"},
        {"topic": "版式", "value": "单栏"},
    ]
    if reverse:
        rows.reverse()
    r = upload(u, json.dumps(rows), source="电脑")
    assert r.status_code == 200, r.text[:900]
    assert "DeepSeek Flash 补充核对" not in r.text
    bid = batch(u)
    page = multipart(
        u,
        "stage",
        batch=bid,
        source="手机",
        format="lines",
        bundle="旅行｜留白\n版式｜双栏",
    )
    assert "3 组可新增，0 组已在使用，1 组需要你决定" in page.text
    assert "电脑 · 读取" in page.text
    proofs = re.findall(r'name="reviewed" value="([^"]+)"', page.text)[:3]
    assert len(proofs) == 3 and not read(d, key, "旅行")
    with d.hub.db() as db:
        assert console_transfer.pending(db, u.owner) == 1
        assert not db.execute("SELECT 1 FROM memories").fetchone()
    assert "单栏" not in u.http.get("/console").text
    for _ in range(2):
        saved = multipart(u, "commit", batch=bid, reviewed=proofs)
        assert "已处理 3 组" in saved.text
    with d.hub.db() as db:
        assert db.execute("SELECT count(*) FROM history").fetchone()[0] == 3
        assert memory.find(db, u.owner, "个人", "周报开头")["value"] == "风险"
        assert (
            memory.find(db, u.owner, "个人", "周报开头", scene="培训讲义")["value"]
            == "案例"
        )
    assert not read(d, key, "旅行")
    conflict = view(u)["groups"][0]
    post(u, "commit", batch=bid, reviewed=reviewed(conflict), choice="defer")
    with d.hub.db() as db:
        assert console_transfer.pending(db, u.owner) == 0
    resumed = post(u, "open", batch=bid)
    assert "已暂缓" in resumed.text
    g = view(u)["groups"][0]
    chosen = next(x for x in g["candidates"] if x["value"] == "双栏")
    confirmed = post(
        u, "commit", batch=bid, reviewed=reviewed(g), choice=chosen["id"], share="yes"
    )
    assert (
        "已处理 4 组" in confirmed.text and read(d, key, "版式")[0]["value"] == "双栏"
    )


def test_portable_copy_is_bound_to_selection_and_current_user(domain):
    d, u = domain, domain.admin
    member = web.Browser(d).login("reader", u.invite())
    key = host(member)
    original_item = dict(
        original("案例", "2026-01-05"), scene="讲义", aliases=["讲义开头"]
    )
    page = upload(
        u,
        json.dumps([original_item, {"topic": "未选", "value": "不应出现"}]),
        source="含私有设备标识",
    )
    assert page.status_code == 200
    bid = batch(u)
    saved = post(
        u, "commit", batch=bid, reviewed=[reviewed(g) for g in view(u)["groups"]]
    )
    g = next(x for x in view(u)["results"] if x["value"] == "案例")
    mid = g["id"]
    selected = re.search(mid + r"\.1\.[a-f0-9]{64}", saved.text)[0]
    assert selected in saved.text
    exported = multipart(u, "export", mid=selected)
    assert exported.status_code == 200
    assert exported.headers["cache-control"] == "no-store"
    assert "attachment" in exported.headers["content-disposition"]
    assert all(
        v not in exported.text
        for v in [u.owner, mid, "未选", "含私有设备标识", "rights", "authorization"]
    )
    data = exported.json()
    assert data["format"] == "pop.memory/2"
    (entry,) = data["entries"]
    assert entry["scene"] == "讲义" and entry["aliases"] == ["讲义开头"]
    assert (
        entry["source"] == "OpenAlong 迁入副本"
        and entry["expressed_at"] == "2026-01-05"
    )
    assert post(member, "export", mid=selected).status_code == 400
    assert post(member, "open", batch=bid).status_code == 404
    assert (
        post(member, "discard", confirm="yes", batch=bid, revision="2").status_code
        == 404
    )
    assert post(u, "export", mid=mid + ".2").status_code == 409
    assert upload(u, exported.content).status_code == 200
    assert view(u)["groups"][0]["status"] == "duplicate"
    restored = upload(member, exported.content)
    assert "需单独重建" in restored.text
    (group,) = view(member)["groups"]
    args = {
        "batch": batch(member),
        "reviewed": reviewed(group),
        "choice": group["candidates"][0]["id"],
    }
    assert "需单独确认" in post(member, "commit", **args).text
    assert "已保存" in post(member, "commit", rebuild="yes", **args).text
    assert not read(d, key, "讲义开头")
    with d.hub.db() as db:
        m = memory.find(db, member.owner, "个人", "周报开头", scene="讲义")
        assert m["id"] != mid and m["value"] == "案例"


def test_upload_limits_owner_session_and_draft_editing(domain):
    u = domain.admin
    assert upload(u, b"[]", csrf="wrong").status_code == 403
    assert upload(u, b"[]", op="logout").status_code == 403
    assert upload(u, b"[", bundle="[]").status_code == 400
    assert upload(u, b"[\xff]").status_code == 400
    assert upload(u, b"x" * 1_048_577).status_code == 400
    assert upload(u, json.dumps([{}] * 501)).status_code == 400
    assert not c.batches(domain.hub, u.owner)
    assert post(u, "stage", format="missing", source="旧电脑").status_code == 200
    bid = batch(u)
    page = upload(
        u,
        b" " * 70_000 + b'[{"topic":"<script>","value":"test"}]',
        source="摘录",
        batch=bid,
    )
    assert (
        page.status_code == 200
        and "数量未知" in page.text
        and "&lt;script&gt;" in page.text
    )
    item = view(u)["groups"][0]["candidates"][0]
    args = {"batch": bid, "item": item["id"], "revision": str(item["revision"])}
    assert post(u, "edit", action="split", topic="新主题", **args).status_code == 200
    assert post(u, "edit", action="exclude", **args).status_code == 409
    draft = view(u)
    assert draft["sources"][1]["parts"] == 2
    assert (
        post(
            u, "discard", confirm="yes", batch=bid, revision=str(draft["revision"])
        ).status_code
        == 200
    )
    assert not c.batches(domain.hub, u.owner)


@pytest.mark.parametrize("only", [False, True])
def test_model_scope_expands_by_audience_only_and_requires_confirmation(
    domain, tmp_path, only
):
    d, u = domain, domain.admin
    member = web.Browser(d).login("reader", u.invite())
    api = Flow(tmp_path / "model")
    api.worker = d.hub.organizer = semantic.Organizer(
        d.hub, u.owner, "fixture", api.worker.client, api.clock
    )
    rows = [FIRST, *[(f"汇报开头{i}", f"先列风险{i}") for i in range(1, 10)]]
    for topic, value in rows:
        assert (
            u.post("mem_add", tab="memory", topic=topic, value=value).status_code == 303
        )
    assert (
        u.post(
            "mem_add", tab="memory", collection="私人", topic="行程", value="留出半天"
        ).status_code
        == 303
    )
    assert (
        member.post("mem_add", tab="memory", topic="注意", value="他人内容").status_code
        == 303
    )
    page = multipart(
        u,
        "stage",
        source="手机",
        format="lines",
        bundle="｜".join(LAST) + "\n表达｜保持简短",
    )
    assert "旧记忆 10 条" in page.text and "他人内容" not in page.text
    bid = batch(u)
    first = post(u, "quote", batch=bid, monthly="1", drafts_only="yes")
    assert "已选 2 条草稿和 0 条旧记忆" in first.text and "不能判断全库" in first.text
    with d.hub.db() as db:
        excluded = memory.find(db, u.owner, "个人", "汇报开头2")["id"]
    quote = multipart(u, "quote", batch=bid, monthly="1", exclude="m:" + excluded)
    assert quote.status_code == 200 and "已选 2 条草稿和 9 条旧记忆" in quote.text
    scope = quote.text.split('id="analysis-preview">')[1].split("</article>")[0]
    assert "先列风险1" in scope and "先列风险2" not in scope and "留出半天" not in scope
    assert post(member, "quote", batch=bid, monthly="1").status_code == 404
    assert not api.calls
    with d.hub.db() as db:
        assert not db.execute("SELECT 1 FROM model_scopes").fetchone()

    selected = first if only else quote
    key = web.extract(selected, "key")
    assert (
        u.post("ai_confirm", tab="memory", key=key, confirmed="yes").status_code == 303
    )
    assert (
        u.post("ai_confirm", tab="memory", key=key, confirmed="yes").status_code >= 400
    )
    api.drain()
    assert api.calls
    sent = {entry["topic"] for call in api.calls for entry in call["items"]}
    expected = {LAST[0], "表达"}
    if not only:
        expected |= {t for t, v in rows if t != "汇报开头2"}
    assert sent == expected
    with d.hub.db() as db:
        advice = list(semantic._advice(db, u.owner))
        if only:
            assert not advice
        else:
            assert_alias(advice[0])
        assert console_transfer.pending(db, u.owner) == 0
        assert not db.execute("SELECT 1 FROM model_scopes WHERE batch=''").fetchone()
    assert post(u, "open", batch=bid).status_code == 200


def test_withheld_material_stays_private_and_exclusion_preserves_totals(domain):
    d, u = domain, domain.admin
    key = host(u)
    post(u, "stage", format="missing", source="旧副本")
    bid = batch(u)
    page = multipart(
        u,
        "stage",
        batch=bid,
        format="lines",
        source="新副本",
        bundle="住址｜不保存甲\n密码｜不保存乙\n住址｜不保存丙",
    )
    assert "不保存" not in page.text
    missing, private, secret, another = view(u)["rows"]
    assert secret["state"] == "secret_rejected"
    assert (
        post(
            u, "edit", batch=bid, item=missing["id"], revision="1", action="exclude"
        ).status_code
        == 200
    )
    assert view(u)["sources"][0]["counts"] == {"exclude": 1}
    fresh = {
        "batch": bid,
        "item": private["id"],
        "revision": "1",
        "collection": "个人",
        "topic": "住址",
        "value": "合成示例",
    }
    assert post(u, "sensitive", **fresh).status_code == 409
    assert post(u, "sensitive", confirm="yes", **fresh).status_code == 200
    assert not read(d, key, "住址")
    result = view(u)["results"][0]
    preview = u.http.get("/console/memory").text
    selected = re.search(result["id"] + r"\.1\.[a-f0-9]{64}", preview)[0]
    downloaded = post(u, "export", mid=selected)
    (entry,) = downloaded.json()["entries"]
    assert entry["sensitive"] and entry["value"] == "合成示例"
    assert (
        post(
            u, "discard", confirm="yes", batch=bid, revision=str(view(u)["revision"])
        ).status_code
        == 200
    )
    assert (
        post(
            u,
            "sensitive",
            confirm="yes",
            **{**fresh, "item": another["id"], "topic": "收件位置"},
        ).status_code
        == 409
    )
    assert c.batches(d.hub, u.owner)[0]["pending"] == 0


def test_session_is_rechecked_between_independent_group_commits(domain, monkeypatch):
    d, u = domain, domain.admin
    post(u, "stage", source="电脑", format="lines", bundle="旅行｜散步\n会议｜简短")
    bid = batch(u)
    groups = view(u)["groups"]
    apply = c._apply

    def expire_after_first(db, owner, batch, selection):
        result = apply(db, owner, batch, selection)
        db.execute("DELETE FROM browsers")
        return result

    monkeypatch.setattr(c, "_apply", expire_after_first)
    saved = post(u, "commit", batch=bid, reviewed=[reviewed(g) for g in groups])
    assert saved.status_code in (401, 403)
    with d.hub.db() as db:
        assert (
            db.execute(
                "SELECT count(*) FROM memories WHERE owner=?", (u.owner,)
            ).fetchone()[0]
            == 1
        )
    assert upload(u, b"[]").status_code in (401, 403)
    assert c.batches(d.hub, u.owner)[0]["pending"] == 1
