"""Natural lookup on synthetic, independent clients and current delivery versions."""

import json

import pytest
from daily_fixture import daily_domain  # noqa: F401

from personal_open_platform.hub.daily_retrieval import parse, rank
from personal_open_platform.hub.daily_tools import FILE_ITEM


def document(title, filename="", body=""):
    return {"title": title, "filename": filename, "body": body}


@pytest.mark.parametrize(
    "query",
    [
        "找一下我2032年VR总结的最新素材",
        "２０３２ ＶＲ 总结",
        "2032年vr年度复盘",
        "帮我找上次那篇 2032 VR 回顾",
        "给我2032年 VR 的最新稿",
    ],
)
def test_topic_and_year_are_required_even_when_relaxing(query):
    q = parse(query)
    assert q.anchors == ("2032", "vr")
    assert rank(q, document("2032 年，VR 与我"), None)
    assert rank(q, document("别的题目", "2032-VR.txt"), None)
    assert not rank(q, document("2031 VR 总结"), "main")
    assert not rank(q, document("2032 AVR 参考"), "main")
    assert not rank(q, document("12032 VR"), "main")
    assert rank(q, document("AVR", body="2032 VR"), None)[1] == "body"


def test_natural_language_boundaries_and_literal_fallback():
    assert parse("我那篇年度 VR 复盘写到哪了").anchors == ("vr",)
    assert parse("找一下之前的海边露营计划相关素材").anchors == ("海边露营计划",)
    assert rank(parse("去年那次"), document("夜航", body="去年那次"), None)
    assert rank(parse("找上次的岩壁攀登总结"), document("岩壁攀登回顾"), None)
    assert not rank(parse("找一下最新的素材"), document("任意"), None)
    assert not rank(parse("找一下2032年总结"), document("2032课表"), None)
    assert rank(parse("找一下2032年总结"), document("2032冬泳回顾"), None)
    assert rank(parse("上次"), document("上次"), None)
    assert not rank(parse("上次"), document("任意"), None)
    assert rank(parse("夜航"), document("待命名", body="准备夜航"), None)[1] == "body"


def test_readback_and_selection_are_independent_from_authority_to_submit(daily):
    x = daily
    req = x.request(
        title="2032 VR 现场记录", body="辅助内容", delivery_role="reference"
    )
    req["conversation"]["messages"][-1]["parts"][0]["text"] = "推荐取回修订文本。"
    for ix, (name, purpose) in enumerate(
        [
            ("notes.md", "main"),
            ("initial.md", "original"),
            ("notes-checklist.md", "checklist"),
        ]
    ):
        doc = json.loads(FILE_ITEM)
        doc.update(
            slot=f"d{ix}",
            title="2032 年 VR 体验",
            filename=name,
            body=f"文字 {ix}\n",
            delivery_role=purpose,
            linked_message=3,
        )
        req["deliveries"].append(doc)
    _, main, original, checklist = x.call("submit", **req)["versions"]
    x.save(title="2032 VR 总结", body="新到的旧附件", delivery_role="reference")
    x.save(title="不相关", body="列举 2032 VR 总结", delivery_role="main")
    reader = x.connect(rights=["search", "read"])
    query = "2032 VR 总结"
    found = x.call("search", reader, query=query)
    rows = found["matches"]
    assert len(rows) == 6
    assert rows[0]["version_id"] == main["version_id"]
    assert rows[1]["version_id"] == original["version_id"]
    assert found["difference"] == ["文字 0\n", "文字 1\n"]
    assert rows[-1]["matched_in"] == "body"
    assert all("delivery_message_seq" not in i for i in rows)
    assert "推荐取回" not in str(found)
    page = x.call("read", reader, version_id=main["version_id"])
    assert "ticket" not in page and "delivery_message_seq" not in page
    assert (
        page["delivery_url"]
        == x.hub.daily_console_origin
        + "/console/daily-project?view=delivery&version="
        + main["version_id"]
    )
    assert "文字 0" in x.browser.http.get(page["delivery_url"]).text
    matched = x.call("search", x.b, query="NOTES-checklist.md")["matches"][0]
    assert matched["version_id"] == checklist["version_id"]
    assert matched["delivery_message_seq"] == 4 and matched["matched_in"] == "filename"
    assert (
        x.call("read", x.b, version_id=main["version_id"])["delivery_message_seq"] == 4
    )
    assert (
        x.call("context", reader, conversation_id=matched["conversation_id"])["error"]
        == "forbidden"
    )
    meta = x.connect(rights=["search"])
    result = x.call("search", meta, query=query)
    assert "difference" not in result and "文字 0" not in str(result)
    assert "delivery_message_seq" not in str(result) and "delivery_url" not in str(
        result
    )
    assert x.call("read", meta, version_id=main["version_id"])["error"] == "forbidden"


def test_legacy_documents_are_hints_not_declared_roles(daily):
    x = daily
    data = x.request(title="目录", body="资料汇总")
    for ix, name in enumerate(
        ("hiking-preview.md", "hiking-marked.md", "hiking-checklist.md")
    ):
        file = json.loads(FILE_ITEM)
        file.update(slot=f"f{ix}", filename=name, title="秋游路线", linked_message=3)
        data["deliveries"].append(file)
    x.call("submit", **data)
    x.save(title="秋游路线复盘", body="更晚的材料")
    rows = x.call("search", x.b, query="帮我找一下之前的秋游路线总结")["matches"]
    assert len(rows) == 4 and rows[0]["filename"] == "hiking-preview.md"
    assert all("delivery_role" not in r for r in rows)


def test_renamed_work_returns_every_tip_without_false_match(daily):
    x = daily
    root = x.save(title="香草种植", body="香草")
    base = x.call("read", version_id=root)["base_proof"]
    tips = {
        x.save(title="种植笔记", body=t, base_proof=base, intent="continue")
        for t in ("甲", "乙")
    }
    rows = x.call("search", x.b, query="香草")["matches"]
    assert {r["version_id"] for r in rows} == tips
    assert all(
        r["matched_in"] == "related_version" and r["branch_state"] == "branched"
        for r in rows
    )
    assert not x.call("search", x.b, query="香草", to_time=1)["matches"]


def test_pagination_binds_to_query_access_and_order(daily):
    x = daily
    ids = {x.save(title=f"湖畔骑行 第{i}稿", body=str(i)) for i in range(21)}
    args = {"query": "查找湖畔骑行的最新素材"}
    page = x.call("search", x.b, **args)
    assert len(page["matches"]) == 20
    args["cursor"] = page["next_cursor"]
    last = x.call("search", x.b, **args)
    assert last["next_cursor"] is None
    assert {i["version_id"] for i in page["matches"] + last["matches"]} == ids
    assert x.call("search", x.a, **args).get("error")
    assert x.call("search", x.b, **(args | {"query": "其他"})).get("error")
    x.save(title="湖畔骑行", body="新稿")
    assert x.call("search", x.b, **args).get("error")
