"""Owner controls and deterministic review of validated comparison units."""

import json

import pytest
from test_semantic_flow import FIRST, LAST, OWNER, Flow

from personal_open_platform.hub import (
    admin,
    ambiguity,
    consolidation,
    deepseek,
    memory,
    semantic,
    semantic_admin,
)
from personal_open_platform.hub.store import Fault


def _page(flow):
    data = semantic_admin.dashboard(flow.hub, OWNER, [])
    return admin.env.get_template("semantic.html").render(
        fields=lambda op: "", memories=[], batches=[], **data
    )


def test_eligible_partial_retry_and_read_only_status(tmp_path):
    flow = Flow(tmp_path)
    changed = flow.save(*FIRST)
    remaining = flow.save(*LAST)
    flow.approve(collections=["个人"])
    flow.now += semantic.WEEK
    tid, _, _ = flow.worker._claim()
    (task,) = flow.tasks()
    failed = {(0, 0): "reviewed_ids", (1, 1): "reviewed_ids"}
    flow.worker._finish(tid, deepseek.Result("partial", 700, failed_groups=failed))
    page = _page(flow)
    assert "只重试未通过的 2 项比较" in page and "1 项比较未提出建议" in page
    assert not flow.calls and flow.worker._claim() is None
    memory.manage(
        flow.hub, OWNER, operation="save", mid=changed[2:], version=1, value="列出建议"
    )
    page = _page(flow)
    assert "只重试未通过的 1 项比较" in page and "1 项已失效" in page
    assert LAST[0] in page and FIRST[0] not in page
    with pytest.raises(Fault, match="confirmation_required"):
        semantic_admin.action(
            flow.hub, OWNER, "ai_continue", {"run": task["run"], "retry": tid}
        )
    assert not flow.calls
    flow.worker.resume(task["run"], retry=tid)
    pending = flow.tasks()[-1]
    assert list(json.loads(pending["refs"])) == [remaining]
    assert json.loads(pending["pairs"]) == [[0, 0]]
    flow.drain()
    (wire,) = flow.calls
    assert [m["topic"] for m in wire["items"]] == [LAST[0]]
    assert [t["cost"] for t in flow.tasks()] == [700, 1200]
    assert "重试失败项" not in _page(flow)
    with pytest.raises(Fault):
        flow.worker.resume(task["run"], retry=tid)


def test_obsolete_failed_pair_does_not_hold_independent_draft(tmp_path):
    flow = Flow(tmp_path)
    old = flow.save(*FIRST)
    batch = consolidation.stage(
        flow.hub, OWNER, "语言｜英文", lines=True, source="合成"
    )
    with flow.hub.db() as db:
        (draft,) = consolidation.materials(db, OWNER, batch)
    flow.approve(batch=batch, ids=[old, "d:" + draft["id"]])
    tid, _, _ = flow.worker._claim()
    flow.worker._finish(
        tid, deepseek.Result("partial", 700, failed_groups={(0, 1): "condition_quote"})
    )

    def status():
        (group,) = consolidation.preview(flow.hub, OWNER, batch)["groups"]
        return group["status"]

    assert status() == "analyzing"
    memory.manage(
        flow.hub, OWNER, operation="save", mid=old[2:], version=1, value="列出建议"
    )
    assert status() == "ready" and "重试失败项" not in _page(flow)
    with pytest.raises(Fault, match="changed_material"):
        flow.worker.resume(flow.tasks()[0]["run"], retry=tid)


def test_local_doubt_in_valid_empty_pair_is_private_and_deferable(tmp_path):
    flow = Flow(tmp_path)
    flow.save("培训讲义", "不要附上链接")
    flow.save("代码示例", "要附上链接")
    flow.approve(collections=["个人"])
    flow.now += semantic.WEEK
    tid, _, _ = flow.worker._claim()
    flow.worker._finish(
        tid, deepseek.Result("partial", 500, failed_groups={(0, 0): "reviewed_ids"})
    )
    (advice,) = flow.advice()
    assert advice["relation"] == "uncertain"
    assert advice["rule_reason"] == ambiguity.describe("scope")
    assert set(advice["quotes"]) == {"不要附上链接", "要附上链接"}
    with flow.hub.db() as db:
        assert not list(semantic._advice(db, "other"))
        stored = db.execute("SELECT suggestion FROM model_advice").fetchone()[0]
        assert json.loads(stored)["rule"] == "scope" and "链接" not in stored
        assert (
            db.execute("SELECT count(*) FROM memories WHERE version=1").fetchone()[0]
            == 2
        )
    page = _page(flow)
    assert "本地复核" in page and "1 项比较未提出建议" in page
    semantic.review_advice(
        flow.hub, OWNER, advice["id"], "defer", flow.now + semantic.WEEK
    )
    assert semantic_admin.pending(flow.hub, OWNER) == 0
    flow.now += semantic.WEEK
    assert semantic_admin.pending(flow.hub, OWNER) == 1
    assert not flow.calls


@pytest.mark.parametrize(
    "text,code",
    [
        ("再加半小时", "relative"),
        ("减少 0.5 天", "relative"),
        ("沿用上次的", "reference"),
        ("有些场合也这样", "scope"),
        ("再加半天，合计 3 天", ""),
        ("至少两天", ""),
        ("每周留半天", ""),
        ("默认三个", ""),
        ("最多四条", ""),
        ("写作中添加一个示例", ""),
        ("Use the first one.", "reference"),
        ("Use three examples.", ""),
    ],
)
def test_relative_or_fixed(text, code):
    assert ambiguity.reason({"topic": "安排", "value": text}) == code


def test_position_overlap_and_external_reference():
    a = {"topic": "报告开头", "value": "不要写结论"}
    b = {"topic": "报告结尾", "value": "写结论"}
    assert not ambiguity.reason(a, b) and not ambiguity.reason(b, a)
    other = {"topic": "工作小结", "value": "只写结论"}
    assert ambiguity.reason(a, other) == "scope"
    x = {"topic": "摘要语言", "value": "只用中文"}
    y = {"topic": "摘要语言", "value": "沿用原文的语言"}
    assert ambiguity.reason(x, y) == "reference"
    assert not ambiguity.reason(y) and not ambiguity.reason(
        x, {**y, "scene": "专业文章"}
    )
    assert not ambiguity.review([x, y], [(1, 0)], [], {(0, 1): "condition_quote"})
    assert not ambiguity.review([x, y], [(0, 0), (1, 1)], [], {})
