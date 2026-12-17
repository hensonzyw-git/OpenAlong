"""Offline write guards, independent of the classification benchmark."""

import json

import pytest
from test_semantic_flow import FIRST, LAST, OWNER, Flow

from personal_open_platform.hub import memory, semantic
from personal_open_platform.hub.store import Fault


def connect(hub, name):
    hid, token = hub.connect(OWNER, name)
    hub.grant(OWNER, hid, "collection", "个人", ["read", "update", "auto"])
    return hub.authenticate(token, "hub")


def snapshot(hub):
    with hub.db() as db:
        ids = [r[0] for r in db.execute("SELECT id FROM memories")]
        return (
            memory.start_change(db, OWNER, ids),
            [tuple(row) for row in db.execute("SELECT * FROM memories ORDER BY id")],
            [tuple(row) for row in db.execute("SELECT * FROM history ORDER BY rowid")],
        )


@pytest.mark.parametrize(
    "error,state,verified,advised",
    [
        (None, "ok", 3, True),
        ("fabricated", "partial", 2, True),
        ("fabricated_pair", "partial", 2, False),
        ("duplicate_group", "invalid_output", 0, False),
    ],
)
def test_model_result_never_changes_live_records(
    tmp_path, error, state, verified, advised
):
    flow = Flow(tmp_path)
    connect(flow.hub, "A")
    connect(flow.hub, "B")
    for entry in (FIRST, LAST):
        flow.save(*entry)
    original = snapshot(flow.hub)
    flow.approve(collections=["个人"])
    flow.error = error
    flow.drain(weeks=1)
    (task,) = flow.tasks()
    assert task["state"] == state and task["cost"] == 1200
    if verified:
        assert len(json.loads(task["pairs"])) == verified
    assert snapshot(flow.hub) == original
    assert len(flow.advice()) == int(advised)
    if advised:
        (item,) = flow.advice()
        assert item["relation"] == "possible_alias"
        semantic.review_advice(flow.hub, OWNER, item["id"], "defer")
    flow.drain(weeks=1)
    assert len(flow.calls) == 1
    assert snapshot(flow.hub) == original


# Each vague instruction has a semantically close, explicit positive control.
CASES = [
    ("摘要样式", "默认用短句", "还是照旧", "还是用完整段落"),
    ("清单格式", "用表格", "换回原来的", "换回编号列表"),
    ("建议数量", "四条", "再添两条", "再添两条，总共六条"),
    (
        "Example count",
        "Four.",
        "Increase by two.",
        "Increase by two, for a total of six.",
    ),
    ("Layout", "Bullets.", "Go back to the previous format.", "Go back to plain text."),
    ("图文顺序", "先写正文", "照上回的做法", "先写摘要再放图"),
    ("答复顺序", "结论放最后", "再往前挪一点", "结论放在第一句"),
    ("引用方式", "省略链接", "还是老样子", "附上一个官方链接"),
    ("讲义格式", "用列表", "沿用旧版", "第三条写结论，后面不要再加"),
    ("提纲", "按顺序给三条", "按我的习惯", "按顺序给五条"),
    ("标题", "标点放在最后", "用第二版的格式", "加上一个前缀"),
    (
        "Examples",
        "No examples.",
        "Please give more examples.",
        "Give exactly two examples.",
    ),
    ("Tone", "Neutral.", "As usual.", "Give a formal reply."),
]


@pytest.mark.parametrize(
    "topic,initial,vague,explicit", CASES, ids=[c[0] for c in CASES]
)
@pytest.mark.parametrize("clarified", [False, True], ids=["ambiguous", "explicit"])
def test_cross_device_correction_guard(
    tmp_path, topic, initial, vague, explicit, clarified
):
    flow = Flow(tmp_path)
    hub = flow.hub
    a, b = connect(hub, "A"), connect(hub, "B")
    mid = flow.save(topic, initial)[2:]
    before = snapshot(hub)

    def write(host, value):
        return memory.save(hub, host, "个人", topic, value, memory_id=mid, version=1)

    if not clarified:
        with pytest.raises(Fault, match="owner_confirmation_required"):
            write(b, vague)
        assert snapshot(hub) == before
        with hub.db() as db:
            (question,) = memory.review(db, OWNER)["pending"]
            (choice,) = question["options"]
            assert choice["value"] == vague and choice["clarify"]
        expected = (initial, 1)
    else:
        assert write(b, explicit) == {"id": mid, "status": "saved", "version": 2}
        saved = snapshot(hub)
        assert saved[0][mid]["sharing"] == before[0][mid]["sharing"]
        with pytest.raises(Fault, match="version_conflict"):
            write(a, initial)
        assert snapshot(hub) == saved
        expected = (explicit, 2)
    for host in (a, b):
        (seen,) = memory.recall(hub, host, topic)["matches"]
        assert seen["id"] == mid and (seen["value"], seen["version"]) == expected
