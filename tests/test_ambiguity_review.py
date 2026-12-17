"""Synthetic owner review. Local ambiguity must not depend on model availability."""

import json

import pytest

from personal_open_platform.hub import admin, ambiguity, consolidation, memory
from personal_open_platform.hub.store import Fault, Hub

OWNER = "review-example"
GROUP = "合成"
TOPIC = "备选数量"
UNCLEAR = ("再加一个", "沿用上次的", "其他情况也这样")


@pytest.fixture
def env(tmp_path):
    hub = Hub(tmp_path)
    hid, token = hub.connect(OWNER, "模拟对话")
    hub.grant(OWNER, hid, "collection", GROUP, ["read", "update", "auto"])
    return hub, hub.authenticate(token, "hub")


def review(hub):
    with hub.db() as db:
        return memory.review(db, OWNER)


def render(template, **context):
    return admin.env.get_template(template).render(fields=lambda op: "", **context)


def correct(hub, host, mid, value, version=1):
    return memory.save(hub, host, GROUP, TOPIC, value, memory_id=mid, version=version)


@pytest.mark.parametrize("value", UNCLEAR)
def test_exact_authorized_correction_requires_private_clarification(env, value):
    hub, host = env
    mid = memory.save(hub, host, GROUP, TOPIC, "默认两个")["id"]
    for _ in range(2):
        with pytest.raises(Fault, match="owner_confirmation_required") as rejected:
            correct(hub, host, mid, value)
        assert rejected.value.status == 409
    (item,) = memory.recall(hub, host, TOPIC)["matches"]
    assert (item["value"], item["version"]) == ("默认两个", 1)
    assert value not in str(memory.export_memories(hub, OWNER, [mid]))
    with hub.db() as db:
        assert not memory.review(db, "elsewhere")["pending"]
    state = review(hub)
    (q,) = state["pending"]
    (choice,) = q["options"]
    assert choice["value"] == value and choice["clarify"]
    page = render("memory_review.html", review=state)
    assert choice["clarify"] in page and 'value="rewrite"' in page
    assert 'value="adopt"' not in page and "预览场景例外" not in page
    for action in ("adopt", "split", "separate", "rewrite"):
        with pytest.raises(Fault, match="owner_confirmation_required"):
            memory.resolve(
                hub,
                OWNER,
                mid,
                q["revision"],
                action,
                option=choice["id"],
                value=value,
                scene="讲义",
            )
    memory.resolve(hub, OWNER, mid, q["revision"], "defer")
    (held,) = review(hub)["deferred"]
    result = memory.resolve(
        hub, OWNER, mid, held["revision"], "rewrite", value="默认三个"
    )
    assert result["version"] == 2 and not review(hub)["pending"]
    assert memory.recall(hub, host, TOPIC)["matches"][0]["value"] == "默认三个"


def test_ambiguous_denials_cannot_create_targets_or_bypass_authority(env):
    hub, host = env
    with pytest.raises(Fault, match="owner_confirmation_required"):
        memory.save(hub, host, GROUP, TOPIC, UNCLEAR[0])
    assert not memory.recall(hub, host, TOPIC)["matches"]
    mid = memory.save(hub, host, GROUP, TOPIC, "默认两个")["id"]
    for value in ("这次再加一个", "口令沿用上次的", "住址沿用上次的"):
        with pytest.raises(Fault):
            correct(hub, host, mid, value)
    hub.grant(OWNER, host.id, "memory", mid, [])
    with pytest.raises(Fault, match="owner_confirmation_required"):
        correct(hub, host, mid, UNCLEAR[1])
    with hub.db() as db:
        assert not db.execute("SELECT 1 FROM memory_candidates").fetchone()
        assert not any(text in "".join(db.iterdump()) for text in UNCLEAR)


def test_stale_version_and_revoked_review_do_not_override(env):
    hub, host = env
    mid = memory.save(hub, host, GROUP, TOPIC, "默认一个")["id"]
    correct(hub, host, mid, "默认两个")
    with pytest.raises(Fault, match="version_conflict"):
        correct(hub, host, mid, UNCLEAR[0])
    (q,) = review(hub)["pending"]
    (choice,) = q["options"]
    assert choice["kind"] == "version" and choice["clarify"]
    with pytest.raises(Fault, match="owner_confirmation_required"):
        memory.resolve(hub, OWNER, mid, q["revision"], "adopt", option=choice["id"])
    hub.grant(OWNER, host.id, "memory", mid, ["read"])
    with pytest.raises(Fault, match="stale_preview"):
        memory.resolve(hub, OWNER, mid, q["revision"], "rewrite", value="默认五个")
    assert not review(hub)["pending"]
    assert memory.recall(hub, host, TOPIC)["matches"][0]["version"] == 2
    memory.manage(hub, OWNER, operation="delete", mid=mid, version=2)
    with hub.db() as db:
        assert UNCLEAR[0] not in "".join(db.iterdump())


def test_clear_correction_replaces_an_unclear_legacy_value(env):
    hub, host = env
    mid = memory.manage(
        hub, OWNER, operation="save", collection=GROUP, topic=TOPIC, value=UNCLEAR[1]
    )["id"]
    assert correct(hub, host, mid, "默认三个")["version"] == 2
    with pytest.raises(Fault, match="owner_confirmation_required"):
        correct(hub, host, mid, UNCLEAR[2], version=2)
    (question,) = review(hub)["pending"]
    assert memory.resolve(hub, OWNER, mid, question["revision"], "keep")["version"] == 2
    assert not review(hub)["pending"]


def dated(value, day):
    return {
        "topic": TOPIC,
        "collection": GROUP,
        "value": value,
        "expressed_at": f"2026-12-0{day}",
        "time_basis": "owner",
        "timezone": "UTC",
    }


def apply(hub, batch, group, choice):
    (result,) = consolidation.commit(
        hub,
        OWNER,
        batch,
        [{"group": group["id"], "revision": group["revision"], "choice": choice}],
    )
    return result


@pytest.mark.parametrize("value", UNCLEAR)
def test_trusted_dates_and_forged_choices_do_not_resolve_ambiguity(env, value):
    hub, _ = env
    batch = consolidation.stage(
        hub,
        OWNER,
        json.dumps([dated("默认两个", 1), dated(value, 2)]),
        source="合成来源",
    )
    preview = consolidation.preview(hub, OWNER, batch)
    (group,) = preview["groups"]
    assert group["status"] == "conflict" and not group["proposed"]
    assert group["ambiguity"] == ambiguity.reason(dated(value, 2))
    first, second = group["candidates"]
    assert not first["clarify"] and second["clarify"]
    page = render("transfer.html", preview=preview)
    assert "需改写" in page
    assert f'<option value="{second["id"]}">' not in page
    assert f'<option value="{first["id"]}">' in page
    for choice in ("adopt", second["id"]):
        assert (
            apply(hub, batch, group, choice)["status"] == "owner_confirmation_required"
        )
    with hub.db() as db:
        assert not memory.find(db, OWNER, GROUP, TOPIC)
    consolidation.edit(
        hub, OWNER, batch, second["id"], second["revision"], value="默认三个"
    )
    assert apply(hub, batch, group, first["id"])["status"] == "stale_preview"
    (new,) = consolidation.preview(hub, OWNER, batch)["groups"]
    assert new["status"] == "ready"
    assert apply(hub, batch, new, "adopt")["value"] == "默认三个"


def test_pair_uncertainty_never_preempts_an_explicit_correction(env):
    hub, host = env
    first, second = dated("最多三句", 1), dated("至少一段", 2)
    assert ambiguity.reason(first, second) == "units"
    assert not ambiguity.reason(first, dated("最多四句", 2))
    batch = consolidation.stage(
        hub, OWNER, json.dumps([first, second]), source="合成资料"
    )
    (group,) = consolidation.preview(hub, OWNER, batch)["groups"]
    assert group["status"] == "conflict" and group["ambiguity"] == "units"
    assert apply(hub, batch, group, "adopt")["status"] == "owner_confirmation_required"
    selected = apply(hub, batch, group, group["candidates"][0]["id"])
    assert selected["value"] == "最多三句"
    hub.grant(OWNER, host.id, "memory", selected["id"], ["read", "update", "auto"])
    assert correct(hub, host, selected["id"], "至少一段")["version"] == 2
    assert not review(hub)["pending"]


def test_owner_only_new_draft_can_defer_then_clarify_without_live_target(env):
    hub, host = env
    batch = consolidation.stage(
        hub, OWNER, json.dumps([dated("沿用上次的", 2)]), source="合成资料"
    )
    view = consolidation.preview(hub, OWNER, batch)
    (group,) = view["groups"]
    assert group["status"] == "conflict" and group["current"] is None
    assert view["sources"][0]["counts"] == {"pending": 1}
    assert consolidation.batches(hub, OWNER)[0]["pending"] == 1
    assert consolidation.batches(hub, "unrelated") == []
    (draft,) = group["candidates"]
    assert (
        apply(hub, batch, group, draft["id"])["status"] == "owner_confirmation_required"
    )
    assert apply(hub, batch, group, "defer")["status"] == "deferred"
    (held,) = consolidation.preview(hub, OWNER, batch)["groups"]
    assert held["status"] == "deferred" and held["ambiguity"] == "reference"
    assert not memory.recall(hub, host, TOPIC)["matches"]
    assert not review(hub)["pending"]
    with hub.db() as db:
        assert not db.execute("SELECT 1 FROM memories").fetchone()
        assert not db.execute("SELECT 1 FROM memory_candidates").fetchone()
    consolidation.edit(
        hub, OWNER, batch, draft["id"], draft["revision"], value="默认三个"
    )
    assert apply(hub, batch, held, draft["id"])["status"] == "stale_preview"
    (fresh,) = consolidation.preview(hub, OWNER, batch)["groups"]
    assert (
        fresh["status"] == "ready" and apply(hub, batch, fresh, "adopt")["version"] == 1
    )


def test_legacy_import_cannot_skip_clarification(env):
    hub, _ = env
    rows = [{**dated("再加一个", 1), "choice": "keep"}]
    for submit in (False, True):
        assert (
            memory.migrate(hub, OWNER, rows, apply=submit)[0]["status"]
            == "owner_confirmation_required"
        )
    with hub.db() as db:
        assert not db.execute("SELECT 1 FROM memories").fetchone()


def test_confirmed_alias_uses_the_same_measurement_context(env):
    hub, host = env
    mid = memory.save(hub, host, GROUP, TOPIC, "最多三句")["id"]
    memory.configure(hub, OWNER, mid, 1, 0, aliases=["摘要长度"])
    candidate = {**dated("至少一段", 2), "topic": "摘要长度"}
    batch = consolidation.stage(hub, OWNER, json.dumps([candidate]), source="合成资料")
    (group,) = consolidation.preview(hub, OWNER, batch)["groups"]
    assert group["ambiguity"] == "units" and group["current"]["id"] == mid
    assert apply(hub, batch, group, "current")["version"] == 1


@pytest.mark.parametrize(
    ("a", "b", "cue"),
    [
        ("上午和下午讲五个示例", "上午讲五个示例，下午再讲五个", "distribution"),
        ("正文和摘要各写三句", "正文三句，摘要三句", ""),
        ("再精简一页", "写成三页", "relative"),
        ("Please use a more formal tone.", "自然友好。", "relative"),
        ("Use a formal tone.", "自然友好。", ""),
        ("按第一版的格式", "用列表", "reference"),
        ("前两页用红色和绿色", "第三页也用红色", ""),
    ],
)
def test_linked_pair_review_with_different_topic_wording(a, b, cue):
    items = [
        {"topic": "回答", "value": a, "scene": ""},
        {"topic": "写作", "value": b, "scene": ""},
    ]
    suggestion = {"relation": "conflict", "items": [1, 0]}
    for pair in [(0, 1), (1, 0)]:
        (checked,) = ambiguity.review(items, [pair], [suggestion], {})
        assert checked.get("rule", "") == cue
        assert checked["relation"] == ("uncertain" if cue else "conflict")
        assert ambiguity.review(items, [pair], [], {}) == []
        assert ambiguity.review(items, [pair], [], {(0, 1): "invalid_output"}) == []


@pytest.mark.parametrize(
    ("a", "b", "cue"),
    [
        ("一个章节至少给四个例子", "一个章节至多给三个例子", ""),
        ("三个示例的解释写成三句", "三个示例分别解释一句", "distribution"),
        ("要点全部列出，一点一行", "要点最多四行", "distribution"),
        ("三个步骤每个写两行", "三个步骤每个写一行", ""),
        ("缩进四", "缩进四个空格", "missing_unit"),
        ("用四", "段落缩进两个空格", "missing_unit"),
        ("Use two", "One page", "missing_unit"),
        ("风险和结论给三个图表", "分别用一张表", "distribution"),
        ("引用保持原文顺序", "重新排列", "reference"),
        ("长度至少100", "最多九十字", "missing_unit"),
        ("At least three", "Two pages", "missing_unit"),
        ("至少三行", "最多两行", ""),
        ("标题字号为三", "标题加粗", ""),
        ("用编号", "用原文的前缀", "reference"),
        ("保留结尾的标点", "采用原文的标点", "reference"),
        ("原文的顺序不要改", "定义先于案例", "reference"),
        ("保留原文的首句", "用汉语开头", "reference"),
        ("用红色和蓝色给标题和正文配色", "标题用蓝色", "mapping"),
        ("标题、正文和摘要都用黑色", "正文用绿色", ""),
        ("标题和正文分别用黑色和蓝色", "正文用绿色", ""),
        (
            "One table and one chart for facts and opinions",
            "A chart for facts",
            "mapping",
        ),
        ("用自然的语言", "用正式的语言", ""),
        (
            "Use three examples for two lessons",
            "Use three examples each",
            "distribution",
        ),
    ],
)
def test_quantity_roles_and_source_dependencies(a, b, cue):
    pair = [{"topic": "语气", "value": a}, {"topic": "表达", "value": b}]
    (suggestion,) = ambiguity.review(
        pair, [(0, 1)], [{"relation": "conflict", "items": [0, 1]}], {}
    )
    assert suggestion.get("rule", "") == cue
