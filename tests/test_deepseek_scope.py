"""Conditions and direction must survive random item order and partial failures."""

import json

import pytest
from test_deepseek_comparison import item, parse, prepare

from personal_open_platform.hub import ambiguity, comparison
from personal_open_platform.hub import deepseek as ds


@pytest.mark.parametrize("side", [0, 1])
@pytest.mark.parametrize(
    "base,variant,field,quote",
    [
        (
            item("默认用蓝色", "报告"),
            item("用黑色", "weekly reports"),
            "scene",
            "weekly reports",
        ),
        (
            item("默认用蓝色", "标题"),
            dict(item("用黑色", "标题"), topic="月报排版"),
            "topic",
            "月报排版",
        ),
        (
            dict(item("用蓝色"), topic="默认排版"),
            item("演示时用黑色"),
            "value",
            "演示时",
        ),
        (
            item("Usually use tables."),
            item("Use charts for teaching."),
            "value",
            "for teaching",
        ),
    ],
)
def test_direction_and_evidence_across_fields(side, base, variant, field, quote):
    items = [base]
    items.insert(side, variant)
    request, groups = prepare(items, [(0, 1)])
    groups[0, 1].update(scope="subset", condition_quote=quote)
    result = parse(request, list(groups.values()))
    assert result.status == "ok"
    (suggestion,) = result.suggestions
    assert suggestion["relation"] == "exception"
    assert suggestion["items"] == [1 - side, side]
    assert [e["item"] for e in suggestion["evidence"]] == [1 - side, side]
    assert ambiguity.describe(suggestion["rule"])
    span = suggestion["condition"]
    assert (span["item"], span["field"]) == (side, field)
    assert variant[field][span["start"] : span["end"]] == quote


@pytest.mark.parametrize(
    "base,variant,quote",
    [
        ("用蓝色", "用黑色", "每月报告"),
        ("不默认用蓝色", "用黑色", "每月报告"),
        ("Not the default", "用黑色", "每月报告"),
        ("默认用蓝色", "通常用黑色", "每月报告"),
        ("默认用蓝色", "用黑色", "报告"),
        ("默认用蓝色", "用黑色", "每月"),
        ("默认用蓝色", "用黑色", {"item": 10, "quote": "每月报告"}),
        ("默认用蓝色", "用黑色", "排版"),
        ("默认用蓝色", "用黑色", "用黑色"),
        ("默认用蓝色", "用黑色", None),
        ("默认用蓝色", "用黑色", "月报"),
        ("默认用蓝色", "用黑色", "用红色"),
    ],
)
def test_bad_condition_is_local_to_the_pair(base, variant, quote):
    items = [
        item(base, "报告"),
        item(variant, "每月报告"),
        item("用红色"),
        item("不用红色"),
    ]
    request, groups = prepare(items, [(0, 1), (2, 3)])
    groups[0, 1].update(scope="subset", condition_quote=quote)
    result = parse(request, list(groups.values()))
    assert result.status == "partial"
    assert set(result.failed_groups) == {(0, 1)}
    (other,) = result.suggestions
    assert other["relation"] == "conflict"
    assert sorted(other["items"]) == [2, 3]


@pytest.mark.parametrize("scene", ["报告", "不用报告", "报告或讲义报告", "not reports"])
def test_same_or_negated_scene_cannot_be_evidence(scene):
    request, groups = prepare(
        [item("一般用蓝色", "报告"), item("用黑色", scene)], [(0, 1)]
    )
    groups[0, 1].update(scope="subset", condition_quote=scene)
    result = parse(request, list(groups.values()))
    assert result.diagnostic == "exception_direction"
    assert not result.suggestions


@pytest.mark.parametrize("quote", ["周报", "标题", "周报时"])
def test_condition_cannot_repeat_an_existing_qualifier(quote):
    base = dict(item("周报时默认用蓝色"), topic="周报标题")
    other = dict(item("周报时用黑色", "周报"), topic="标题")
    request, groups = prepare([base, other], [(0, 1)])
    groups[0, 1].update(scope="subset", condition_quote=quote)
    assert parse(request, list(groups.values())).diagnostic == "exception_direction"


def test_legacy_special_cannot_swap_topic_marker():
    base = dict(item("用中文", "语言"), topic="默认报告语言")
    other = dict(item("用英文"), topic="周报")
    request, groups = prepare([base, other], [(0, 1)])
    groups[0, 1].update(scope="special", condition_quote="语言")
    assert parse(request, list(groups.values())).diagnostic == "exception_direction"


def test_default_check_uses_only_comparison_labels():
    inputs = [item("用蓝色小标题"), item("通常用绿色小标题"), item("默认用黑色小标题")]
    request, _ = prepare(inputs, [(0, 1), (0, 2), (1, 2), (1, 1)])
    system = json.loads(request.body)["messages"][0]["content"]
    labels = [10 + request.order.index(i) for i in range(3)]

    data = json.loads(json.loads(request.body)["messages"][1]["content"])
    assert {tuple(sorted(c["reviewed"])) for c in data["checks"]} == {
        tuple(sorted((labels[0], labels[i]))) for i in (1, 2)
    }
    for c in data["checks"]:
        assert c["reviewed"] == data["groups"][c["id"]]["items"]
        assert set(c) == {"reviewed", "id", "scope", "condition_quote"}
        assert c["condition_quote"] == ""
    assert all(row["value"] not in system for row in inputs)
    plain, _ = prepare([inputs[0], item("用黑色")], [(0, 1)])
    assert json.loads(plain.body)["messages"][0]["content"] == comparison.SYSTEM


def test_owner_review_is_local_and_keeps_base_and_draft(tmp_path):
    import httpx
    from test_round4_guards import snapshot
    from test_semantic_flow import OWNER, Flow

    from personal_open_platform.hub import consolidation, semantic

    class ScopedFlow(Flow):
        def respond(self, request):
            response = super().respond(request).json()
            message = response["choices"][0]["message"]
            payload = json.loads(message["content"])
            (pair,) = [x for x in payload["groups"] if len(x["reviewed"]) == 2]
            pair.update(
                scope="subset",
                effect="incompatible",
                condition_quote="周报标题（语言）",
            )
            message["content"] = json.dumps(payload)
            return httpx.Response(200, json=response)

    flow = ScopedFlow(tmp_path)
    original = flow.save("标题语言", "通常用中文")
    doc = {"topic": "周报标题", "scene": "语言", "value": "用英文"}
    batch = consolidation.stage(
        flow.hub, OWNER, json.dumps([doc]), source="fixture-migration"
    )
    with flow.hub.db() as db:
        (chosen,) = consolidation.materials(db, OWNER, batch)
    draft = "d:" + chosen["id"]
    baseline = snapshot(flow.hub)
    flow.approve(batch=batch, ids=[draft, original])
    flow.drain()
    (advice,) = flow.advice()
    assert advice["rule_reason"] == ambiguity.describe("subset")
    assert advice["relation"] == "exception"
    assert [x["key"] for x in advice["items"]] == [original, draft]
    assert advice["quotes"] == ["通常用中文", "用英文"]
    assert advice["condition"] == "周报标题（语言）"
    assert baseline == snapshot(flow.hub)
    semantic.review_advice(flow.hub, OWNER, advice["id"], "defer")
    assert baseline == snapshot(flow.hub)
    with flow.hub.db() as db:
        saved = db.execute("SELECT suggestion FROM model_advice").fetchone()[0]
        assert "周报标题" not in saved and "用英文" not in saved
        assert json.loads(saved)["condition"] == {
            "item": 1,
            "field": "topic",
            "start": 0,
            "end": 8,
        }


@pytest.mark.parametrize(
    "scope, narrowed, expected",
    [
        ("浅色模式", "dark mode", "separate"),
        ("工作日", "周末", "separate"),
        ("研究报告", "weekly reports", "overlap"),
        ("面向新人的培训", "面向董事会的培训", "overlap"),
    ],
)
def test_default_word_cannot_override_distinct_contexts(scope, narrowed, expected):
    base, other = item("通常用蓝色", scope), item("用黑色", narrowed)
    request, groups = prepare([base, other], [(0, 1)])
    (check,) = json.loads(json.loads(request.body)["messages"][1]["content"])["checks"]
    assert check["scope"] == expected
    groups[0, 1].update(scope="subset", condition_quote=narrowed)
    result = parse(request, list(groups.values()))
    assert result.diagnostic == "exception_direction"
    assert not result.suggestions


def test_same_language_as_an_action_is_not_a_scope():
    base, other = item("默认用英文", "研究"), item("用中文", "research")
    request, groups = prepare([base, other], [(0, 1)])
    (check,) = json.loads(json.loads(request.body)["messages"][1]["content"])["checks"]
    assert check["scope"] != "subset"
    assert (
        parse(request, list(groups.values())).suggestions[0]["relation"] == "conflict"
    )


def test_a_candidate_neither_authorizes_nor_supplies_an_answer():
    base = item("默认用蓝色", "报告")
    specific = item("用白色", "weekly reports")
    request, groups = prepare([base, specific], [(0, 1)])
    system, user = json.loads(request.body)["messages"]
    assert "weekly reports" not in system["content"]
    (hint,) = json.loads(user["content"])["checks"]
    assert hint["scope"] == "subset"
    assert hint["condition_quote"] == "weekly reports"
    pair = groups[0, 1]
    pair.update(scope="same")
    assert parse(request, [pair]).suggestions[0]["relation"] == "conflict"
    pair.update(scope="subset")
    assert parse(request, [pair]).diagnostic == "condition_quote"
    pair.update(condition_quote="monthly reports")
    assert parse(request, [pair]).diagnostic == "condition_quote"


@pytest.mark.parametrize(
    "a,b,why",
    [
        ("two", "十个字", "missing_unit"),
        ("use three links for training and teaching", "各给出三个链接", "distribution"),
        ("用两页描述原理和步骤", "原理两页，步骤两页", "distribution"),
    ],
)
def test_check_units_and_distribution_on_linked_decisions(a, b, why):
    assert ambiguity._linked_reason(item(a), item(b)) == why


@pytest.mark.parametrize(
    "left,right,expected",
    [
        ("把三个例子分别写在三页", "三个例子都写在一页", ""),
        ("四个来源分别写在四行里", "四个来源都放在一行", ""),
        ("出处和作者放在同一行", "作者一行，出处一行", ""),
        ("章节和标题写两段", "章节两段，标题两段", "distribution"),
        ("Use three for the opening of the report", "开头四段", "missing_unit"),
        ("Use four for the title of a chapter", "标题八个字", "missing_unit"),
        ("使用上一段指定的名称", "使用全名", "reference"),
        ("keep the outline to five", "三行", "missing_unit"),
        ("至少三", "用四个英文单词", "missing_unit"),
        ("多说一个例子", "只讲一个例子", "relative"),
        ("use the format of the example", "用表格", "reference"),
    ],
)
def test_explicit_totals_are_not_distribution_errors(left, right, expected):
    assert ambiguity._linked_reason(item(left), item(right)) == expected
    assert ambiguity._linked_reason(item(right), item(left)) == expected


@pytest.mark.parametrize("reverse", [False, True])
def test_confirmed_opposites_with_subject_moved_to_value(reverse):
    pair = [
        dict(item("列出步骤"), topic="课程小结"),
        dict(item("写课程小结时不要列出步骤"), topic="步骤"),
    ]
    if reverse:
        pair.reverse()
    evidence = [{"relation": "conflict", "items": [0, 1]}]
    # The extra comparison applies only to an already validated conflict.
    assert ambiguity.reason(*pair) == "scope"
    assert ambiguity.review(pair, [(0, 1)], evidence, {}) == evidence
    assert ambiguity.review(pair, [(0, 1)], [], {})[0]["relation"] == "uncertain"
    pair[int(not reverse)]["value"] = "写研究小结时不要列出步骤"
    assert ambiguity.review(pair, [(0, 1)], evidence, {})[0]["relation"] == "uncertain"


def test_specific_context_may_be_inside_a_value():
    request, groups = prepare(
        [item("通常不编号"), item("课件里的代码块都要编号")], [(0, 1)]
    )
    (check,) = json.loads(json.loads(request.body)["messages"][1]["content"])["checks"]
    assert check["condition_quote"] == "课件里的代码块"
    groups[0, 1].update(scope="subset", condition_quote="课件里的代码块")
    assert (
        parse(request, list(groups.values())).suggestions[0]["condition"]["field"]
        == "value"
    )


@pytest.mark.parametrize(
    "a,b,cue",
    [
        ("正文不少于三段", "正文最多五段", "options"),
        ("一天安排一到三个章节", "每天至少安排三个章节", "options"),
        ("至少四段", "不超过三段", ""),
        ("最多五段", "不超过五段", ""),
        ("用法语或日语", "Use French or German", "options"),
        ("用红色或黑色", "用蓝色或黑色", "options"),
        ("Use one or two examples", "Use two or three examples", "options"),
        ("用英文或中文", "Use German or Japanese", ""),
        ("用英文或中文", "Use English or Chinese", ""),
        ("写三十字", "写三十个单词", "units"),
        ("用第一版的标题", "用中文标题", "reference"),
        ("include more chapters", "use three chapters", "relative"),
    ],
)
def test_intersections_only_affect_verified_advice(a, b, cue):
    for pair in ([item(a), item(b)], [item(b), item(a)]):
        checked = ambiguity.review(
            pair, [(0, 1)], [{"relation": "conflict", "items": [0, 1]}], {}
        )
        assert checked[0].get("rule", "") == cue
        assert ambiguity.review(pair, [(0, 1)], [], {(0, 1): "invalid_output"}) == []


@pytest.mark.parametrize(
    "general,specific,quote",
    [
        (item("用英文", "默认要求"), item("用法语", "专业讲义"), "专业讲义"),
        (item("用蓝色", "平时"), item("用红色", "周末"), "周末"),
        (item("一般用列表"), item("给初学者的回复最多写三条"), "给初学者的回复"),
        (item("一般用正式语气"), item("给初学者的反馈只用口语"), "给初学者的反馈"),
        (item("大纲默认不用编号"), item("旅行大纲要用编号"), "旅行大纲"),
        (item("通常用英文", "检索"), item("海外新闻检索用日语"), "海外新闻检索"),
    ],
)
def test_context_marker_in_any_source_field(general, specific, quote):
    request, groups = prepare([general, specific], [(0, 1)])
    checks = json.loads(json.loads(request.body)["messages"][1]["content"])["checks"]
    assert checks[0]["condition_quote"] == quote
    groups[0, 1].update(scope="subset", condition_quote=quote)
    assert parse(request, list(groups.values())).suggestions[0]["items"] == [0, 1]


@pytest.mark.parametrize(
    "base,variant,clue,quote",
    [
        (
            item("课件正文默认有图表。"),
            dict(item("不要图表"), topic="课件正文"),
            "same",
            "",
        ),
        (
            dict(item("通常用简体"), topic="中文回复"),
            item("用繁体", "Replies in Chinese"),
            "same",
            "",
        ),
        (
            dict(item("通常下午休息"), topic="旅行"),
            dict(item("旅行时下午阅读"), topic="旅行"),
            "same",
            "",
        ),
        (
            item("只用德语的文献一般写标题"),
            dict(item("省略标题"), topic="只用日语的文献"),
            "separate",
            "",
        ),
        (
            item("Usually bold", "Training"),
            item("Plain", "Examples in training notes"),
            "subset",
            "Examples in training notes",
        ),
        (
            item("通常上午阅读，下午休息"),
            item("上午休息，下午阅读", "周末"),
            "subset",
            "周末",
        ),
    ],
)
def test_context_can_move_between_fields(base, variant, clue, quote):
    request, groups = prepare([variant, base], [(0, 1)])
    checks = json.loads(json.loads(request.body)["messages"][1]["content"])["checks"]
    assert checks[0]["scope"] == clue
    assert checks[0]["condition_quote"] == quote
    groups[0, 1].update(
        scope="subset", condition_quote=quote or variant["scene"] or variant["topic"]
    )
    result = parse(request, list(groups.values()))
    if clue == "subset":
        assert result.suggestions[0]["items"] == [1, 0]
    else:
        assert result.failed_groups == {(0, 1): "exception_direction"}


@pytest.mark.parametrize(
    "left,right,rule",
    [
        (item("一天最多一个章节"), item("每周至少五个章节"), "units"),
        (item("一个图表用一页"), item("图表用三页"), "distribution"),
        (item("每个要点写一个例子"), item("Give three examples"), "distribution"),
        (item("Use the first format"), item("用表格"), "reference"),
        (item("第一条加粗"), item("例子不要加粗"), "scope"),
        (
            dict(item("第一条用表格", "月报"), topic="报告排版"),
            dict(item("示例不用表格", "Report layout"), topic="Monthly reports"),
            "scope",
        ),
        (item("一天最多一个章节"), item("一天至少五个章节"), ""),
        (item("每个图表用一页"), item("每个图表用三页"), ""),
        (item("第一条加粗"), item("第一条不要加粗"), ""),
    ],
)
def test_check_quantity_and_position_before_showing_conflict(left, right, rule):
    for inputs in ([left, right], [right, left]):
        advice = [{"relation": "conflict", "items": [0, 1]}]
        result = ambiguity.review(inputs, [(0, 1)], advice, {})
        assert result[0].get("rule", "") == rule
        if rule == "scope":
            assert ambiguity.review(inputs, [(0, 1)], [], {})[0]["rule"] == rule
            proposal = [{"relation": "exception", "items": [0, 1]}]
            assert ambiguity.review(inputs, [(0, 1)], proposal, {}) == proposal


@pytest.mark.parametrize(
    "phrase,expected",
    [
        ("给新人的答复写四段", "给新人的答复"),
        ("在教学文章里用列表", "在教学文章里"),
    ],
)
def test_embedded_audience_or_document_narrows_the_shared_context(phrase, expected):
    a, b = item("一般用一段", "教学"), item(phrase, "教学")
    request, _ = prepare([a, b], [(0, 1)])
    data = json.loads(json.loads(request.body)["messages"][1]["content"])
    assert data["checks"][0]["condition_quote"] == expected


@pytest.mark.parametrize(
    "base,variant",
    [
        (
            dict(item("正式邮件结尾默认用英文", "旅行"), topic="行程安排"),
            dict(item("用中文结尾", "旅行安排"), topic="正式邮件"),
        ),
        (
            dict(item("简介通常写一段", "写作"), topic="每周市场报告"),
            dict(
                item("Give three paragraphs for the introduction", "Weekly reports"),
                topic="市场报告",
            ),
        ),
        (
            dict(item("默认在小结后面", "讲义"), topic="示例代码"),
            dict(item("示例代码在小结前面", "讲义小结"), topic="讲义排版"),
        ),
    ],
)
def test_no_prefilled_subset_for_redistributed_context(base, variant):
    for inputs in ([base, variant], [variant, base]):
        request, _ = prepare(inputs, [(0, 1)])
        data = json.loads(json.loads(request.body)["messages"][1]["content"])
        (check,) = data["checks"]
        assert check["scope"] in {"same", "?"}
        assert check["condition_quote"] == ""


@pytest.mark.parametrize(
    "a,b,rule",
    [
        (item("每周写 20。"), item("每周写二十行。"), "missing_unit"),
        (item("Use the example from the last chapter."), item("给出案例"), "reference"),
        (
            dict(item("步骤和风险的总字数为 500 字"), topic="总结"),
            dict(item("写两百字"), topic="风险分析"),
            "distribution",
        ),
        (
            dict(item("步骤和风险的总字数为 500 字"), topic="总结"),
            dict(item("写两百字"), topic="课程说明"),
            "",
        ),
    ],
)
def test_comparisons_need_compatible_units_and_reference(a, b, rule):
    for pair in ([a, b], [b, a]):
        # Totals prompt a second look even if the model found no link,
        # but only when the other topic actually names one of the parts.
        advice = (
            []
            if rule in ("distribution", "")
            else [{"relation": "possible_alias", "items": [0, 1]}]
        )
        result = ambiguity.review(pair, [(0, 1)], advice, {})
        assert [s["rule"] for s in result] == ([rule] if rule else [])
        assert not ambiguity.review(pair, [(0, 1)], [], {(0, 1): "quote_not_found"})


@pytest.mark.parametrize(
    "value,other,reason",
    [
        ("默认放在最后一个章节后面", "放在第一个章节前面", ""),
        ("再补充两个。", "给出五个", "relative"),
        ("用前面给出的标题", "重新写标题", "reference"),
        ("Use 3 for the introduction.", "简介写三段", "missing_unit"),
    ],
)
def test_reference_or_quantity_is_not_filled_from_the_other_rule(value, other, reason):
    assert ambiguity._linked_reason(item(value), item(other)) == reason


def test_named_part_of_explicit_list_is_not_prefilled_as_exception():
    items = [
        dict(item("一般标题和正文都用英文。"), topic="报告翻译"),
        dict(item("翻译报告时标题保留中文。"), topic="报告标题"),
    ]
    request, _ = prepare(items, [(0, 1)])
    (check,) = json.loads(json.loads(request.body)["messages"][1]["content"])["checks"]
    assert check["scope"] == "?"
    assert not check["condition_quote"]


@pytest.mark.parametrize(
    "a,b,expected",
    [
        (
            dict(item("中文标题不用空格"), topic="讲义排版"),
            dict(item("讲义标题的单词后加空格"), topic="中文标题"),
            "",
        ),
        (item("每周讲 5。"), item("每周讲五个例子"), "missing_unit"),
        (
            item("Use the last example in the notes."),
            item("只用官方的案例"),
            "reference",
        ),
        (
            dict(item("阅读和写作的总安排为一天"), topic="工作日"),
            dict(item("阅读安排半天"), topic="计划"),
            "distribution",
        ),
    ],
)
def test_recheck_units_and_context_from_both_sides(a, b, expected):
    for left, right in [(a, b), (b, a)]:
        result = ambiguity.review(
            [left, right], [(0, 1)], [{"items": [0, 1], "relation": "conflict"}], {}
        )
        assert result[0].get("rule", "") == expected


def test_implicit_reference_to_an_unknown_default_is_not_a_base():
    request, _ = prepare(
        [item("Use my default order."), item("English first", "Weekly reports")],
        [(0, 1)],
    )
    assert not json.loads(json.loads(request.body)["messages"][1]["content"]).get(
        "checks"
    )


@pytest.mark.parametrize(
    "general,special,quote",
    [
        (
            dict(item("默认用列表"), topic="培训课件"),
            dict(item("新人培训课件用图表"), topic="课件格式"),
            "新人培训课件",
        ),
        (
            dict(item("Usually give Chinese first."), topic="Bilingual translation"),
            dict(item("翻译的术语表英文在前，中文在后。"), topic="翻译顺序"),
            "翻译的术语表",
        ),
        (
            dict(item("一般给三条建议"), topic="行程建议"),
            dict(item("只给一条建议"), topic="旅行建议"),
            "",
        ),
        (
            dict(item("表格通常加编号"), topic="格式"),
            dict(item("不加编号"), topic="报告标题"),
            "",
        ),
    ],
)
def test_check_true_context_instead_of_changed_terms(general, special, quote):
    for inputs in ([general, special], [special, general]):
        request, _ = prepare(inputs, [(0, 1)])
        (check,) = json.loads(json.loads(request.body)["messages"][1]["content"])[
            "checks"
        ]
        assert check["condition_quote"] == quote
        assert (check["scope"] == "subset") == bool(quote)


@pytest.mark.parametrize(
    "text,expected",
    [
        ("In replies to beginners do not give examples", "In replies to beginners"),
        ("For training notes include steps", "For training notes"),
        ("In meetings use short lists", "In meetings"),
    ],
)
def test_english_selector_stops_before_the_action(text, expected):
    request, _ = prepare([item("Usually include examples"), item(text)], [(0, 1)])
    (check,) = json.loads(json.loads(request.body)["messages"][1]["content"])["checks"]
    assert check["condition_quote"] == expected


def test_shared_attribute_and_overlapping_vs_separate_scenes():
    negative = item("只查阅汉语资料", "政策新闻")
    positive = item("只查阅英语资料", "海外新闻")
    review = ambiguity.review([positive, negative], [(0, 1)], [], {})
    assert review[0]["rule"] == "scope"
    positive["scene"] = "工作日新闻"
    negative["scene"] = "周末新闻"
    assert not ambiguity.review([positive, negative], [(0, 1)], [], {})


@pytest.mark.parametrize(
    "first,second,quote",
    [
        (
            dict(item("通常先举例"), topic="示例"),
            dict(item("给新人讲原理时先说明原理，最后给示例"), topic="示例"),
            "给新人讲原理时",
        ),
        (
            item("通常先列出来源", "市场研究"),
            item("先列出案例", "全球市场研究"),
            "全球市场研究",
        ),
        (
            dict(item("默认列出术语"), topic="教学笔记"),
            dict(item("教学笔记里不要说术语"), topic="术语"),
            "",
        ),
    ],
)
def test_nested_context_or_repeated_topic(first, second, quote):
    for inputs in ([first, second], [second, first]):
        request, _ = prepare(inputs, [(0, 1)])
        (check,) = json.loads(json.loads(request.body)["messages"][1]["content"])[
            "checks"
        ]
        assert check["condition_quote"] == quote


def test_greeting_position_does_not_change_the_audience():
    inputs = [
        dict(item("通常不用英文称呼"), topic="英文回复"),
        dict(item("英文回复开头用英文称呼"), topic="答复格式"),
    ]
    request, _ = prepare(inputs, [(0, 1)])
    (check,) = json.loads(json.loads(request.body)["messages"][1]["content"])["checks"]
    assert check["scope"] == "same"
    assert not check["condition_quote"]
    assert (
        ambiguity._linked_reason(item("清单保持在 10"), item("写十个术语"))
        == "missing_unit"
    )


def test_document_and_position_cannot_override_a_prohibition():
    base = dict(item("默认不要写背景"), topic="报告")
    variant = dict(item("列出背景", "报告"), topic="报告结尾")
    request, _ = prepare([base, variant], [(0, 1)])
    (check,) = json.loads(json.loads(request.body)["messages"][1]["content"])["checks"]
    assert check["scope"] == "same"
    assert not check["condition_quote"]
    assert (
        ambiguity._linked_reason(item("保留邮件原文的称呼"), item("用正式称呼"))
        == "reference"
    )


def test_teaching_material_retains_context_across_languages():
    for a, b in [
        ("Teaching notes", "入门教学笔记"),
        ("培训笔记", "Training notes for beginners"),
    ]:
        request, _ = prepare([item("默认用英文", a), item("用中文", b)], [(0, 1)])
        (check,) = json.loads(json.loads(request.body)["messages"][1]["content"])[
            "checks"
        ]
        assert check["scope"] == "subset"
        assert check["condition_quote"] == b
    assert (
        ambiguity._linked_reason(
            item("Use a length of 5 for the list of examples."), item("清单写五行")
        )
        == "missing_unit"
    )


def test_existing_travel_context_and_missing_unit_in_independent_verdict():
    for general, variant in (("旅行邮件", "旅游邮件"), ("旅游邮件", "旅行邮件")):
        inputs = [
            dict(item("通常用中文", general), topic="邮件"),
            dict(item(variant + "用法语"), topic="行程说明"),
        ]
        request, _ = prepare(inputs, [(0, 1)])
        (check,) = json.loads(json.loads(request.body)["messages"][1]["content"])[
            "checks"
        ]
        assert check["scope"] == "same"
        assert check["condition_quote"] == ""
    pair = [item("正文留出 3。"), item("正文用三个段落。")]
    assert ambiguity.review(pair, [(0, 1)], [], {})[0]["rule"] == "missing_unit"
    pair[1]["topic"] = "背景"
    assert not ambiguity.review(pair, [(0, 1)], [], {})


def test_no_more_is_a_bound_and_not_a_second_recipient():
    assert (
        ambiguity._linked_reason(
            item("Give one heading for the summary and no more"),
            item("小结要给三个小标题"),
        )
        == ""
    )
    assert (
        ambiguity._linked_reason(
            item("Use three references for the opening and the end"),
            item("开头和结尾分别引用三个来源"),
        )
        == "distribution"
    )


def test_explicit_indentation_and_relative_adjustment():
    fixed = item("段落开头只加一个空格")
    other = item("开头要缩进四个空格")
    assert ambiguity._linked_reason(fixed, other) == ""
    assert ambiguity._linked_reason(item("再加一个空格"), other) == "relative"
    assert not ambiguity.reason(item("在段落编号后面加两个空格再写正文"))
    assert ambiguity.reason(item("在段落编号后面再加两个空格")) == "relative"


@pytest.mark.parametrize("value", ["用笔记里的结尾做总结", "按上面正文的引用格式书写"])
def test_reference_in_pair_requires_the_source(value):
    items = [item(value), item("统一用编号")]
    assert ambiguity.review(items, [(0, 1)], [], {})[0]["rule"] == "reference"


def test_increment_needs_a_competing_total_for_the_same_object():
    change = item("加上两个小节")
    assert not ambiguity.reason(change)
    assert not ambiguity._linked_reason(change, item("正文用三个例子"))
    assert ambiguity._linked_reason(change, item("正文只写四个小节")) == "relative"
    assert (
        ambiguity._linked_reason(item("每段最多保留三"), item("每段保留两行"))
        == "missing_unit"
    )
    assert (
        ambiguity._linked_reason(
            item("Use the style of my previous outline"), item("分级编号")
        )
        == "reference"
    )


def test_first_person_default_is_not_a_qualifier_and_minutes_match_notes():
    broad = dict(item("我平时只做简短说明，不加示范", "课程"), topic="演示")
    assert "value" not in ds._contexts(broad)
    assert (
        ds._focus(broad, dict(broad, scene="入门课程", value="要保留示范")) == "scene"
    )
    assert comparison.qualifiers("会议纪要", products=True) == comparison.qualifiers(
        "meeting notes", products=True
    )


def test_title_and_body_are_distinct_targets():
    heading = dict(item("默认全部加粗"), topic="摘要标题")
    body = dict(item("不用加粗"), topic="摘要正文")
    assert ds._focus(heading, body) == "separate"
    assert ds._focus(body, heading) == "separate"
    assert ds._focus(dict(heading, topic="摘要"), body) != "separate"


def test_default_and_variant_can_end_in_the_same_english_condition():
    base = item("By default use red for reports.", "Teaching")
    variant = item("Use blue for reports", "Teaching")
    assert ds._focus(base, variant) == "same"
    assert not ds._new_condition(base, "For reports")
    assert ds._new_condition(base, "for weekly reports")
    assert ds._new_condition(
        dict(base, value="By default use red for reports and notes."), "for reports"
    )


def test_mode_at_start_is_a_condition_and_not_an_output_choice():
    base = item("默认用白色", "讲义")
    variant = item("深色模式下都用蓝色", "讲义")
    assert ds._focus(base, variant) == "value"
    assert ds._contexts(variant)["value"] == "深色模式下"
    assert "value" not in ds._contexts(item("只用深色模式", "讲义"))
    assert ambiguity.reason(item("再给两条意见")) == "relative"
    assert ambiguity.reason(item("按第二版的语气做总结")) == "reference"
    assert (
        ambiguity._linked_reason(item("用报告中的第一段引文"), item("只引用结论"))
        == "reference"
    )


def test_same_topic_can_still_have_a_more_specific_context():
    assert (
        ds._focus(
            item("Usually use red", "Travel"), item("Use blue", "Travel planning")
        )
        == "scene"
    )
    assert (
        ds._focus(item("默认上午讨论", "会议"), item("下午讨论", "每月会议")) == "scene"
    )
    assert (
        ds._focus(item("默认用蓝色", "演讲提纲"), item("用红色", "给新人的提纲"))
        == "overlap"
    )
    assert (
        ambiguity._linked_reason(item("用原文的例子解释主题"), item("给出两个例子"))
        == "reference"
    )


def test_context_cue_distinguishes_subtype_from_action_and_restatement():
    base = dict(item("默认先写结论"), topic="邮件")
    narrow = dict(item("先写理由"), topic="反馈邮件")
    assert ds._focus(base, narrow) == "topic"
    assert ds._focus(dict(base, value="反馈邮件默认先写结论"), narrow) != "topic"
    assert ds._contexts(item("英文文献先查原文"))["value"] == "英文文献"
    assert "value" not in ds._contexts(item("上午和下午的计划都列出"))
    assert "value" not in ds._contexts(item("只用英文查询文献"))


def test_numbered_reference_does_not_define_a_rule():
    assert ambiguity.reason(item("按第二个方案整理文献")) == "reference"
    assert not ambiguity.reason(item("列出两个方案并分别说明"))


@pytest.mark.parametrize("subject", ["研究报告的图表", "法语案例", "课程示例"])
def test_qualified_subject_preserves_exact_span(subject):
    assert ds._contexts(item(subject + "不要编号"))["value"] == subject


def test_repeated_period_in_value_keeps_new_scene():
    base = dict(item("通常在工作日安排阅读", "旅行"), topic="行程")
    variant = dict(item("不安排工作日阅读", "国内旅行"), topic="旅行计划")
    assert ds._focus(base, variant) == "scene"
    assert ds._focus(base, dict(variant, value="周末阅读")) == "separate"
    rule = dict(item("通常省略讲义标题的编号", "编号要求"), topic="周末教学")
    other = dict(item("讲义标题要有编号", "周末教学"), topic="编号要求")
    assert ds._focus(rule, other) == "same"


def test_global_ban_applies_to_named_position_but_not_another_scene():
    left, right = item("第一段给出标题。"), item("不要给出标题。")
    conflict = [{"relation": "conflict", "items": [0, 1]}]
    for pair in ([left, right], [right, left]):
        assert ambiguity.review(pair, [(0, 1)], conflict, {}) == conflict
        assert not ambiguity.review(pair, [(0, 1)], [], {(0, 1)})
    assert not ambiguity._position_under_ban(left, dict(right, scene="周报"))
    assert not ambiguity._position_under_ban(left, item("第二段不要给出标题。"))


def test_distinct_source_languages_do_not_create_a_spurious_overlap():
    a = dict(item("术语翻译成英文", "德语原文"), topic="文献翻译")
    b = dict(item("术语翻译成中文", "法语原文"), topic="文献翻译")
    assert not ambiguity.review([a, b], [(0, 1)], [], {})


def test_ordinal_is_not_a_quantity_to_distribute():
    a = dict(item("中英文的定义都放在第十一列", "资料对比"), topic="表格")
    b = dict(item("第十一列只写编号，不放定义"), topic="资料对比表格")
    assert not ambiguity._linked_reason(a, b)
    assert ambiguity._COUNT.search("定义分十一列").group() == "十一列"


def test_added_time_needs_a_baseline():
    assert ambiguity.reason(item("每月再安排一天阅读")) == "relative"
    assert not ambiguity.reason(item("每月安排一天阅读"))


def test_repeated_subject_and_position_are_not_new_conditions():
    broad = item("英文术语前默认只加一个空格", "课程讲义")
    assert ds._focus(broad, item("英文术语前不加空格", "阅读课程讲义")) == "scene"
    assert ds._contexts(item("给新人写邮件时结尾要写要求"))["value"] == "给新人写邮件时"
    assert "value" not in ds._contexts(item("背景写在开头，结论写在结尾"))


def test_explicit_location_and_mode_keep_their_original_scope():
    assert ds._contexts(item("在周报里不要用表格"))["value"] == "在周报里"
    assert ds._contexts(item("旅行报告原文都保留"))["value"] == "旅行报告原文"
    assert (
        ds._focus(item("默认深色模式用白色正文"), item("浅色模式里正文用黑色"))
        == "separate"
    )
    assert ambiguity.reason(item("按第一个方案安排")) == "reference"


def test_explicit_limits_are_not_references_or_unclear_distributions():
    assert not ambiguity._linked_reason(
        item("一个段落写四个结论"), item("四个结论都分段写，不要放在一段")
    )
    assert not ambiguity.reason(item("只给一个链接，不能有第二个"))
    assert ambiguity.reason(item("用第二个方案")) == "reference"
    assert ambiguity.reason(item("用第二版的报告标题")) == "reference"
    assert ds._contexts(item("入门课件的步骤只用白色背景"))["value"] == "入门课件的步骤"


def test_preserve_a_subject_before_calling_a_variant_narrower():
    assert (
        ds._focus(item("通常写一段", "代码课程"), item("写三段", "新人课程"))
        == "overlap"
    )
    assert (
        ds._focus(item("通常写一段", "实验演示"), item("写三段", "每周演示"))
        == "overlap"
    )
    assert (
        ds._focus(item("通常用口语", "旅行建议"), item("用正式语气", "旅行讨论建议"))
        == "scene"
    )
    assert (
        ds._focus(item("通常用口语", "旅行建议"), item("用正式语气", "旅行以外建议"))
        != "scene"
    )


def test_explicit_punctuation_and_upper_bound_keep_conflicting_evidence():
    assert not ambiguity.reason(item("段落后加一个句号"))
    assert not ambiguity.reason(item("只写两个建议，不给更多"))
    assert ambiguity.reason(item("段落后再加一个句号")) == "relative"
    assert ambiguity.reason(item("给更多链接")) == "relative"
    assert (
        ambiguity._linked_reason(item("标题改成十五"), item("标题写十五个字"))
        == "missing_unit"
    )


@pytest.mark.parametrize(
    "value",
    [
        "按讲义里用的颜色标记",
        "按原始资料的分类整理",
        "保留新闻原文的首句",
        "use the examples in the first list",
    ],
)
def test_linked_choice_depends_on_an_external_document(value):
    assert ambiguity._linked_reason(item(value), item("用黑色")) == "reference"


@pytest.mark.parametrize(
    "first,second",
    [
        ("先写定义，再写例子。", "把定义放在例子后面。"),
        ("示例代码在解释之前", "先给解释，再给示例代码。"),
        ("先写会议建议，后写结论。", "把结论放在会议建议前。"),
        ("解释放在示例代码后面。", "先给解释，再给示例代码。"),
    ],
)
def test_opposite_order_only_rechecks_explicit_same_context_alias(first, second):
    pair = [item(first), item(second)]
    alias = {
        "relation": "possible_alias",
        "items": [0, 1],
        "evidence": [{"item": 0}, {"item": 1}],
    }
    assert ambiguity.review(pair, [(0, 1)], [alias], {}) == [
        dict(alias, relation="conflict", rule="opposite_order")
    ]
    assert ambiguity.opposite_order(*reversed(pair))
    assert not ambiguity.opposite_order(item("不要" + first), item(second))
    assert not ambiguity.opposite_order(item(first, "会议"), item(second))
    assert not ambiguity.opposite_order(item(first), item(first))
    assert not ambiguity.review(pair, [(0, 1)], [], {})
    assert alias["relation"] == "possible_alias"


def test_equivalent_first_sentence_positions_and_distinct_contexts():
    left = dict(item("第一句只写标题", "课程演示"), topic="主题简介")
    right = dict(item("首句只写问题，不给标题"), topic="课程演示主题")
    assert not ambiguity._positional_scope(left, right)
    assert ambiguity._positional_scope(
        item("开头不用口语", "政策答复"), item("开头只用口语", "新人答复")
    )
    assert (
        ambiguity._linked_reason(item("按原始邮件的称呼回复"), item("不要称呼"))
        == "reference"
    )


@pytest.mark.parametrize(
    "source",
    [
        "用最后一版的顺序",
        "用原文的语气解释例子",
        "用报告里的第一段开场",
        "按第三个例子中的要求",
    ],
)
def test_external_reference_with_an_action_suffix(source):
    assert ambiguity.reason(item(source)) == "reference"
    assert not ambiguity.reason(item("用正式语气解释原文"))


def test_implicit_unit_and_intersecting_dimensions():
    assert (
        ambiguity._linked_reason(
            item("use 11 for the final example"), item("示例用十一个单词")
        )
        == "missing_unit"
    )
    assert (
        ambiguity._linked_reason(
            item("列出结论", "实验反馈"), item("不写结论", "英文反馈")
        )
        == "scope"
    )
    assert ambiguity.reason(item("按原始资料的判断依据写出结论")) == "reference"
    assert ambiguity.reason(item("只讲第二版的问题")) == "reference"


def test_positions_and_object_markers_do_not_imply_narrower_conditions():
    assert ds._focus(item("默认结尾用一句话"), item("在结尾用三句")) == "same"
    base = dict(item("默认清单放在最后", "课程"), topic="建议清单")
    other = dict(base, value="把建议清单放在开头")
    assert ds._focus(base, other) == "same"
    assert (
        ds._focus(item("通常保留标题", "正式报告"), item("不要标题", "每周报告"))
        == "overlap"
    )
    assert ambiguity.reason(item("以原文的结构整理链接")) == "reference"


@pytest.mark.parametrize(
    "phrase",
    [
        "用课程资料里的称呼",
        "按文献里的标题语言写",
        "只保留第一版的依据",
        "用课件的第一版定义",
    ],
)
def test_reference_identifies_a_document_but_not_the_requested_setting(phrase):
    assert ambiguity._linked_reason(item(phrase), item("只用英语")) == "reference"
    assert not ambiguity.reason(item("用英文写文献标题"))
    assert (
        ambiguity._linked_reason(item("翻译只给三十"), item("翻译只给三十个单词"))
        == "missing_unit"
    )


def test_referenced_source_is_distinct_from_an_explicit_unit_or_literal():
    assert (
        ambiguity._linked_reason(item("use 18 for the reading length"), item("十八页"))
        == "missing_unit"
    )
    for text in (
        "采用资料指定的分类规则",
        "采用实验指定的比较规则",
        "先看报告里的数据",
        "保持原文里的引用格式",
    ):
        assert ambiguity._linked_reason(item(text), item("只用表格")) == "reference"
    assert not ambiguity.reason(item("沿用原文的语言"))


@pytest.mark.parametrize(
    "value,expected",
    [
        ("专业课程的最后不要给问题", "专业课程的最后"),
        ("读书讨论开场给原文标题", "读书讨论开场"),
    ],
)
def test_qualified_subject_includes_position_but_stops_before_verb(value, expected):
    assert ds._contexts(item(value))["value"] == expected


def test_relative_quantities_and_explicit_external_references():
    assert ambiguity.reason(item("每周多看三个主题")) == "relative"
    assert ambiguity.reason(item("把讨论内容精简三句")) == "relative"
    assert not ambiguity.reason(item("把讨论内容精简到三句"))
    for value in ("只给第一段里的示例", "用读者指定的原文来源", "按章节里的示范写"):
        assert (
            ambiguity._linked_reason(item(value), item("只用官方来源")) == "reference"
        )


@pytest.mark.parametrize(
    "topic,modifier", [("会议讨论", "研究"), ("市场术语", "国内"), ("行动要求", "新人")]
)
def test_subject_can_reuse_topic_even_outside_known_document_types(topic, modifier):
    subject = modifier + topic
    base = dict(item("一般先写结论"), topic=topic)
    specific = dict(base, value=subject + "先写建议")
    assert ds._contexts(specific)["value"] == subject
    assert ds._focus(base, specific) == "value"
    assert "value" not in ds._contexts(dict(base, value="把" + topic + "写在开头"))


def test_external_template_is_not_a_known_setting():
    assert ambiguity.reason(item("按教学示范的方式排版")) == "reference"
    assert ambiguity.reason(item("引用文章的最后一句")) == "reference"
    assert not ambiguity.reason(item("引用文章时保留作者"))


def test_fixed_quantity_at_a_position_is_not_an_increment():
    assert not ambiguity.reason(item("末尾只加一条阅读建议"))
    assert ambiguity.reason(item("末尾再加一条阅读建议")) == "relative"
    assert not ambiguity._positional_scope(
        item("标题只用中文", "国内市场"), item("标题只用英文", "海外市场")
    )


def test_action_and_rephrased_modifier_do_not_invent_a_condition():
    for base, variant in (
        ("我默认跳过数据", "给我统计数据，不给摘要"),
        ("会后的邮件里通常不用图表", "会后邮件里要写图表"),
    ):
        x, y = item(base, "每月总结"), item(variant, "每月总结")
        assert ds._focus(x, y) not in ("topic", "scene", "value")
        assert "value" not in ds._contexts(y) or ds._focus(x, y) == "same"


def test_a_narrower_scene_can_preserve_the_same_qualifier_categories():
    base = dict(item("默认不附表", "培训"), topic="培训报告")
    variant = dict(item("必须附表", "写作培训"), topic="Training reports")
    assert ds._focus(base, variant) == "scene"


def test_missing_units_and_fixed_indentation_are_distinct():
    for fixed in ("标题前要加两个空格", "结尾需要加四个空格"):
        assert not ambiguity.reason(item(fixed))
    for unspecified in ("概述写三", "use 13 for my examples"):
        assert (
            ambiguity._linked_reason(item(unspecified), item("写三行"))
            == "missing_unit"
        )
    assert (
        ambiguity._linked_reason(
            item("保留全部", "英语讲义"), item("不保留", "实验讲义")
        )
        == "scope"
    )


def test_occasion_precedes_the_time_of_the_action():
    variant = item("出差旅行时下午要参观展馆")
    assert ds._contexts(variant)["value"] == "出差旅行时"
    assert "value" not in ds._contexts(item("不用清单，改成表格"))
    assert (
        ds._focus(item("通常只看文字", "Training"), item("看图片", "写作培训"))
        == "scene"
    )


def test_writing_and_audience_can_overlap_without_containment():
    assert (
        ds._focus(item("默认不要示例", "Writing"), item("只看示例", "新人培训"))
        == "overlap"
    )


def test_distinct_units_and_shared_allowed_choices_require_review():
    for x, y, reason in (
        ("最少读两页", "最多读六页", "options"),
        ("只用列表或表格", "只用表格或图表", "options"),
        ("写三个段落", "写三页", "units"),
        ("keep the length at 7", "要写七行", "missing_unit"),
    ):
        assert ambiguity._linked_reason(item(x), item(y)) == reason
    assert not ambiguity._overlapping_options("至少看三页", "最多看两页")


def test_recognized_ordinary_words_are_still_subject_to_disclosure_checks():
    assert ds.safe("报告编辑", "核对事实和已有观点")
    assert ds.safe("模型设计", "预览模型，检查尺寸")
    for text in (
        "个人地址",
        "个人邮箱",
        "当期预算1234567",
        "资源未知名字",
        "我的密码",
        "本次先写原稿",
    ):
        assert not ds.safe("设计", text)


def test_whole_ban_and_same_object_with_required_inclusion():
    whole = item("不要用英文单词")
    assert ambiguity._position_under_ban(whole, item("首句必须包含英文单词"))
    assert not ambiguity._position_under_ban(whole, item("首句不要带英文单词"))
    assert not ambiguity._position_under_ban(
        whole, item("首句必须包含英文单词", "周报")
    )
    assert not ambiguity._position_under_ban(whole, item("首句必须包含英文标题"))
    assert ambiguity._overlapping_options("至少给两条", "最多给五条")
    assert not ambiguity._overlapping_options("至少给六条", "最多给五条")


def test_introductory_task_is_not_a_new_condition():
    variant = dict(item("答复时不用正式语气", "教学"), topic="答复风格")
    assert "value" not in ds._contexts(variant)
    assert (
        ds._contexts(dict(variant, value="外出旅行时不用正式语气"))["value"]
        == "外出旅行时"
    )


@pytest.mark.parametrize(
    ("topic", "other", "scene"),
    [("paragraph", "paragraph", "first"), ("teaching", "notes", "teaching")],
)
def test_multiword_condition_cannot_cross_fields(topic, other, scene):
    base = dict(item("generally keep short"), topic=topic)
    variant = dict(item("use bold", scene), topic=other)
    request, groups = prepare([base, variant], [(0, 1)])
    payload = json.loads(json.loads(request.body)["messages"][1]["content"])
    clue = payload["checks"][0]
    assert clue["condition_quote"] in {"", scene, other}
    if clue["scope"] == "subset":
        groups[0, 1].update(scope="subset", condition_quote=clue["condition_quote"])
    assert parse(request, list(groups.values())).status == "ok"


def test_negative_default_in_specific_scope_matches_hint_and_validator():
    base = item("默认用中文")
    variant = item("不要默认用中文", "英文")
    request, groups = prepare([base, variant], [(0, 1)])
    payload = json.loads(json.loads(request.body)["messages"][1]["content"])
    clue = payload["checks"][0]
    assert (clue["scope"], clue["condition_quote"]) == ("subset", "英文")
    groups[0, 1].update(scope="subset", condition_quote="英文")
    result = parse(request, list(groups.values()))
    assert result.status == "ok"
    assert result.suggestions[0]["items"] == [0, 1]


@pytest.mark.parametrize(
    "a,b",
    [
        ("最多十五个字", "至少八个字"),
        ("用二十到三十行", "用25至35行"),
        ("给三到五个问题", "给五到六个问题"),
        ("只看原文或翻译", "只看翻译或摘要"),
    ],
)
def test_overlapping_allowed_sets_remain_for_review(a, b):
    assert ambiguity._overlapping_options(a, b)
    assert ambiguity._overlapping_options(b, a)


@pytest.mark.parametrize(
    "a,b",
    [
        ("最多十一个字", "至少十二个字"),
        ("二十到三十行", "三十一到三十三行"),
        ("用三到六个图表", "给五到七个问题"),
        ("只看原文或翻译", "只看图片或摘要"),
        ("用五到三行", "用四到六行"),
        ("最多十五个字", "最多15个字"),
    ],
)
def test_distinct_or_equivalent_bounds_not_marked_as_partial(a, b):
    assert not ambiguity._overlapping_options(a, b)


def test_missing_source_is_not_an_explicit_choice():
    assert ambiguity.reason(item("只用第二个方案中的步骤")) == "reference"
    assert ambiguity.reason(item("在第二个段落写出方案")) == ""


def test_ordinal_dependencies_and_fixed_punctuation():
    assert ambiguity.reason(item("采用第二版的提纲")) == "reference"
    assert ambiguity.reason(item("比原来多列出两个来源")) == "relative"
    assert not ambiguity.reason(item("段落末尾加一个句号"))
    assert ambiguity._overlapping_options("只给读者讲义或笔记", "只给课件或讲义")
    assert ambiguity._overlapping_options("只用正式的语气", "用口语或正式语气")
    assert not ambiguity._overlapping_options("禁止用红色或黑色", "只用黑色")
    assert (
        ambiguity._linked_reason(item("小结三十个单词"), item("Keep the summary at 30"))
        == "missing_unit"
    )


def test_temporal_and_subject_modifiers_keep_their_actual_scope():
    assert ds._focus(item("一般我周末不看原文"), item("工作日只看原文")) == "separate"
    assert (
        ds._focus(
            item("我平时下午不安排讨论", "市场课程"), item("上午安排讨论", "市场课程")
        )
        == "separate"
    )
    assert (
        ds._focus(item("演示计划通常不包含代码", "实验"), item("实验演示计划要有代码"))
        == "same"
    )


def test_references_are_distinct_from_prohibitions_and_explicit_order():
    for a, b in [
        ("不要引用案例中的数据", "引用时要列出案例数据"),
        ("把引用放在结论前面", "结论放在引用前面"),
    ]:
        pair = [item(a), item(b)]
        advice = {"relation": "conflict", "items": [0, 1], "evidence": []}
        assert (
            ambiguity.review(pair, [(0, 1)], [advice], {})[0]["relation"] == "conflict"
        )
    assert not ambiguity._depends_on_source("我默认用标题、链接的顺序")
    assert ambiguity._depends_on_source("请使用报告里的顺序")
    assert ambiguity.reason(item("按原始计划安排阅读")) == "reference"
    assert ds._contexts(item("入门课件需要有示例"))["value"] == "入门课件"


def test_subject_of_a_universal_prohibition_must_include_the_position():
    whole = item("正文一律不加粗")
    assert ambiguity._position_under_ban(whole, item("把正文第一句加粗"))
    assert not ambiguity._position_under_ban(whole, item("把标题第一句加粗"))
    assert not ambiguity._position_under_ban(whole, item("把正文第一句不要加粗"))
    assert ambiguity.reason(item("保留原始资料的段落顺序")) == "reference"
