"""Synthetic wire fixtures. Exercise the request and parser without a transport."""

import json

import pytest

from personal_open_platform.hub import comparison, deepseek


def item(value, scene=""):
    return {"topic": "排版", "value": value, "scene": scene}


def prepare(items, pairs, model=deepseek.MODEL):
    request = deepseek.prepare(items, pairs, structured=True, model=model)
    payload = json.loads(request.body)
    assert payload["temperature"] == 0
    assert payload["model"] == model
    sent = json.loads(payload["messages"][1]["content"])
    assert payload["messages"][0]["content"] == deepseek._instructions(sent)
    values = {row["id"]: row["value"] for row in sent["items"]}
    assert list(values.values()) == [items[i]["value"] for i in request.order]
    groups = {}
    for group in sent["groups"]:
        labels = group["items"]
        indices = sorted(request.order[label - 10] for label in labels)
        response = {"id": group["id"], "reviewed": labels}
        if len(labels) == 2:
            response.update(
                scope="same",
                effect="incompatible",
                quotes=[values[label] for label in labels],
                condition_quote="",
            )
        else:
            response["suggestions"] = []
        groups[indices[0], indices[-1]] = response
    assert set(groups) == set(pairs)
    return request, groups


def parse(request, groups, *, model=None, finish="stop", usage=None):
    envelope = {
        "model": model or request.model,
        "usage": usage
        or {"prompt_tokens": 11, "completion_tokens": 5, "total_tokens": 16},
        "choices": [
            {
                "finish_reason": finish,
                "message": {
                    "role": "assistant",
                    "content": json.dumps({"groups": groups}),
                },
            }
        ],
    }
    return deepseek._result(json.dumps(envelope).encode(), request)


@pytest.mark.parametrize(
    ("scope", "effect", "expected"),
    [
        ("same", "equivalent", "possible_alias"),
        ("same", "incompatible", "conflict"),
        ("same", "refine", "uncertain"),
        ("same", "unresolved", "uncertain"),
        ("special", "refine", "exception"),
        ("special", "incompatible", "exception"),
        ("special", "equivalent", "uncertain"),
        ("special", "unresolved", "uncertain"),
        ("overlap", "incompatible", "uncertain"),
        ("overlap", "refine", "uncertain"),
        ("unknown", "equivalent", "uncertain"),
        ("unknown", "independent", None),
        ("overlap", "independent", None),
        ("separate", "incompatible", None),
    ],
)
def test_scope_and_effect(scope, effect, expected):
    assert comparison.relation(scope, effect) == expected


@pytest.mark.parametrize("scene", ["演示", ""])
@pytest.mark.parametrize("general_side", [0, 1])
def test_exception_maps_order_and_condition(monkeypatch, scene, general_side):
    # Force each wire orientation rather than depending on a random shuffle.
    monkeypatch.setattr(
        deepseek.secrets.SystemRandom, "sample", lambda self, seq, n: sorted(seq)[:n]
    )
    specific = item("用绿色。" if scene else "演示时用绿色。", scene)
    items = [specific]
    items.insert(general_side, item("默认用蓝色。"))
    request, groups = prepare(items, [(0, 1)])
    group = groups[0, 1]
    group.update(
        scope="special",
        condition_quote=scene or "演示时",
    )
    result = parse(request, [group])
    assert result.status == "ok"
    (suggestion,) = result.suggestions
    order = [general_side, 1 - general_side]
    assert suggestion["relation"] == "exception"
    assert suggestion["items"] == order
    assert suggestion["evidence"] == [
        {"item": i, "field": "value", "start": 0, "end": len(items[i]["value"])}
        for i in order
    ]
    assert suggestion["condition"] == {
        "item": order[1],
        "field": "scene" if scene else "value",
        "start": 0,
        "end": len(group["condition_quote"]),
    }
    group["condition_quote"] = "演"
    assert parse(request, [group]).diagnostic == "condition_quote"
    group.update(
        scope="right_general" if general_side == 0 else "left_general",
        condition_quote=scene or "演示时",
    )
    assert parse(request, [group]).diagnostic == "relation"


def test_shared_item_crossing_conditions_independent_attribute_and_single_split():
    items = [
        item("用黑色。", "会议"),
        item("用红色。", "面向新人"),
        item("标题居中。", "会议"),
        item("标题居中，正文用蓝色。"),
    ]
    request, groups = prepare(items, [(0, 1), (0, 2), (3, 3)])
    groups[0, 1]["scope"] = "overlap"
    groups[0, 2]["effect"] = "independent"
    single = groups[3, 3]
    (label,) = single["reviewed"]
    evidence = [{"item": label, "quote": quote} for quote in ("正文用蓝色", "标题居中")]
    single["suggestions"] = [
        {"relation": "split", "items": [label], "evidence": evidence}
    ]
    output = sorted(groups.values(), key=lambda row: row["id"], reverse=True)
    result = parse(request, output)
    assert result.status == "ok"
    by_relation = {row["relation"]: row for row in result.suggestions}
    assert len(result.suggestions) == 2
    assert sorted(by_relation["uncertain"]["items"]) == [0, 1]
    assert by_relation["split"]["evidence"] == [
        {"item": 3, "field": "value", "start": 0, "end": 4},
        {"item": 3, "field": "value", "start": 5, "end": 10},
    ]
    evidence[1]["quote"] = "用蓝色"
    result = parse(request, output)
    assert result.status == "partial"
    assert result.failed_groups == {(3, 3): "split_overlap"}
    assert result.suggestions == [by_relation["uncertain"]]
    evidence[1].update(quote="标题居中", item=groups[0, 2]["reviewed"][0])
    assert parse(request, output).failed_groups == {(3, 3): "evidence_ids"}
    single["suggestions"] = []
    groups[0, 1].update(scope="special", condition_quote="会议")
    result = parse(request, output)
    assert result.failed_groups == {(0, 1): "exception_direction"}
    assert result.suggestions == []


def test_mixed_import_keeps_a_single_review_distinct_from_a_pair():
    items = [item("默认用中文"), item("用英文", "周报")]
    single, _ = prepare(items[1:], [(0, 0)])
    pair, _ = prepare(items, [(0, 1)])
    mixed, groups = prepare(items, [(0, 1), (1, 1)])
    for req in (single, mixed):
        prompt = json.loads(req.body)["messages"][0]["content"]
        assert "单项组只检查拆分" in prompt
        assert items[0]["value"] not in prompt
    assert json.loads(pair.body)["messages"][0]["content"] == comparison.CHECK
    groups[0, 1].update(scope="subset", condition_quote="周报")
    valid = parse(mixed, list(groups.values()))
    assert valid.status == "ok" and valid.suggestions[0]["relation"] == "exception"
    groups[1, 1].update(
        scope="same", effect="independent", condition_quote="", quotes=["用英文"]
    )
    failed = parse(mixed, list(groups.values()))
    assert failed.status == "partial" and failed.failed_groups == {(1, 1): "schema"}
    assert failed.suggestions == valid.suggestions


def test_pair_failure_isolated_but_invalid_group_ids_reject_batch():
    request, groups = prepare(
        [item("用绿色。"), item("用红色。"), item("用黑色。"), item("用蓝色。")],
        [(0, 1), (2, 3)],
    )
    good, bad = groups[0, 1], groups[2, 3]
    for change, code in [
        ({"reviewed": bad["reviewed"][::-1]}, "reviewed_ids"),
        ({"reviewed": good["reviewed"]}, "reviewed_ids"),
        ({"quotes": good["quotes"]}, "quote_not_found"),
        ({"quotes": bad["quotes"][::-1]}, "quote_not_found"),
        ({"quotes": [q[:-1] for q in bad["quotes"]]}, "quote_not_found"),
        ({"condition_quote": "会议"}, "condition_quote"),
        ({"effect": "conflict"}, "relation"),
        ({"scope": "narrow"}, "relation"),
        ({"extra": 5}, "schema"),
        (None, "missing_groups"),
    ]:
        result = parse(request, [good] if change is None else [bad | change, good])
        assert result.status == "partial"
        assert result.failed_groups == {(2, 3): code}
        (suggestion,) = result.suggestions
        assert suggestion["relation"] == "conflict"
        assert sorted(suggestion["items"]) == [0, 1]
    for wrong_id in (good["id"], 999, False):
        result = parse(request, [good, bad | {"id": wrong_id}])
        assert result.status == "invalid_output"
        assert result.diagnostic == "group_id"
        assert result.suggestions == []


def test_pro_reserve_rounding_truncation_and_model_mismatch():
    items = [item("用绿色。"), item("用红色。")]
    request, groups = prepare(items, [(0, 1)], deepseek.PRO)
    rows = list(groups.values())
    assert request.reserve == (len(request.body) + 128) * 9 + request.max_tokens * 27
    assert parse(request, rows).cost == 11 * 9 + 5 * 27
    usage = {
        "prompt_tokens": 11,
        "completion_tokens": 5,
        "total_tokens": 16,
        "prompt_cache_hit_tokens": 5,
        "prompt_cache_miss_tokens": 6,
    }
    result = parse(request, rows, usage=usage)
    assert result.status == "ok"
    assert result.cost == 6 * 9 + 2 + 5 * 27
    truncated = parse(request, rows, finish="length", usage=usage)
    assert truncated.status == "invalid_output"
    assert truncated.diagnostic == "truncated"
    assert truncated.cost == result.cost
    assert truncated.suggestions == []
    wrong_model = parse(request, rows, model=deepseek.MODEL)
    assert wrong_model.status == "usage_mismatch"
    assert wrong_model.cost is None
    assert wrong_model.suggestions == []
    for prompt, completion in [
        (request.input_bound + 1, 1),
        (1, request.max_tokens + 1),
    ]:
        exceeded = parse(
            request,
            rows,
            usage={
                "prompt_tokens": prompt,
                "completion_tokens": completion,
                "total_tokens": prompt + completion,
            },
        )
        assert exceeded.status == "usage_mismatch"
        assert exceeded.suggestions == []
    with pytest.raises(ValueError, match="unsupported_model"):
        prepare(items, [(0, 1)], "other")


@pytest.mark.parametrize(
    ("general", "specific", "condition"),
    [
        ("通常同时用蓝色。", "演示时用绿色。", "演示时"),
        ("平时用蓝色。", "周报时用绿色。", "周报时"),
        ("默认用蓝色。", "复盘文章先用绿色。", "复盘文章"),
        ("一般用蓝色。", "入门课程的要点不要用蓝色。", "入门课程的要点"),
        ("通常用蓝色。", "培训建议例外，改用绿色。", "培训建议"),
        ("Use a dark theme.", "Use a light theme for teaching.", "for teaching"),
        ("Use a dark theme.", "For teaching, use a light theme.", "For teaching"),
    ],
)
def test_structured_embedded_condition_roles(general, specific, condition):
    request, groups = prepare([item(general), item(specific)], [(0, 1)])
    group = groups[0, 1]
    group.update(scope="special", condition_quote=condition)
    result = parse(request, [group])
    assert result.status == "ok"
    advice = result.suggestions[0]
    assert advice["items"] == [0, 1]
    span = advice["condition"]
    assert specific[span["start"] : span["end"]] == condition
    group.update(
        scope="special",
        condition_quote="平时" if general.startswith("平时") else "蓝色",
    )
    assert parse(request, [group]).status == "invalid_output"


@pytest.mark.parametrize(
    ("a", "b", "claimed"),
    [
        ("回复邮件时用蓝色。", "回复问题时用绿色。", "回复问题时"),
        ("一律用蓝色。", "同时用绿色。", "同时"),
        ("一律用蓝色。", "有时用绿色。", "有时"),
    ],
)
def test_no_specific_condition_without_clear_scope(a, b, claimed):
    request, groups = prepare([item(a), item(b)], [(0, 1)])
    group = groups[0, 1]
    group.update(
        scope="special",
        condition_quote=claimed,
    )
    assert parse(request, [group]).status == "invalid_output"


@pytest.mark.parametrize("explicit", [False, True])
def test_topic_only_condition_needs_explicit_default_and_complete_topic(explicit):
    general = item("通常用绿色。" if explicit else "用绿色。")
    specific = dict(item("用蓝色。"), topic="演示排版")
    request, groups = prepare([specific, general], [(0, 1)])
    group = groups[0, 1]
    group.update(scope="special", condition_quote="演示排版")
    result = parse(request, [group])
    if not explicit:
        assert result.diagnostic == "exception_direction"
        return
    assert result.status == "ok"
    assert result.suggestions[0]["items"] == [1, 0]
    assert result.suggestions[0]["condition"] == {
        "item": 0,
        "field": "topic",
        "start": 0,
        "end": 4,
    }
    for wrong in ["演示", "排版", "用蓝色。"]:
        group["condition_quote"] = wrong
        assert parse(request, [group]).diagnostic == "condition_quote"


@pytest.mark.parametrize(
    "scope,narrow,valid",
    [
        ("报告", "月度报告", True),
        ("报告", "不写报告", False),
        ("报告", "讲义与报告", False),
        ("报告", "报告", False),
        ("报告", "讲义", False),
        ("Reports", "Weekly reports", True),
        ("Reports", "other reports", False),
        ("Reports", "reports and reports", False),
        ("Reports", "nonreports", False),
    ],
)
def test_nested_condition_requires_explicit_unambiguous_default(scope, narrow, valid):
    # Direct protocol fixture. The vocabulary filter is covered separately.
    data = {10: item("默认用黑色", scope), 11: item("用蓝色", narrow)}
    request = {
        "id": 0,
        "reviewed": [10, 11],
        "scope": "special",
        "effect": "incompatible",
        "quotes": ["默认用黑色", "用蓝色"],
        "condition_quote": narrow,
    }

    def read():
        return deepseek._pair_suggestion(request, [10, 11], data, {10: 1, 11: 0})

    if valid:
        result = read()
        assert result["items"] == [1, 0]
        assert result["condition"] == {
            "item": 0,
            "field": "scene",
            "start": 0,
            "end": len(narrow),
        }
        request["condition_quote"] = scope
        with pytest.raises(ValueError):
            read()
        request["condition_quote"] = narrow
        data[10]["value"] = request["quotes"][0] = "用黑色"
    with pytest.raises(ValueError):
        read()
