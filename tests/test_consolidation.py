"""Synthetic owner-only imports; no Host, production files or network required."""

import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor

import pytest

from personal_open_platform.hub import consolidation as c
from personal_open_platform.hub import memory
from personal_open_platform.hub.store import Fault, Host, Hub

OWNER = "import-test"


@pytest.fixture
def hub(tmp_path):
    return Hub(tmp_path)


def add(hub, rows, source="手机", **kw):
    return c.stage(hub, OWNER, json.dumps(rows), source=source, **kw)


def choose(group, choice="adopt", **fields):
    return {
        "group": group["id"],
        "revision": group["revision"],
        "choice": choice,
        **fields,
    }


def preview(hub, bid):
    return c.preview(hub, OWNER, bid)


def commit(hub, bid, *choices):
    return c.commit(hub, OWNER, bid, list(choices))


def host(hub, collection="个人"):
    hid, _ = hub.connect(OWNER, "合成测试")
    hub.grant(OWNER, hid, "collection", collection, ["read", "auto", "update"])
    return Host(hid, OWNER, "hub")


def save(hub, topic, value, **fields):
    return memory.manage(
        hub,
        OWNER,
        operation="save",
        collection="个人",
        topic=topic,
        value=value,
        **fields,
    )


def remove(hub, result):
    memory.manage(
        hub, OWNER, operation="delete", mid=result["id"], version=result["version"]
    )


def original(value, day):
    return {
        "topic": "周报开头",
        "value": value,
        "time_basis": "owner",
        "expressed_at": day,
        "timezone": "Asia/Shanghai",
    }


@pytest.mark.parametrize("reverse", [False, True])
@pytest.mark.parametrize("existing", [False, True])
def test_source_order_time_scenes_replay_and_private_default(hub, reverse, existing):
    h = host(hub)
    if existing:
        save(hub, "旅行", "留白")
    rows = [
        original("结论", "2026-01-05"),
        original("风险", "2026-01-07"),
        {"topic": "周报开头", "scene": "培训讲义", "value": "案例"},
        {"topic": "旅行", "value": "留白"},
        {"topic": "版式", "value": "单栏", "changed": 1},
        {"topic": "版式", "value": "双栏", "changed": 10000},
    ]
    if reverse:
        rows.reverse()
    bid = add(hub, rows)
    add(hub, [{"topic": "旅行", "value": "留白"}], "旧电脑", batch=bid)
    view = preview(hub, bid)
    groups = {g["topic"]: g for g in view["groups"]}
    assert {k: g["status"] for k, g in groups.items()} == {
        "周报开头": "ready",
        "周报开头（培训讲义）": "ready",
        "旅行": "duplicate" if existing else "ready",
        "版式": "conflict",
    }
    assert groups["周报开头"]["proposed"]["value"] == "风险"
    assert len(groups["旅行"]["candidates"]) == 2
    assert all(
        g["hosts"][0]["rights"] == ["auto", "read", "update"] for g in groups.values()
    )
    choices = [choose(g) for g in groups.values()]
    results = commit(hub, bid, *choices)
    assert sorted(r["status"] for r in results) == sorted(
        [
            "saved",
            "saved",
            "unchanged" if existing else "saved",
            "owner_confirmation_required",
        ]
    )
    assert results == commit(hub, bid, *choices)
    with hub.db() as db:
        assert memory.find(db, OWNER, "个人", "周报开头")["value"] == "风险"
        assert (
            memory.find(db, OWNER, "个人", "周报开头", scene="培训讲义")["value"]
            == "案例"
        )
        assert not memory.find(db, OWNER, "个人", "版式")
        assert db.execute("SELECT count(*) FROM history").fetchone()[0] == 3
    assert not memory.recall(hub, h, "周报开头")["matches"]
    conflict = preview(hub, bid)["groups"][0]
    selected = next(r for r in conflict["candidates"] if r["value"] == "单栏")
    commit(hub, bid, choose(conflict, selected["id"], share=True))
    assert memory.recall(hub, h, "版式")["matches"][0]["value"] == "单栏"
    assert preview(hub, bid)["sources"][1]["parts"] == 1
    replay = preview(hub, add(hub, rows))
    assert not replay["groups"]
    assert replay["sources"][0]["counts"] == {"reused": 6}


@pytest.mark.parametrize(
    "changes",
    [
        {"timezone": ""},
        {"timezone": "Unverified"},
        {"expressed_at": "2026-01-07T23:30:00+08:00"},
        {"time_basis": "file_modified"},
        {"expressed_at": ""},
        {"expressed_at": "2026-01-07"},
        {"expressed_at": "2026-01-08T01:00:00+05:00"},
    ],
)
def test_uncertain_clocks_do_not_select_a_winner(hub, changes):
    item = {**original("风险", "2026-01-08"), **changes}
    group = preview(hub, add(hub, [original("结论", "2026-01-07"), item]))["groups"][0]
    assert group["status"] == "conflict" and group["proposed"] is None


def test_sensitive_secret_exclusions_and_split_have_distinct_outcomes(hub):
    h = host(hub)
    bid = c.stage(
        hub,
        OWNER,
        "旅行｜留白\n\n密码｜不入库甲\n住址｜不入库乙\n写作｜这次仅写失效稿\n衣物｜在原处处理",
        source="来源",
        lines=True,
    )
    add(
        hub,
        [
            {"topic": "外观", "value": "不入库丙", "aliases": ["密钥"]},
            {
                "topic": "交流",
                "value": "不入库丁",
                "timezone": "api_key",
                "expressed_at": "2026-01-01",
            },
        ],
        batch=bid,
    )
    c.stage(hub, OWNER, "", source="不可取得", missing=True, batch=bid)
    draft = preview(hub, bid)
    assert [r["line"] for r in draft["rows"][:5]] == [1, 3, 4, 5, 6]
    assert draft["sources"][-1]["counts"] == {"unknown": 1}
    first, _, sensitive, _, service, *_ = draft["rows"]
    c.edit(hub, OWNER, bid, first["id"], 1, action="split", topic="出行", value="散步")
    c.edit(hub, OWNER, bid, service["id"], 1, action="service")
    with hub.db() as db:
        dump = "".join(db.iterdump())
        assert not any(
            word in dump
            for word in ("不入库", "失效稿", "在原处处理", "密钥", "api_key")
        )
        assert {r["value"] for r in c.materials(db, OWNER, bid)} == {"留白", "散步"}
        assert c.materials(db, "unrelated", bid) == []
    summary = preview(hub, bid)["sources"][0]
    assert (summary["originals"], summary["parts"]) == (5, 6)
    args = {"collection": "个人", "topic": "住址", "value": "新的合成值"}
    with pytest.raises(Fault, match="owner_confirmation_required"):
        c.confirm_sensitive(hub, OWNER, bid, sensitive["id"], 1, **args)
    c.confirm_sensitive(hub, OWNER, bid, sensitive["id"], 1, confirmed=True, **args)
    assert not memory.recall(hub, h, "住址")["matches"]
    with hub.db() as db:
        assert memory.find(db, OWNER, "个人", "住址")["sensitive"]
        assert len(c.materials(db, OWNER, bid)) == 2


def test_atomic_failure_isolated_and_concurrent_resubmit(hub):
    bid = add(
        hub,
        [
            {"topic": "文档", "value": "简练"},
            {"topic": "文档", "value": "简练"},
            {"topic": "饮食", "value": "清淡"},
        ],
    )
    group, other = preview(hub, bid)["groups"]
    broken = group["candidates"][1]["id"]
    with hub.db(True) as db:
        db.execute(f"""CREATE TRIGGER simulated BEFORE UPDATE OF gid ON import_items
           WHEN new.id='{broken}' BEGIN SELECT RAISE(ABORT,'simulated'); END""")
    result = commit(hub, bid, choose(group), choose(other))
    assert [r["status"] for r in result] == ["group_failed", "saved"]
    with hub.db(True) as db:
        assert not memory.find(db, OWNER, "个人", "文档")
        assert db.execute("SELECT count(*) FROM history").fetchone()[0] == 1
        assert db.execute("SELECT count(*) FROM memory_changes").fetchone()[0] == 1
        db.execute("DROP TRIGGER simulated")
    assert preview(hub, bid)["sources"][0]["counts"]["failed"] == 2
    with ThreadPoolExecutor(2) as pool:
        a, b = pool.map(lambda _: commit(hub, bid, choose(group)), range(2))
    assert a == b and a[0]["effective"]
    with hub.db() as db:
        assert db.execute("SELECT count(*) FROM history").fetchone()[0] == 2
        assert not db.execute("PRAGMA foreign_key_check").fetchall()


def test_preview_bound_to_target_revision_permissions_and_origin(hub):
    h = host(hub)
    item = save(hub, "标题", "结论")
    row = {"topic": "标题", "value": "风险", "source_id": "original"}
    bid = add(hub, [row])
    group = preview(hub, bid)["groups"][0]
    assert group["status"] == "overwrite"
    selection = choose(group, group["candidates"][0]["id"])
    assert c.commit(hub, "unrelated", bid, [selection])[0]["status"] == "unknown_batch"
    hub.grant(OWNER, h.id, "memory", item["id"], [])
    assert commit(hub, bid, selection)[0]["status"] == "stale_preview"
    group = preview(hub, bid)["groups"][0]
    assert group["hosts"][0]["rights"] == []
    add(hub, [{**row, "value": "另一个来源修订"}])
    assert commit(hub, bid, choose(group, "current"))[0]["status"] == "stale_preview"
    group = preview(hub, bid)["groups"][0]
    newer = save(hub, "标题", "更正", mid=item["id"], version=1)
    assert commit(hub, bid, choose(group, "current"))[0]["status"] == "stale_preview"
    group = preview(hub, bid)["groups"][0]
    selection = choose(group, group["candidates"][0]["id"], share=True)
    result = commit(hub, bid, selection)[0]
    assert result["version"] == newer["version"] + 1 and result["value"] == "风险"
    assert not memory.recall(hub, h, "标题")["matches"]
    with hub.db() as db:
        undo = memory.undo_preview(db, OWNER, result["change"])
    memory.undo(hub, OWNER, result["change"], undo["revision"])
    assert commit(hub, bid, selection)[0]["status"] == "undone"
    with hub.db() as db:
        restored = memory.find(db, OWNER, "个人", "标题")
        assert restored["value"] == "更正" and restored["version"] == 4
        assert not memory.rights(db, h, restored)


def test_edit_discard_defer_and_alias_conflict(hub):
    bid = add(
        hub,
        [
            {"topic": "周报", "value": "先写结论", "aliases": ["周记"]},
            {"topic": "周记", "value": "先列风险"},
        ],
    )
    initial = preview(hub, bid)
    assert all(g["status"] == "blocked" for g in initial["groups"])
    first, second = initial["rows"]
    c.edit(hub, OWNER, bid, second["id"], 1, action="project")
    group = preview(hub, bid)["groups"][0]
    commit(hub, bid, choose(group, "defer"))
    assert preview(hub, bid)["groups"][0]["status"] == "deferred"
    c.edit(hub, OWNER, bid, first["id"], 1, value="先写成果")
    assert commit(hub, bid, choose(group))[0]["status"] == "stale_preview"
    with hub.db() as db:
        assert c.materials(db, OWNER, bid)[0]["revision"] == 2
    draft = preview(hub, bid)
    save(hub, "周记", "先讲要点")
    assert commit(hub, bid, choose(draft["groups"][0]))[0]["status"] == "stale_preview"
    assert preview(hub, bid)["groups"][0]["status"] == "blocked"
    with pytest.raises(Fault, match="stale_preview"):
        c.discard(hub, OWNER, bid, initial["revision"])
    c.discard(hub, OWNER, bid, draft["revision"])
    assert c.batches(hub, OWNER) == []
    with hub.db() as db:
        assert not c.materials(db, OWNER, bid)
        assert "先写成果" not in "".join(db.iterdump())


@pytest.mark.parametrize("fmt", ["pop.memory/1", "pop.memory/2"])
def test_old_package_delete_and_rebuild(hub, fmt):
    h = host(hub)
    entry = save(hub, "文风", "合成偏好甲")
    memory.configure(hub, OWNER, entry["id"], 1, 0, aliases=["用语"])
    bundle = memory.export_memories(hub, OWNER, [entry["id"]], format=fmt)
    draft = add(hub, bundle)
    old = preview(hub, draft)["groups"][0]
    remove(hub, entry)
    with hub.db() as db:
        dump = "".join(db.iterdump())
        assert not any(word in dump for word in ("合成偏好甲", "用语", entry["id"]))
    assert commit(hub, draft, choose(old))[0]["status"] == "stale_preview"
    bid = add(hub, bundle)
    (group,) = preview(hub, bid)["groups"]
    assert group["status"] == "rebuild"
    assert commit(hub, bid, choose(group))[0]["status"] == "owner_confirmation_required"
    selected = group["candidates"][0]["id"]
    assert (
        commit(hub, bid, choose(group, selected))[0]["status"]
        == "owner_confirmation_required"
    )
    result = commit(hub, bid, choose(group, selected, rebuild=True))[0]
    assert result["id"] != entry["id"]
    assert not memory.recall(hub, h, "文风")["matches"]
    remove(hub, result)
    with hub.db() as db:
        dump = "".join(db.iterdump())
        assert not any(
            word in dump for word in ("合成偏好甲", "用语", entry["id"], result["id"])
        )


def test_v2_portable_scene_alias_and_rebuild_in_empty_library(hub, tmp_path):
    entry = save(hub, "文风（培训）", "多用案例")
    memory.configure(
        hub, OWNER, entry["id"], 1, 0, aliases=["讲课方式"], scene="培训", base="文风"
    )
    bundle = memory.export_memories(hub, OWNER, [entry["id"]], format="pop.memory/2")
    dest = Hub(tmp_path / "target")
    h = host(dest)
    bid = add(dest, bundle)
    g = preview(dest, bid)["groups"][0]
    selected = g["candidates"][0]["id"]
    remove(hub, entry)
    result = commit(dest, bid, choose(g, selected, rebuild=True, share=True))[0]
    assert result["id"] != entry["id"]
    with dest.db() as db:
        assert (
            memory.find(db, OWNER, "个人", "讲课方式", scene="培训")["id"]
            == result["id"]
        )
    assert memory.recall(dest, h, "培训文风")["matches"][0]["value"] == "多用案例"


def test_empty_slot_snapshot_and_split_cannot_lift_restrictions(hub):
    h = host(hub)
    bid = add(hub, [{"topic": "标题", "value": "结论"}])
    g = preview(hub, bid)["groups"][0]
    entry = save(hub, "标题", "先谈风险")
    assert commit(hub, bid, choose(g))[0]["status"] == "stale_preview"
    hub.grant(OWNER, h.id, "memory", entry["id"], [])
    source = add(hub, [{"topic": "标题", "value": "分栏"}])
    row = preview(hub, source)["rows"][0]
    c.edit(
        hub, OWNER, source, row["id"], 1, action="split", topic="格式", value="项目符号"
    )
    group = preview(hub, source)["groups"][1]
    assert group["private_only"]
    commit(hub, source, choose(group, share=True))
    assert not memory.recall(hub, h, "格式")["matches"]
    bid = add(hub, [{"topic": "随笔", "value": "精炼"}])
    g = preview(hub, bid)["groups"][0]
    with sqlite3.connect(hub.path) as db:
        c.invalidate_snapshot(db)
    assert commit(hub, bid, choose(g))[0]["status"] == "stale_preview"


def test_bundle_limits_and_relationship_validation(hub):
    for invalid in (
        {"format": "pop.memory/3", "items": []},
        {"format": "pop.memory/2", "items": [{}]},
        [{}] * 501,
    ):
        with pytest.raises(Fault, match="invalid_bundle"):
            add(hub, invalid)
    with pytest.raises(Fault, match="file_too_large"):
        c.stage(hub, OWNER, "x" * 1_000_001, lines=True)
    broken = {
        "format": "pop.memory/2",
        "entries": [
            {"topic": "格式", "value": "简洁", "aliases": ["其他"]},
            {
                "topic": "开头",
                "value": "结论",
                "scene": "月报",
                "base": "",
                "expires": None,
                "aliases": [],
            },
        ],
    }
    assert not preview(hub, add(hub, broken))["groups"]


def test_deferred_deadline_and_new_daily_evidence(hub, monkeypatch):
    baseline = save(hub, "开篇", "先列问题")
    batch = add(
        hub,
        [{"topic": "开篇", "value": "列风险"}, {"topic": "开篇", "value": "列结果"}],
    )
    group = preview(hub, batch)["groups"][0]
    assert group["status"] == "conflict"
    clock = c.now()
    week = 7 * 86400
    commit(hub, batch, choose(group, "defer", until=clock + week))
    assert preview(hub, batch)["groups"][0]["status"] == "deferred"
    monkeypatch.setattr(c, "now", lambda: clock + week)
    group = preview(hub, batch)["groups"][0]
    assert group["status"] == "conflict"
    commit(hub, batch, choose(group, "defer"))
    save(hub, "开篇", "列风险", mid=baseline["id"], version=1)
    resolved = preview(hub, batch)["groups"][0]
    assert (
        resolved["status"] == "duplicate" and resolved["proposed"]["value"] == "列风险"
    )
    result = commit(hub, batch, choose(resolved))[0]
    assert result["status"] == "unchanged" and result["version"] == 2


def test_timestamp_only_copy_cannot_outvote_an_original_or_revive_undo(hub):
    a = {**original("结论", "2026-01-05"), "source_id": "one"}
    b = {**original("风险", "2026-01-07"), "source_id": "two"}
    copy = {
        "topic": "周报开头",
        "value": "结论",
        "source_id": "one",
        "changed": 9_000_000_000,
    }
    batch = add(hub, [a, b, copy])
    group = preview(hub, batch)["groups"][0]
    saved = commit(hub, batch, choose(group))[0]
    assert saved["value"] == "风险"
    with hub.db() as db:
        undo = memory.undo_preview(db, OWNER, saved["change"])
    memory.undo(hub, OWNER, saved["change"], undo["revision"])
    replay = preview(hub, add(hub, [a, b, copy]))
    assert replay["groups"][0]["status"] == "rebuild"
    assert (
        commit(hub, replay["id"], choose(replay["groups"][0]))[0]["status"]
        == "owner_confirmation_required"
    )


def test_expired_host_not_in_preview_cannot_gain_later_access(hub):
    active = host(hub)
    expired = host(hub)
    with hub.db(True) as db:
        db.execute("UPDATE hosts SET expires=0 WHERE id=?", (expired.id,))
    batch = add(hub, [{"topic": "风格", "value": "简洁"}])
    group = preview(hub, batch)["groups"][0]
    assert len(group["hosts"]) == 1
    with hub.db(True) as db:
        db.execute("UPDATE hosts SET expires=expires+100 WHERE id=?", (active.id,))
    assert commit(hub, batch, choose(group, share=True))[0]["effective"]
    with hub.db(True) as db:
        db.execute("UPDATE hosts SET expires=? WHERE id=?", (c.now() + 100, expired.id))
    assert memory.recall(hub, active, "风格")["matches"]
    assert not memory.recall(hub, expired, "风格")["matches"]


@pytest.mark.parametrize(
    ("relation", "decision"),
    [
        ("possible_alias", "edit"),
        ("conflict", "keep"),
        ("split", "exclude"),
    ],
)
def test_validated_advice_blocks_stale_bulk_and_fresh_preview(
    hub, monkeypatch, relation, decision
):
    from personal_open_platform.hub import semantic

    old = save(hub, "周报开头", "先报结论")
    batch = add(
        hub,
        [
            {"topic": "回答顺序", "value": "把答案放在最前面"},
            {"topic": "语言", "value": "英文"},
        ],
    )
    pending, independent = preview(hub, batch)["groups"]
    draft = pending["candidates"][0]
    key = "d:" + draft["id"]
    with hub.db(True) as db:
        assert not c.materials(db, OWNER, batch, only=[])
        (material,) = c.materials(db, OWNER, batch, only=[draft["id"]])
        assert material["topic"] == draft["topic"]
        catalog = semantic._catalog(db, OWNER, batch)
        keys = [key] if relation == "split" else [key, "m:" + old["id"]]
        refs = {k: catalog[k]["stamp"] for k in keys}
        selection = {
            "ids": keys,
            "known": [],
            "exclude": [],
            "pinned": refs,
            "future": False,
            "collections": [],
        }
        db.execute(
            """INSERT INTO model_scopes(id,owner,account,model,batch,selection,cap,state,created)
                    VALUES('scope',?,'simulated','fixture',?,?,1,'done',1)""",
            (OWNER, batch, json.dumps(selection)),
        )
        # Inject the local validated form from a completed, simulated analysis.
        semantic._record(
            db,
            None,
            "scope",
            refs,
            {
                "relation": relation,
                "items": list(range(len(keys))),
                "evidence": [
                    {"item": 0, "field": "value", "start": 0, "end": 3},
                    {
                        "item": len(keys) - 1,
                        "field": "value",
                        "start": 3 if relation == "split" else 0,
                        "end": 5 if relation == "split" else 4,
                    },
                ],
            },
        )
        advice = next(semantic._advice(db, OWNER))
    # A response can land after the form was rendered. No refresh is needed
    # to protect the stale form, and unrelated groups may still complete.
    assert [
        r["status"] for r in commit(hub, batch, choose(pending), choose(independent))
    ] == ["stale_preview", "saved"]
    advice_calls = []
    original = semantic._advice

    def count(*args, **kw):
        advice_calls.append(1)
        return original(*args, **kw)

    monkeypatch.setattr(semantic, "_advice", count)
    blocked = preview(hub, batch)["groups"][0]
    assert len(advice_calls) == 1
    assert (
        blocked["status"] == "blocked"
        and blocked["suggestions"] == [relation]
        and "revision" not in blocked
    )
    semantic.review_advice(hub, OWNER, advice["id"], "defer")
    assert preview(hub, batch)["groups"][0]["status"] == "blocked"
    with hub.db() as db:
        assert not memory.find(db, OWNER, "个人", "回答顺序")
    if decision == "keep":
        semantic.review_advice(hub, OWNER, advice["id"], "keep")
        fresh = preview(hub, batch)["groups"][0]
        assert fresh["status"] == "ready"
        assert commit(hub, batch, choose(pending))[0]["status"] == "stale_preview"
        assert commit(hub, batch, choose(fresh))[0]["effective"]
    elif decision == "edit":
        c.edit(
            hub,
            OWNER,
            batch,
            draft["id"],
            1,
            topic="周报开头",
            value="先报结论",
            aliases=["回答顺序"],
        )
        fresh = preview(hub, batch)["groups"][0]
        assert fresh["status"] == "overwrite"
        assert commit(hub, batch, choose(fresh, draft["id"]))[0]["id"] == old["id"]
        with hub.db() as db:
            assert memory.find(db, OWNER, "个人", "回答顺序")["id"] == old["id"]
            assert db.execute("SELECT count(*) FROM memories").fetchone()[0] == 2
    else:
        c.edit(hub, OWNER, batch, draft["id"], 1, action="exclude")
        assert not preview(hub, batch)["groups"]
    with hub.db() as db:
        assert not list(semantic._advice(db, OWNER))


def test_undo_only_added_provenance_keeps_current_version(hub):
    entry = save(hub, "写作", "使用短句")
    rows = [{"topic": "写作", "value": "使用短句"}]
    batch = add(hub, rows)
    selected = choose(preview(hub, batch)["groups"][0])
    result = commit(hub, batch, selected)[0]
    assert result["status"] == "unchanged" and result["id"] == entry["id"]
    with hub.db() as db:
        undo = memory.undo_preview(db, OWNER, result["change"])
    memory.undo(hub, OWNER, result["change"], undo["revision"])
    assert commit(hub, batch, selected)[0]["status"] == "undone"
    with hub.db() as db:
        assert memory.find(db, OWNER, "个人", "写作")["version"] == 1
        assert db.execute("SELECT count(*) FROM history").fetchone()[0] == 1
    assert preview(hub, add(hub, rows))["groups"][0]["status"] == "duplicate"
