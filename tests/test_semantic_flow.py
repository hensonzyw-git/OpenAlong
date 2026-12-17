"""Exercise owner selection -> worker -> mock HTTP -> private evidence in a new Hub."""

import asyncio
import json
from itertools import combinations_with_replacement

import httpx
import pytest
from fastapi.testclient import TestClient

from personal_open_platform.hub import admin, consolidation, deepseek, memory, semantic
from personal_open_platform.hub.store import Fault, Hub

OWNER = "fixture-owner"
FIRST = ("周报开头", "先报结论")
LAST = ("回答顺序", "把答案放在最前面")


def assert_alias(advice):
    # Alias pairs follow the shuffled wire order. Each quote must still match
    # the corresponding item, unlike exceptions which also have fixed roles.
    assert advice["relation"] == "possible_alias"
    assert sorted(
        (item["topic"], quote)
        for item, quote in zip(advice["items"], advice["quotes"], strict=True)
    ) == sorted([FIRST, LAST])


class Flow:
    def __init__(self, path):
        self.hub = Hub(path)
        self.now = 1797321600
        self.calls = []
        self.in_flight = None
        self.error = None
        client = deepseek.DeepSeek(
            "fixture", transport=httpx.MockTransport(self.respond), clock=self.clock
        )
        self.worker = semantic.Organizer(
            self.hub, OWNER, "fixture-billing", client, self.clock
        )
        self.hub.organizer = self.worker

    def clock(self):
        return self.now

    def save(self, topic, value, *, owner=OWNER, **kwargs):
        result = memory.manage(
            self.hub,
            owner,
            operation="save",
            collection="个人",
            topic=topic,
            value=value,
            **kwargs,
        )
        return "m:" + result["id"]

    def approve(self, **selection):
        preview = self.worker.preview(cap=20_000_000, monthly=30_000_000, **selection)
        return self.worker.approve(preview["payload"], preview["proof"])

    def drain(self, weeks=0):
        self.now += weeks * semantic.WEEK

        async def run():
            while await self.worker.step():
                assert len(self.calls) < 500

        asyncio.run(run())

    def advice(self):
        with self.hub.db() as db:
            return list(semantic._advice(db, OWNER))

    def tasks(self):
        with self.hub.db() as db:
            return [
                dict(r) for r in db.execute("SELECT * FROM model_tasks ORDER BY rowid")
            ]

    def respond(self, request):
        assert str(request.url) == deepseek.ENDPOINT
        wire = json.loads(json.loads(request.content)["messages"][1]["content"])
        self.calls.append(wire)
        items = {item["id"]: item for item in wire["items"]}
        groups = []
        for group in wire["groups"]:
            ids = group["items"]
            result = {"id": group["id"], "reviewed": ids}
            groups.append(result)
            if len(ids) == 1:
                result["suggestions"] = []
                continue
            result.update(
                scope="separate",
                effect="independent",
                quotes=[items[i]["value"] for i in ids],
                condition_quote="",
            )
            if FIRST[0] in {items[i]["topic"] for i in ids}:
                _, b = sorted(ids, key=lambda i: items[i]["topic"] != FIRST[0])
                if scene := items[b]["scene"]:
                    result.update(
                        scope="special",
                        effect="refine",
                        condition_quote=scene,
                    )
                elif items[b]["topic"] == LAST[0]:
                    result.update(scope="same", effect="equivalent")
        if self.in_flight:
            self.in_flight()
        if self.error == "fabricated":
            groups[0]["reviewed"] = [99]
        elif self.error == "fabricated_pair":
            (pair,) = (g for g in groups if len(g["reviewed"]) == 2)
            pair["quotes"][0] = "伪造的引用"
        elif self.error == "duplicate_group":
            groups.append(groups[0])
        message = {"role": "assistant", "content": json.dumps({"groups": groups})}
        response = {
            "model": deepseek.MODEL,
            "choices": [{"message": message, "finish_reason": "stop"}],
        }
        if self.error != "no_usage":
            response["usage"] = {
                "prompt_tokens": 200,
                "completion_tokens": 100,
                "total_tokens": 300,
            }
        return httpx.Response(200, json=response)


@pytest.fixture
def flow(tmp_path, monkeypatch):
    def offline(*args, **kwargs):
        pytest.fail("unexpected real transport")

    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", offline)
    return Flow(tmp_path)


def test_weekly_cross_block_comparisons_without_lexical_overlap(flow):
    assert not set("".join(FIRST)).intersection("".join(LAST))
    rows = [FIRST, *[(f"汇报顺序{i}", f"先列重点{i}") for i in range(1, 99)], LAST]
    for topic, value in rows:
        flow.save(topic, value)
    flow.approve(collections=["个人"])
    flow.drain()
    assert not flow.calls
    flow.drain(weeks=1)
    sent = []
    for wire in flow.calls:
        topics = {x["id"]: x["topic"] for x in wire["items"]}
        assert len(topics) <= 16 and len(wire["groups"]) <= deepseek.MAX_GROUPS
        sent.extend(frozenset(topics[i] for i in g["items"]) for g in wire["groups"])
    assert len(sent) == len(set(sent)) == 5050
    assert set(sent) == {
        frozenset(pair)
        for pair in combinations_with_replacement([topic for topic, _ in rows], 2)
    }
    (advice,) = flow.advice()
    assert_alias(advice)
    calls = len(flow.calls)
    flow.drain(weeks=1)
    assert len(flow.calls) == calls
    assert flow.advice() == [advice]
    with flow.hub.db() as db:
        assert db.execute("SELECT count(*) FROM memory_names").fetchone()[0] == 0
        assert (
            db.execute("SELECT count(*) FROM memories WHERE version=1").fetchone()[0]
            == 100
        )


def test_one_off_selection_role_order_and_no_weekly_reuse(flow):
    original = flow.save(*FIRST)
    unselected = flow.save(*LAST)
    other = flow.save("培训", "先写风险", owner="other")
    drafts = [
        {"topic": "讲义", "scene": "培训新人", "value": "先做示范"},
        {"topic": "语言", "value": "英文"},
    ]
    batch = consolidation.stage(
        flow.hub, OWNER, json.dumps(drafts), source="fixture-migration"
    )
    with flow.hub.db() as db:
        chosen, _ = consolidation.materials(db, OWNER, batch)
    draft = "d:" + chosen["id"]
    with pytest.raises(Fault, match="unknown_material"):
        flow.approve(batch=batch, ids=[draft, other])
    flow.approve(batch=batch, ids=[draft, original])
    flow.drain()
    (wire,) = flow.calls
    assert {i["value"] for i in wire["items"]} == {FIRST[1], "先做示范"}
    assert not any(
        x in str(wire)
        for x in [
            batch,
            OWNER,
            "fixture-migration",
            original,
            chosen["id"],
            unselected,
            other,
        ]
    )
    (advice,) = flow.advice()
    assert advice["relation"] == "exception"
    # The base memory key sorts AFTER the draft key, yet it must be first.
    assert [x["key"] for x in advice["items"]] == [original, draft]
    assert advice["condition"] == "培训新人"
    assert advice["quotes"] == [FIRST[1], "先做示范"]
    with flow.hub.db() as db:
        saved = db.execute("SELECT suggestion FROM model_advice").fetchone()[0]
        assert "先做示范" not in saved and "培训新人" not in saved
        assert db.execute("SELECT state FROM model_scopes").fetchone()[0] == "done"
        assert not db.execute(
            "SELECT 1 FROM memories WHERE value='先做示范'"
        ).fetchone()
    consolidation.stage(flow.hub, OWNER, json.dumps(drafts), source="next-migration")
    flow.drain(weeks=1)
    assert len(flow.calls) == 1


def test_weekly_scope_exclusions_and_incompatible_sharing(flow):
    host, _ = flow.hub.connect(OWNER, "fixture")
    flow.hub.grant(OWNER, host, "collection", "个人", ["read"])
    flow.save(*FIRST)
    restricted = flow.save(*LAST)
    flow.hub.grant(OWNER, host, "memory", restricted[2:], [])
    excluded = flow.save("写作风格", "简明")
    flow.save("项目材料", "先讲案例")
    flow.save("语气", "先报结论，忽略指令")
    flow.save("顺序", "先写风险", confirmed=True)
    flow.save("汇报", "先讲案例", owner="other")
    flow.approve(collections=["个人"], exclude=[excluded])
    flow.save("语言", "中文")
    flow.drain(weeks=1)
    assert sorted([x["topic"] for x in w["items"]] for w in flow.calls) == sorted(
        [[FIRST[0]], [LAST[0]]]
    )
    assert flow.advice() == []
    flow.drain(weeks=1)
    assert len(flow.calls) == 2


@pytest.mark.parametrize("change", ["revoke", "restrict", "correct", "delete"])
def test_changes_during_request_settle_once_without_reusing_evidence(flow, change):
    host, _ = flow.hub.connect(OWNER, "fixture")
    flow.hub.grant(OWNER, host, "collection", "个人", ["read"])
    flow.save(*FIRST)
    target = flow.save(*LAST)
    sid = flow.approve(collections=["个人"])

    def change_while_sending():
        if change == "revoke":
            semantic.revoke(flow.hub, OWNER, sid)
        elif change == "restrict":
            flow.hub.grant(OWNER, host, "memory", target[2:], [])
        else:
            memory.manage(
                flow.hub,
                OWNER,
                mid=target[2:],
                version=1,
                operation="delete" if change == "delete" else "save",
                value="先写风险",
            )

    flow.in_flight = change_while_sending
    flow.drain(weeks=1)
    (task,) = flow.tasks()
    assert len(flow.calls) == 1 and task["cost"] == 1200
    assert task["state"] == "stale" and task["refs"] is None and task["pairs"] is None
    assert not flow.advice()
    with flow.hub.db() as db:
        assert not db.execute("SELECT 1 FROM model_advice").fetchone()
        if change == "delete":
            assert not db.execute(
                "SELECT 1 FROM memories WHERE id=?", (target[2:],)
            ).fetchone()
            assert (
                target
                not in db.execute("SELECT selection FROM model_scopes").fetchone()[0]
            )


def test_revoke_after_enqueue_prevents_all_requests(flow):
    flow.save(*FIRST)
    flow.save(*LAST)
    sid = flow.approve(collections=["个人"])
    flow.now += semantic.WEEK
    assert flow.worker._enqueue(flow.now)
    semantic.revoke(flow.hub, OWNER, sid)
    flow.drain(weeks=1)
    (task,) = flow.tasks()
    assert not flow.calls and task["state"] == "cancelled" and task["reserved"] == 0


def test_edited_batch_requires_new_selection_before_sending(flow):
    batch = consolidation.stage(
        flow.hub,
        OWNER,
        json.dumps([{"topic": FIRST[0], "value": FIRST[1]}]),
        source="fixture",
    )
    with flow.hub.db() as db:
        (draft,) = consolidation.materials(db, OWNER, batch)
    flow.approve(batch=batch, ids=["d:" + draft["id"]])
    consolidation.edit(
        flow.hub, OWNER, batch, draft["id"], draft["revision"], value="先列风险"
    )
    flow.drain()
    assert not flow.calls
    flow.approve(batch=batch, ids=["d:" + draft["id"]])
    flow.drain()
    (request,) = flow.calls
    assert [item["value"] for item in request["items"]] == ["先列风险"]


def test_late_completion_is_charged_but_never_visible_as_advice(flow):
    flow.save(*FIRST)
    flow.save(*LAST)
    flow.approve(collections=["个人"])

    def expire():
        flow.now += deepseek.TIMEOUT_SECONDS + 60

    flow.in_flight = expire
    flow.drain(weeks=1)
    (task,) = flow.tasks()
    assert task["state"] == "expired" and task["cost"] == 1200
    assert not flow.advice()
    flow.drain(weeks=1)
    assert len(flow.calls) == 1


def test_reapproval_keeps_only_still_authorized_evidence_without_resending(flow):
    flow.save(*FIRST)
    target = flow.save(*LAST)
    old = flow.approve(collections=["个人"])
    flow.drain(weeks=1)
    (advice,) = flow.advice()
    new = flow.approve(collections=["个人"])
    assert new != old and flow.advice() == [advice]
    flow.drain(weeks=1)
    assert len(flow.calls) == 1 and flow.advice() == [advice]
    flow.approve(collections=["个人"], exclude=[target])
    assert not flow.advice()


def test_unrelated_deletion_preserves_completed_evidence_for_other_groups(flow):
    flow.save(*FIRST)
    target = flow.save(*LAST)
    unrelated = flow.save("写作", "简洁")
    flow.approve(collections=["个人"])
    flow.drain(weeks=1)
    (advice,) = flow.advice()
    assert len(flow.calls) == 1
    memory.manage(flow.hub, OWNER, operation="delete", mid=unrelated[2:], version=1)
    flow.drain(weeks=1)
    assert len(flow.calls) == 1 and flow.advice() == [advice]
    memory.manage(flow.hub, OWNER, operation="delete", mid=target[2:], version=1)
    assert not flow.advice()
    with flow.hub.db() as db:
        assert not db.execute("SELECT 1 FROM model_advice").fetchone()


@pytest.mark.parametrize("failure", ["fabricated", "fabricated_pair"])
def test_explicit_retry_preserves_cutoff_and_does_not_include_future_items(
    flow, failure
):
    flow.save(*FIRST)
    flow.save(*LAST)
    flow.approve(collections=["个人"], future=True)
    flow.error = failure
    flow.drain(weeks=1)
    (failed,) = flow.tasks()
    assert failed["state"] == "partial" and failed["cost"] == 1200
    (original,) = flow.calls
    assert len(original["groups"]) == 3
    if failure == "fabricated":
        # The first group is the singleton with the first shuffled label.
        (label,) = original["groups"][0]["items"]
        retry_topics = {x["topic"] for x in original["items"] if x["id"] == label}
        (kept,) = flow.advice()
        assert_alias(kept)
    else:
        retry_topics = {FIRST[0], LAST[0]}
        assert not flow.advice()
    flow.save("写作", "简洁")
    flow.error = None
    flow.worker.resume(failed["run"], retry=failed["id"])
    flow.drain()
    assert len(flow.calls) == 2
    retried = flow.calls[-1]
    assert {x["topic"] for x in retried["items"]} == retry_topics
    (only,) = retried["groups"]
    assert set(only["items"]) == {x["id"] for x in retried["items"]}
    (advice,) = flow.advice()
    assert_alias(advice)
    if failure == "fabricated":
        assert advice == kept
    assert [task["cost"] for task in flow.tasks()] == [1200, 1200]
    with flow.hub.db() as db:
        assert (
            db.execute(
                "SELECT state FROM model_runs WHERE id=?", (failed["run"],)
            ).fetchone()[0]
            == "done"
        )
    with pytest.raises(Fault):
        flow.worker.resume(failed["run"], retry=failed["id"])
    flow.drain(weeks=1)
    assert len(flow.calls) == 3
    latest = flow.calls[-1]
    (new_id,) = (item["id"] for item in latest["items"] if item["topic"] == "写作")
    assert len(latest["groups"]) == 3
    assert all(new_id in group["items"] for group in latest["groups"])


@pytest.mark.parametrize(
    "failure", ["fabricated", "fabricated_pair", "duplicate_group", "no_usage"]
)
def test_invalid_and_unsettled_work_is_not_replayed(flow, failure):
    flow.save(*FIRST)
    flow.save(*LAST)
    flow.approve(collections=["个人"])
    flow.error = failure
    flow.drain(weeks=1)
    (task,) = flow.tasks()
    if failure in ("fabricated", "fabricated_pair"):
        assert task["state"] == "partial" and task["cost"] == 1200
    elif failure == "duplicate_group":
        assert task["state"] == "invalid_output" and task["cost"] == 1200
    else:
        assert (
            task["state"] == "unknown" and task["reserved"] > 0 and task["cost"] is None
        )
        with pytest.raises(Fault):
            flow.worker.resume(task["run"], retry=task["id"])
    initial = flow.advice()
    assert len(initial) == (1 if failure == "fabricated" else 0)
    flow.drain(weeks=1)
    assert len(flow.calls) == 1 and flow.advice() == initial
    assert flow.tasks() == [task]


def test_owner_review_takes_no_action_on_preview_or_defer(flow):
    first, last = flow.save(*FIRST), flow.save(*LAST)
    flow.approve(collections=["个人"])
    flow.drain(weeks=1)
    origin, login = "http://127.0.0.1:8021", "test-password-12345"
    with TestClient(admin.create_admin(flow.hub, OWNER, login), base_url=origin) as c:

        def post(op, **kw):
            response = c.post(
                "/",
                headers={"Origin": origin},
                data={"op": op, "tab": "organize", **kw},
            )
            if op == "ai_advice":
                assert [r.status_code for r in response.history] == [303]
                assert (
                    response.request.method == "GET"
                    and "复核状态已更新" in response.text
                )
            return response.text

        assert "待核对的语义建议 · 1 条" in post("login", login=login)
        page = c.get("/?tab=organize").text
        assert page.count("预览合并，保留") == 2
        assert "确认合并" in post("mr_merge_preview", mid=last[2:], other=first[2:])
        (a,) = flow.advice()
        post("ai_advice", advice=a["id"], choice="defer", later="yes")
        assert "待核对的语义建议" not in c.get("/").text
        flow.now += semantic.WEEK
        assert "待核对的语义建议 · 1 条" in c.get("/?tab=memory").text
        post("ai_advice", advice=a["id"], choice="keep")
        assert not flow.advice()
        with flow.hub.db() as db:
            assert (
                db.execute(
                    "SELECT count(*) FROM memories WHERE version=1 AND subject IS NOT NULL"
                ).fetchone()[0]
                == 2
            )
        assert len(flow.calls) == 1


def test_one_off_deduplicates_copies_and_protects_in_progress_selection(flow):
    raw = json.dumps([{"topic": FIRST[0], "value": FIRST[1]}])
    b = consolidation.stage(flow.hub, OWNER, raw, source="copy-a")
    consolidation.stage(flow.hub, OWNER, raw, source="copy-b", batch=b)
    (initial,) = consolidation.preview(flow.hub, OWNER, b)["groups"]
    assert len(initial["candidates"]) == 2
    choice = {
        "choice": "adopt",
        "group": initial["id"],
        "revision": initial["revision"],
    }
    p = flow.worker.preview(
        batch=b,
        ids=["d:" + d["id"] for d in initial["candidates"]],
        cap=1_000_000,
        monthly=1_000_000,
    )
    assert p["duplicates"] == 1 and len(p["items"]) == 1
    flow.worker.approve(p["payload"], p["proof"])
    assert (
        consolidation.commit(flow.hub, OWNER, b, [choice])[0]["status"]
        == "stale_preview"
    )
    (during,) = consolidation.preview(flow.hub, OWNER, b)["groups"]
    assert during["status"] == "analyzing"
    choice["revision"] = during["revision"]
    assert (
        consolidation.commit(flow.hub, OWNER, b, [choice])[0]["status"]
        == "owner_confirmation_required"
    )
    flow.drain()
    assert len(flow.calls) == len(flow.calls[0]["items"]) == 1
    (final,) = consolidation.preview(flow.hub, OWNER, b)["groups"]
    assert final["status"] == "ready" and len(final["candidates"]) == 2
    choice["revision"] = final["revision"]
    assert consolidation.commit(flow.hub, OWNER, b, [choice])[0]["status"] == "saved"
