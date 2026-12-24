import json
from concurrent.futures import ThreadPoolExecutor

import pytest
from daily_fixture import daily_domain  # noqa: F401

from personal_open_platform.hub import daily_tools
from personal_open_platform.hub.store import digest


def _single(ticket, body="春游计划\n\n周六出发。\n", user="写计划", **overrides):
    return {
        "ticket": ticket,
        "intent": "new",
        "title": "春游计划",
        "kind": "answer",
        "body": body,
        "messages": [{"role": "user", "text": user}],
        **overrides,
    }


@pytest.mark.parametrize("kind", ["answer", "markdown", "text"])
def test_single_draft_edit_and_independent_handoff(daily, kind):
    x = daily
    new = x.call("status", purpose="draft")
    assert new["can_submit"] and "submission_proof" not in new
    ticket = new["ticket"]
    data = _single(ticket, kind=kind)
    if kind != "answer":
        data.update(
            filename="计划." + ("md" if kind == "markdown" else "txt"),
            file_reply="文件已写好。",
        )
    saved = x.call("deliver", **data)
    assert saved["status"] == "committed" and "prefix_proof" not in saved
    assert x.call("deliver", **data)["replayed"]
    assert x.call("receipt", ticket=ticket)["verification"] == "verified"
    assert x.call("receipt", x.b, ticket=ticket).get("error")
    assert x.call("deliver", x.b, **data).get("error")
    previous = saved["versions"][0]
    assert "delivery_role" not in previous
    original = previous["body"]
    assert original == data["body"]
    assert (
        x.call("deliver", **(data | {"body": "不同内容"}))["error"]
        == "idempotency_conflict"
    )
    for client, user, body, same_session in [
        (x.a, "改到周日", original.replace("周六", "周日"), True),
        (x.a, "改标题", "周末" + original.replace("周六", "周日"), True),
        (
            x.b,
            "补交通",
            "周末" + original.replace("周六", "周日") + "乘公交。\n",
            False,
        ),
        (
            x.a,
            "补时间",
            "周末" + original.replace("周六", "周日") + "乘公交。\n八点。\n",
            False,
        ),
    ]:
        read = x.call("read", client, version_id=previous["version_id"], for_edit=True)
        assert read["body"] == previous["body"] and "base_proof" not in read
        assert ("delivery_hint" in read) == (kind != "answer")
        req = data | _single(
            read["ticket"],
            body,
            user,
            intent="continue",
            kind=kind,
            title=body.splitlines()[0],
        )
        if same_session:
            req["previous_ticket"] = ticket
        else:
            assert x.call("deliver", client, **req, previous_ticket=ticket).get("error")
        out = x.call("deliver", client, **req)
        assert out["verification"] == "verified"
        assert (out["conversation_id"] == saved["conversation_id"]) is same_session
        assert x.call("deliver", client, **req)["replayed"]
        version = out["versions"][0]
        assert "delivery_role" not in version
        assert (
            version["parent_version_id"] == previous["version_id"]
            and version["body"] == body
        )
        assert version["work_id"] == previous["work_id"]
        ticket, previous = read["ticket"], version
    messages = x.call("context", x.b, conversation_id=saved["conversation_id"])[
        "messages"
    ]
    assert [m["body"] for m in messages if m["role"] == "user"] == [
        "写计划",
        "改到周日",
        "改标题",
    ]
    assert messages[1]["body"] == data.get("file_reply", original)
    assert x.call("deliver", **data)["replayed"]


@pytest.mark.parametrize("kind", ["markdown", "text"])
def test_file_edit_reports_missing_fields_and_preserves_event(daily, kind):
    x = daily
    name = "春游计划.md" if kind == "markdown" else "春游计划.txt"
    first = _single(
        x.call("status", purpose="draft")["ticket"],
        kind=kind,
        filename=name,
        file_reply="已写好。",
    )
    vid = x.call("deliver", **first)["versions"][0]["version_id"]
    read = x.call("read", x.b, version_id=vid, for_edit=True)
    assert "file_reply" in read["delivery_hint"] and "filename" in read["delivery_hint"]
    assert "delivery_hint" not in x.call("read", x.b, version_id=vid)
    change = _single(
        read["ticket"],
        read["body"] + "公交前往。\n",
        "加交通",
        intent="continue",
        kind=kind,
    )
    for extra in ({}, {"filename": name}, {"file_reply": "已写好。"}):
        assert (
            x.call("deliver", x.b, **change, **extra)["error"]
            == "file_delivery_requires_filename_and_file_reply"
        )
        assert (
            x.call("receipt", x.b, ticket=read["ticket"])["status"] == "not_confirmed"
        )
    change.update(filename=name, file_reply="已补交通。")
    saved = x.call("deliver", x.b, **change)
    assert (
        saved["verification"] == "verified"
        and saved["versions"][0]["body"] == change["body"]
    )
    assert saved["versions"][0]["parent_version_id"] == vid
    assert x.call("deliver", x.b, **change)["replayed"]


def test_single_delivery_invalid_then_correct_and_race(daily):
    x = daily
    ticket = x.call("status", purpose="draft")["ticket"]
    assert "ticket" not in x.call("status", purpose="inspect")
    for bad in (
        {"intent": "continue"},
        {"user": "这次别存"},
        {"kind": "text"},
        {"previous_ticket": ticket},
        {"user": "# AGENTS.md instructions\n<INSTRUCTIONS>"},
        {"body": " "},
        {"file_reply": "说明"},
    ):
        assert x.call("deliver", **_single(ticket, **bad)).get("error")
    assert not x.call("search")["matches"]
    first = x.call("deliver", **_single(ticket))["versions"][0]["version_id"]
    a, b = [x.call("read", version_id=first, for_edit=True)["ticket"] for _ in range(2)]
    assert x.call("deliver", **_single(a))["error"]
    edits = [
        _single(t, body="修订" + str(i), intent="continue")
        for i, t in enumerate([a, b])
    ]
    with ThreadPoolExecutor(2) as pool:
        results = list(pool.map(lambda e: x.call("deliver", **e), edits))
    assert sorted(r.get("error", "ok") for r in results) == ["branch_changed", "ok"]
    assert len(x.call("search")["matches"]) == 1
    assert not x.call("read", version_id=first, for_edit=True).get("ticket")


def test_single_ticket_expiry_revocation_and_readback(daily, monkeypatch):
    x = daily
    reader = x.connect(rights=["read"])
    assert "ticket" not in x.call("status", reader, purpose="draft")
    ticket = x.call("status", purpose="draft")["ticket"]
    assert x.call("receipt", ticket=ticket)["status"] == "not_confirmed"
    new = _single(ticket, body="山🌲" * 5500)
    from personal_open_platform.hub import daily_delivery

    def interrupted(*args):
        raise OSError("synthetic timeout")

    with monkeypatch.context() as m:
        m.setattr(daily_delivery, "receipt", interrupted)
        assert x.call("deliver", **new)["status"] == "pending_readback"
    receipt = x.call("receipt", ticket=ticket)
    assert receipt["verification"] == "verified"
    assert "body" not in receipt["versions"][0]
    vid = receipt["versions"][0]["version_id"]
    assert x.call("read", reader, version_id=vid, for_edit=True).get("error")
    page = x.call("read", version_id=vid, for_edit=True)
    assert "ticket" not in page and page["next_cursor"]
    final = x.call("read", version_id=vid, for_edit=True, cursor=page["next_cursor"])
    assert "ticket" in final and "base_proof" not in final
    assert final["body"] and page["body"] + final["body"] == new["body"]
    x.post("pause")
    assert x.call("read", version_id=vid, for_edit=True)["error"] == "forbidden"
    assert x.call("receipt", ticket=ticket)["verification"] == "verified"
    assert x.call("deliver", **new).get("error")
    x.post("resume")
    assert x.call("deliver", **_single(final["ticket"], intent="continue")).get("error")
    assert x.call("receipt", ticket=ticket)["verification"] == "verified"
    assert x.call("deliver", **new).get("error")
    grant = x.d.sessions.authenticate(x.a).id
    x.post("grant", host=grant, rights=["submit", "read", "context", "search"])
    assert x.call("receipt", ticket=ticket).get("error")


def test_single_edit_checks_effective_status(daily, monkeypatch):
    x = daily
    ticket = x.call("status", purpose="draft")["ticket"]
    vid = x.call("deliver", **_single(ticket))["versions"][0]["version_id"]
    monkeypatch.setattr(daily_tools, "status", lambda *_: {"can_submit": False})
    assert x.call("read", version_id=vid, for_edit=True)["error"] == "forbidden"


def test_ticket_budget_protects_other_bindings_and_replay(daily, monkeypatch):
    from personal_open_platform.hub import daily_delivery

    x = daily
    monkeypatch.setattr(daily_delivery, "TICKET_LIMIT", 2)
    monkeypatch.setattr(daily_delivery, "OWNER_TICKET_LIMIT", 3)
    first = x.call("status", purpose="draft")["ticket"]
    vid = x.call("deliver", **_single(first))["versions"][0]["version_id"]
    other = x.call("status", x.b, purpose="draft")["ticket"]
    second = x.call("read", version_id=vid, for_edit=True)["ticket"]
    change = _single(
        second,
        "春游计划\n\n周日出发。\n",
        "改到周日",
        intent="continue",
        previous_ticket=first,
    )
    assert x.call("deliver", **change)["verification"] == "verified"
    assert x.call("status", x.b, purpose="draft")["error"] == "ticket_capacity"
    assert "ticket" in x.call("status", purpose="draft")
    assert x.call("receipt", ticket=first)["error"] == "ticket_unavailable"
    assert x.call("deliver", **change)["replayed"]
    assert (
        x.call("deliver", x.b, **_single(other, body="另一份"))["verification"]
        == "verified"
    )
    monkeypatch.setattr(daily_delivery, "OWNER_TICKET_LIMIT", 8)
    monkeypatch.setattr(daily_delivery, "TOTAL_TICKET_LIMIT", 3)
    assert x.call("status", x.b, purpose="draft")["error"] == "ticket_capacity"
    assert x.call("receipt", x.b, ticket=other)["verification"] == "verified"
    x.post("pause")
    x.post("resume")
    assert x.call("deliver", **change).get("error")
    assert x.call("receipt", ticket=second)["verification"] == "verified"


def test_short_ticket_limits_and_no_inferred_prior_session(daily, monkeypatch):
    from personal_open_platform.hub import daily_delivery, daily_project

    x = daily
    monkeypatch.setattr(daily_delivery, "TICKET_LIMIT", 2)
    lost = x.call("status", purpose="draft")["ticket"]
    one = x.call("status", purpose="draft")["ticket"]
    two = x.call("status", purpose="draft")["ticket"]
    assert x.call("deliver", **_single(lost))["error"] == "ticket_unavailable"
    assert x.call("receipt", ticket=lost)["error"] == "ticket_unavailable"
    saved = x.call("deliver", **_single(one))
    assert saved["verification"] == "verified"
    future = daily_delivery.now() + 1900
    for module in (daily_delivery, daily_project):
        monkeypatch.setattr(module, "now", lambda: future)
    assert x.call("deliver", **_single(two))["error"] == "submission_expired"
    assert x.call("receipt", ticket=one)["verification"] == "verified"
    assert len(x.call("search")["matches"]) == 1


def test_multi_delivery_roles_are_optional_and_bound_to_the_request(daily):
    x = daily
    req = x.request(delivery_role="main")
    roles = ["main", "main", "original", "annotation", "checklist", "reference", None]
    for i, purpose in enumerate(roles[1:], 1):
        file = json.loads(daily_tools.FILE_ITEM)
        file.update(slot=f"f{i}", filename=f"春游{i}.md", linked_message=3)
        if purpose:
            file["delivery_role"] = purpose
        req["deliveries"].append(file)
    event = {k: v for k, v in req.items() if k.startswith("submission_")}
    first = req["deliveries"][0]
    for invalid in (None, "published", 1, ["main"]):
        first["delivery_role"] = invalid
        assert x.call("submit", **req)["error"] == "invalid_arguments"
    assert x.call("receipt", **event)["status"] == "not_confirmed"
    first["delivery_role"] = "main"
    saved = x.call("submit", **req)
    assert saved["status"] == "committed"
    assert x.call("submit", **req)["replayed"]
    first["delivery_role"] = "reference"
    assert x.call("submit", **req)["error"] == "idempotency_conflict"
    receipt = x.call("receipt", **event)["versions"]
    assert [v.get("delivery_role") for v in receipt] == roles
    assert "delivery_role" not in receipt[-1]
    reader = x.connect(rights=["search", "read"])
    matches = x.call("search", reader)["matches"]
    assert {r["version_id"]: r.get("delivery_role") for r in matches} == {
        r["version_id"]: r.get("delivery_role") for r in receipt
    }
    for v in matches:
        row = x.call("read", reader, version_id=v["version_id"])
        assert row.get("delivery_role") == v.get("delivery_role")
        assert "anchor" not in row and "anchor" not in v


def test_edit_restore_and_duplicate_inherit_role_without_redeclaration(daily):
    x = daily
    root = x.save(body="第一版", delivery_role="original")
    edit = x.call("read", x.b, version_id=root, for_edit=True)
    req = _single(edit["ticket"], "修订版", intent="continue")
    assert x.call("deliver", x.b, **req, delivery_role="main").get("error")
    child = x.call("deliver", x.b, **req)["versions"][0]
    assert child["delivery_role"] == "original"
    proof = x.call("read", version_id=child["version_id"])["base_proof"]
    duplicate = x.request(body="第一版", intent="continue", base_proof=proof)
    restore = x.request(
        body="第一版",
        intent="restore_content",
        user="恢复第一版",
        base_proof=proof,
        choice_message=2,
        restore_source_proof=x.call("read", version_id=root)["base_proof"],
    )
    for request in (duplicate, restore):
        request["deliveries"][0]["delivery_role"] = "main"
        assert x.call("submit", **request)["error"] == "invalid_arguments"
        del request["deliveries"][0]["delivery_role"]
        item = x.call("submit", **request)["versions"][0]
        assert item["delivery_role"] == "original"
        assert item["duplicate_of"] == (root if request is duplicate else None)


def test_submit_description_examples(daily):
    description = daily_tools.DAILY_PROJECT_TOOLS["daily_project_submit"][0]
    assert (
        daily_tools.FILE_ITEM in description
        and daily_tools.ANSWER_MESSAGES in description
    )
    file = json.loads(daily_tools.FILE_ITEM)
    req = daily.request()
    req["deliveries"] = [file]
    req["conversation"]["messages"] = [
        {"role": "user", "parts": [{"text": "写一份通知文件"}]},
        {"role": "assistant", "parts": [{"text": "已写入《通知.md》。"}]},
    ]
    saved = daily.call("submit", **req)
    assert saved["versions"][0]["body"] == file["body"]
    base = daily.save(body="原文")
    read = daily.call("read", version_id=base)
    req = daily.request(
        body="新稿", intent="continue", base_proof=read["base_proof"], slot="draft"
    )
    req["conversation"]["messages"] = json.loads(daily_tools.ANSWER_MESSAGES)
    saved = daily.call("submit", **req)
    assert saved["versions"][0]["parent_version_id"] == base
    messages = daily.call("context", daily.b, conversation_id=saved["conversation_id"])[
        "messages"
    ]
    assert [m["body"] for m in messages] == ["写稿", "原文", "改稿", "新稿"]


@pytest.mark.parametrize("kind", ["answer", "markdown", "text"])
def test_complete_conversations_continue_one_work_across_connections(daily, kind):
    x = daily
    title = "春游计划"
    body = ("# " if kind == "markdown" else "") + title + "\n\n周六出发。\n\n赏花。\n"
    first = x.request(body=body, kind=kind, user="写春游计划")
    history = first["conversation"]["messages"]
    if kind != "answer":
        name = "春游计划." + ("md" if kind == "markdown" else "txt")
        history[-1]["parts"] = [{"text": f"已写好《{name}》。"}]
        first["deliveries"][0].update(filename=name, linked_message=len(history) - 1)
    original = x.call("submit", **first)["versions"][0]
    if kind == "answer":
        history[-1]["parts"] = [{"text": "正文：" + body}]
    previous = original
    active = x.a
    for client, other, user, old, new in (
        (x.a, x.b, "改到周日", "周六", "周日"),
        (x.a, x.b, "改标题", title, "湖畔春游计划"),
        (x.b, x.a, "补上交通", "赏花。", "赏花。\n\n交通：乘公交车。"),
        (x.a, x.b, "加上集合时间", "赏花。", "十点集合，赏花。"),
    ):
        if client != active:
            active = client
            history = []
        (hit,) = x.call("search", client, query="春游")["matches"]
        assert hit["version_id"] == previous["version_id"]
        read = x.call("read", client, version_id=hit["version_id"])
        assert read["body"] == body
        body = read["body"].replace(old, new)
        req = x.request(
            client,
            body,
            user,
            kind=kind,
            intent="continue",
            title=body.splitlines()[0].removeprefix("# "),
            base_proof=read["base_proof"],
        )
        current = req["conversation"]["messages"][-2:]
        if kind != "answer":
            current[-1]["parts"] = [{"text": f"已修改《{name}》。"}]
            req["deliveries"][0].update(filename=name, linked_message=len(history) + 1)
        history.extend(current)
        req["conversation"]["messages"] = history
        saved = x.call("submit", client, **req)
        assert saved["verification"] == "verified"
        (version,) = saved["versions"]
        assert version["parent_version_id"] == previous["version_id"]
        assert version["work_id"] == original["work_id"]
        assert x.call("read", other, version_id=version["version_id"])["body"] == body
        if kind == "answer":
            history[-1]["parts"] = [{"text": "正文：" + body}]
        messages = x.call("context", other, conversation_id=saved["conversation_id"])[
            "messages"
        ]
        assert [(m["role"], m["body"]) for m in messages] == [
            (m["role"], m["parts"][0]["text"]) for m in history
        ]
        previous = version


def test_mixed_files_prefix_replay_race(daily):
    x = daily
    first = x.request()
    committed = x.call("submit", **first)
    assert committed["through_seq"] == 4
    assert x.call("submit", **first)["replayed"]
    first["deliveries"][0]["title"] = "晚到"
    assert x.call("submit", **first)["error"] == "idempotency_conflict"

    def suffix():
        req = x.request(body="\r\n修改  \n")
        req["conversation"].update(
            coverage="verified_prefix_plus_suffix",
            conversation_id=committed["conversation_id"],
            prefix_proof=committed["prefix_proof"],
        )
        req["conversation"]["messages"].append(
            {"role": "assistant", "parts": [{"text": "另附两个文件。"}]}
        )
        for kind, ext in (("markdown", "md"), ("text", "txt")):
            req["deliveries"].append(
                {
                    "kind": kind,
                    "intent": "new",
                    "slot": ext,
                    "filename": "文件." + ext,
                    "title": "文稿",
                    "body": "# 计划🌲\r\n\n```\n内容  \n```\n",
                    "linked_message": 4,
                }
            )
        return req

    bad = suffix()
    bad["deliveries"][1]["linked_message"] = 2
    assert x.call("submit", **bad)["error"] == "invalid_anchor"
    reqs = [suffix(), suffix()]
    with ThreadPoolExecutor(2) as pool:
        results = list(pool.map(lambda r: x.call("submit", **r), reqs))
    assert sorted(r.get("error", "ok") for r in results) == [
        "conversation_changed",
        "ok",
    ]
    saved = next(r for r in results if "versions" in r)
    assert saved["through_seq"] == 9 and saved["expires_at"] == committed["expires_at"]
    assert len(saved["versions"]) == 3
    for item in saved["versions"]:
        r = x.call("read", x.b, version_id=item["version_id"])
        assert digest(r["body"]) == item["sha256"] == digest(item["body"])
    with x.hub.db() as db:
        assert [
            r[0]
            for r in db.execute(
                "SELECT seq FROM daily_messages WHERE protected ORDER BY seq"
            )
        ] == [4, 8, 9]
    assert "prefix_proof" not in x.call(
        "receipt", **{k: v for k, v in first.items() if k.startswith("submission_")}
    )


def test_no_delivery_refusal_secrets_and_bounds(daily):
    x = daily
    for text in ("闲聊", "查询", "讨论", "建议"):
        r = x.request(user=text)
        r["deliveries"] = []
        assert x.call("submit", **r).get("error")
    for text in (
        "这次别存",
        "这次别记",
        "请不要保存",
        "Bearer " + "synthetic" * 4,
        "pop_host_" + "x" * 32,
        "refresh_token=synthetic",
    ):
        assert x.call("submit", **x.request(user=text)).get("error")
    r = x.request()
    r["conversation"]["coverage"] = "summary"
    assert x.call("submit", **r).get("error")
    assert (
        x.call("submit", **x.request(body="x" * 131073))["error"]
        == "delivery_too_large"
    )
    assert (
        x.call("submit", **x.request(user="x" * 262144))["error"]
        == "conversation_too_large"
    )
    assert not x.call("search")["matches"]
    with x.hub.db() as db:
        for table in (
            "daily_deliveries",
            "daily_snapshots",
            "daily_jobs",
            "daily_messages",
            "daily_conversations",
            "records",
        ):
            assert not db.execute(f"SELECT 1 FROM {table}").fetchone()
    x.save(body="正文里的这次别存是示例。")


def test_client_instructions_are_not_user_messages_or_drafts(daily):
    x = daily
    instructions = "# AGENTS.md instructions\n\n<INSTRUCTIONS>\n规则\n</INSTRUCTIONS>"
    environment = (
        "<environment_context>\n  <cwd>/synthetic</cwd>\n</environment_context>"
    )
    for prefix in (
        instructions,
        environment,
        "\ufeff\t# AGENTS.md instructions \t\r\n\r\n  <INSTRUCTIONS>\n规则",
        "说明\r\n\t<environment_context>  \r\n  <cwd>/synthetic</cwd>",
        "# AGENTS.md instructions for /synthetic\r\n\r\n<INSTRUCTIONS>\r\n规则",
    ):
        req = x.request()
        req["conversation"]["messages"][0]["parts"] = [
            {"text": prefix[:10]},
            {"text": prefix[10:] + "\n请起草一份计划。"},
        ]
        reply = x.call("submit", **req)
        assert reply["error"] == "excluded_content"
        assert "/synthetic" not in str(reply) and "规则" not in str(reply)
    title = "# agents.md INSTRUCTIONS for\t/synthetic\n<instructions>"
    assert x.call("submit", **x.request(title=title))["error"] == "excluded_content"
    req = x.request()
    req["deliveries"].append(
        {
            "slot": "file",
            "kind": "text",
            "title": "计划",
            "filename": "计划.txt",
            "linked_message": 3,
            "intent": "new",
            "body": "计划\n\n" + instructions + "\n正文",
        }
    )
    assert x.call("submit", **req)["error"] == "excluded_content"
    with x.hub.db() as db:
        for table in (
            "daily_conversations",
            "daily_messages",
            "daily_snapshots",
            "daily_deliveries",
            "daily_versions",
            "daily_jobs",
        ):
            assert not db.execute(f"SELECT 1 FROM {table}").fetchone()
    x.save(
        user="解释 AGENTS.md 文件名",
        body="说明\n\n<INSTRUCTIONS>\n标签示例\n<environment_context>\n普通文本",
    )


def test_utf8_chunked_read_and_no_cursor_transfer(daily):
    x = daily
    text = "🌲山" * 18000
    vid = x.save(body=text)
    r = x.call("read", version_id=vid)
    assert "base_proof" not in r
    assert x.call("read", x.b, version_id=vid, cursor=r["next_cursor"]).get("error")
    body = r["body"]
    while r["next_cursor"]:
        r = x.call("read", version_id=vid, cursor=r["next_cursor"])
        assert r["start_byte"] == len(body.encode()) and r["chunk_sha256"] == digest(
            r["body"]
        )
        body += r["body"]
    assert r["base_proof"] and text == body


def test_suffix_proof_cannot_be_borrowed_or_renewed(daily, monkeypatch):
    from personal_open_platform.hub import daily_project
    from personal_open_platform.hub.store import now

    x = daily
    first = x.call("submit", **x.request())
    suffix = x.request(x.b)
    suffix["conversation"].update(
        coverage="verified_prefix_plus_suffix",
        conversation_id=first["conversation_id"],
        prefix_proof=first["prefix_proof"],
    )
    assert x.call("submit", x.b, **suffix).get("error")
    second = x.request()
    second["conversation"] = suffix["conversation"]
    second["conversation"]["prefix_proof"] = "not-a-proof"
    assert x.call("submit", **second).get("error")
    second["conversation"]["prefix_proof"] = first["prefix_proof"]
    at = now() + 1801
    monkeypatch.setattr(daily_project, "now", lambda: at)
    assert x.call("submit", **second)["error"] == "submission_expired"
    assert len(x.call("search")["matches"]) == 1
