"""Synthetic stdio Host and stateless upstream for the task review adapter."""

import io
import json
import sys

import httpx
import pytest
from mcp import types

from personal_open_platform.hub import desktop, desktop_review
from personal_open_platform.hub.desktop_review import ReviewForms
from personal_open_platform.hub.store import encode, now


def rpc(rid, method, **params):
    return {"jsonrpc": "2.0", "id": rid, "method": method, "params": params}


def prompt(rid, task, **args):
    return rpc(
        rid,
        "tools/call",
        name="prompt_service_review",
        arguments={"task": task, **args},
        _meta={"openalong/form": True, "progressToken": 1},
    )


def answer(form, label):
    return {
        "jsonrpc": "2.0",
        "id": form["id"],
        "result": {"action": "accept", "content": {"choice": label}},
    }


def preview(task, step, channel):
    send = step == "send"
    return {
        "task": task,
        "stage": "platform_pending" if send else "service_pending",
        "summary": "试验",
        "review": {
            "step": step,
            "channel": channel,
            "preview": f"完整预览 {task}\n# Demo <a>\n修订 01",
            "expires": now() + 60,
            "title": "发送申请？" if send else "生成草案？",
            "approve": "批准发送" if send else "确认生成草案",
            "reject": "拒绝发送" if send else "拒绝执行",
        },
    }


class Upstream:
    def __init__(self):
        self.calls = []

    def __call__(self, message):
        self.calls.append(message)
        result = {}
        if message.get("method") == "tools/call":
            p = message["params"]
            a = p["arguments"]
            task = a["task"]
            tool = p["name"]
            if tool == "prompt_service_review":
                channel = "form" if p["_meta"]["openalong/form"] else "relay"
                data = preview(task, "send", channel)
            elif tool == "review_service_task":
                data = preview(task, "send", "card")
            elif tool == "decide_service_review":
                if a["step"] == "send" and a["choice"] == "approve":
                    data = preview(task, "execute", "form")
                else:
                    data = {"task": task, "summary": a["choice"]}
            else:
                data = {"task": task, "status": "pending"}
            result = {"structuredContent": data}
            if "review" in data and data["review"]["channel"] != "relay":
                result["_meta"] = {"proof": f"private-{task}-{data['review']['step']}"}
        return {"jsonrpc": "2.0", "id": message["id"], "result": result}


def connected(elicitation, *, ui=None):
    forms, remote = ReviewForms(), Upstream()
    caps = {"elicitation": elicitation} if elicitation is not None else {}
    if ui is not None:
        caps["extensions"] = {"io.modelcontextprotocol/ui": ui}
    forms.handle(rpc(0, "initialize", capabilities=caps), remote)
    remote.calls.clear()
    return forms, remote


def test_stdio_two_steps_one_call_interleaved_with_read_and_late_answer(monkeypatch):
    remote = Upstream()
    monkeypatch.setattr(desktop, "forward", lambda *a: remote(a[-1]))
    stdin, stdout = io.StringIO(), io.StringIO()
    monkeypatch.setattr(sys, "stdin", stdin)
    monkeypatch.setattr(sys, "stdout", stdout)
    monkeypatch.setattr(desktop_review, "uid", iter(["first", "second"]).__next__)
    request = [
        rpc(0, "initialize", capabilities={"elicitation": {"form": {}}}),
        prompt("turn", "P"),
        rpc(2, "tools/call", name="service_task", arguments={"task": "P"}),
        answer({"id": "first"}, "批准发送"),
        answer({"id": "first"}, "拒绝发送"),
        answer({"id": "second"}, "确认生成草案"),
    ]
    stdin.write("".join(encode(m) + "\n" for m in request))
    stdin.seek(0)
    desktop.serve({"url": "https://hub.invalid/mcp/"}, None)
    assert "private-" not in stdout.getvalue()
    messages = [json.loads(line) for line in stdout.getvalue().splitlines()]
    assert [m["id"] for m in messages] == [0, "first", 2, "second", "turn"]
    for index, choices in [
        (1, ["稍后", "拒绝发送", "批准发送"]),
        (3, ["稍后", "拒绝执行", "确认生成草案"]),
    ]:
        req = types.ElicitRequest.model_validate(messages[index])
        schema = req.params.requestedSchema
        assert req.method == "elicitation/create" and req.params.mode == "form"
        assert "完整预览 P\n# Demo <a>\n修订 01" in req.params.message
        assert schema["required"] == ["choice"]
        assert schema["properties"]["choice"]["enum"] == choices
        assert "default" not in schema["properties"]["choice"]
    assert messages[-1]["result"]["structuredContent"] == {
        "task": "P",
        "summary": "approve",
    }
    assert len(remote.calls) == 5
    assert all(m["params"]["_meta"]["openalong/form"] for m in remote.calls[-2:])
    assert [m["params"]["arguments"] for m in remote.calls[-2:]] == [
        {"task": "P", "step": step, "choice": "approve", "proof": f"private-P-{step}"}
        for step in ("send", "execute")
    ]


@pytest.mark.parametrize(
    "caps,text_only", [(None, False), ({"url": {}}, False), ({"form": {}}, True)]
)
def test_only_explicitly_supported_forms_and_keep_card_metadata(caps, text_only):
    forms, remote = connected(caps, ui={"mimeTypes": ["text/html;profile=mcp-app"]})
    message = prompt(1, "P", text_only=text_only)
    result = forms.handle(message, remote)["result"]
    assert remote.calls[0]["params"]["_meta"] == {
        "openalong/form": False,
        "progressToken": 1,
    }
    assert result["structuredContent"]["review"]["channel"] == "relay"
    assert "_meta" not in result and not forms.pending
    card = rpc(2, "tools/call", name="review_service_task", arguments={"task": "P"})
    assert forms.handle(card, remote)["result"]["_meta"]["proof"] == "private-P-send"


@pytest.mark.parametrize(
    "field",
    [
        {"result": {"action": "decline"}},
        {"result": {"action": "cancel"}},
        {"error": {"code": -32601, "message": "unsupported"}},
        {"result": {"action": "accept", "content": {}}},
        {"result": {"action": "accept", "content": {"choice": "确认生成草案"}}},
        {
            "result": {
                "action": "accept",
                "content": {"choice": "批准发送"},
                "_meta": {"automatic": True},
            }
        },
    ],
)
def test_implicit_or_wrong_response_never_decides_or_changes_channel(field):
    forms, remote = connected({})
    form = forms.handle(prompt(1, "P"), remote)
    reply = forms.handle({"jsonrpc": "2.0", "id": form["id"], **field}, remote)
    assert reply["id"] == 1 and "private-" not in encode(reply)
    assert reply["result"]["structuredContent"]["next_action"] == "service_task"
    assert "text_only=true" in reply["result"]["structuredContent"]["instructions"]
    assert len(remote.calls) == 1 and not forms.pending


def test_cancel_original_and_handle_concurrent_answers_out_of_order(monkeypatch):
    forms, remote = connected({"form": {}})
    first, second, third, fourth = [
        forms.handle(prompt(n, k), remote)
        for n, k in enumerate(["A", "B", "C", "D"], 1)
    ]
    cancel = forms.handle(
        {
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": {"requestId": 1},
        },
        remote,
    )
    assert cancel["params"]["requestId"] == first["id"]
    assert forms.handle(answer(first, "批准发送"), remote) is None
    for form, label, rid, task, choice in [
        (third, "稍后", 3, "C", "later"),
        (second, "拒绝发送", 2, "B", "reject"),
    ]:
        assert forms.handle(answer(form, label), remote)["id"] == rid
        assert remote.calls[-1]["params"]["arguments"] == {
            "step": "send",
            "task": task,
            "proof": f"private-{task}-send",
            "choice": choice,
        }
    monkeypatch.setattr(desktop_review, "now", lambda: now() + 100)
    assert forms.handle(answer(fourth, "批准发送"), remote)["id"] == 4
    assert len(remote.calls) == 6 and not forms.pending


def test_no_retry_on_lost_decision(monkeypatch):
    monkeypatch.setattr(desktop_review, "uid", lambda: "elicitation")
    calls = Upstream()

    def unavailable(*args):
        m = args[-1]
        if m.get("params", {}).get("name") == "decide_service_review":
            calls.calls.append(m)
            assert not desktop.safe_read(m)
            raise httpx.ReadTimeout("lost")
        return calls(m)

    messages = [
        rpc(0, "initialize", capabilities={"elicitation": {}}),
        prompt(123, "P"),
    ]
    messages.extend([answer({"id": "elicitation"}, "批准发送")] * 2)
    stdout = io.StringIO()
    monkeypatch.setattr(desktop, "forward", unavailable)
    monkeypatch.setattr(
        sys, "stdin", io.StringIO("".join(encode(m) + "\n" for m in messages))
    )
    monkeypatch.setattr(sys, "stdout", stdout)
    desktop.serve({"url": "https://hub.invalid/mcp/"}, None)
    err = json.loads(stdout.getvalue().splitlines()[-1])
    assert err["id"] == 123 and "勿重复提交" in err["error"]["message"]
    assert "private-" not in stdout.getvalue()
    assert len(calls.calls) == 3


@pytest.mark.parametrize("ui", [None, {"mimeTypes": ["text/plain"]}])
def test_no_card_extension_hides_card_and_denies_stale_client(ui):
    bridge, remote = connected({"form": {}}, ui=ui)
    names = [
        "service_task",
        "review_service_task",
        "decide_service_review",
        "prompt_service_review",
    ]
    listing = {"tools": [{"name": name} for name in names]}
    response = bridge.handle(rpc(1, "tools/list"), lambda msg: {"result": listing})
    assert [t["name"] for t in response["result"]["tools"]] == [
        "service_task",
        "prompt_service_review",
    ]
    for name in ("review_service_task", "decide_service_review"):
        msg = rpc(
            2,
            "tools/call",
            name=name,
            arguments={"task": "P"},
            _meta={"openalong/form": True},
        )
        denied = bridge.handle(msg, remote)["result"]
        assert denied["isError"] and "_meta" not in denied
        assert denied["structuredContent"]["next_action"] == "service_task"
    assert not remote.calls


@pytest.mark.parametrize(
    "elicitation,relay,ui,action",
    [
        ({"form": {}}, False, None, "prompt_service_review"),
        (None, True, None, "prompt_service_review"),
        ({"url": {}}, False, None, "owner_console"),
        (
            None,
            False,
            {"mimeTypes": ["text/html;profile=mcp-app"]},
            "review_service_task",
        ),
    ],
)
def test_progress_reflects_available_review_without_submitting(
    elicitation, relay, ui, action
):
    bridge, _ = connected(elicitation, ui=ui)
    calls = []

    def upstream(msg):
        calls.append(msg["method"])
        if msg["method"] == "tools/list":
            result = {"tools": [{"name": "relay_service_decision"}] if relay else []}
        else:
            data = {
                "task": "P",
                "stage": "platform_pending" if msg["id"] == 1 else "service_pending",
                "summary": "待审。可在当前对话核对本步内容。",
                "next_action": "review_service_task",
            }
            result = {
                "structuredContent": data,
                "content": [{"type": "text", "text": encode(data)}],
            }
        return {"jsonrpc": "2.0", "id": msg["id"], "result": result}

    bridge.handle(rpc(0, "tools/list"), upstream)
    for i, name in enumerate(["request_service_write", "service_task"], 1):
        result = bridge.handle(
            rpc(i, "tools/call", name=name, arguments={"task": "P"}), upstream
        )["result"]
        data = result["structuredContent"]
        assert data["task"] == "P" and data["next_action"] == action
        assert json.loads(result["content"][0]["text"]) == data
        if action == "owner_console":
            assert ("OpenAlong" if i == 1 else "我的知识库") in data["summary"]
            assert "当前对话" not in data["summary"]
    assert calls == ["tools/list", "tools/call", "tools/call"] and not bridge.pending
