import asyncio

import pytest
from daily_fixture import daily_domain  # noqa: F401
from test_continuous import mcp
from test_daily_recovery import preview

from personal_open_platform.hub import entry, services
from personal_open_platform.hub.daily_project import OAUTH

REF = {"repository_id": "example", "path": "wiki/plan.md", "commit": "a" * 40}
ACTION = "kb.read_page"


def setup(x, *, copy=True, broken=None):
    ep = services.Endpoint(
        "kb",
        "example",
        "https://kb.invalid/kb/mcp/",
        {
            ACTION: services.obj(
                {
                    "source_ref": {"type": "object"},
                    "offset": {"type": "integer"},
                    "line_start": {"type": "integer"},
                },
                ["source_ref"],
            )
        },
        delegation={
            "issuer": "https://issuer.invalid",
            "client_id": "app",
            "subject": "synthetic",
        },
        copy_policy="daily_project_copy_v1" if copy else "reference_only",
    )
    from types import SimpleNamespace

    x.hub.relay = SimpleNamespace(access=lambda *_: "synthetic-relay")
    x.d.endpoints[("kb", "example")] = ep
    sid = services.connect(
        x.hub,
        x.d.endpoints,
        x.owner,
        "kb",
        "合成服务",
        "example",
        [ACTION],
        "synthetic-placeholder",
        web_token=x.browser.token,
    )

    async def send(provider, key, action, args):
        assert "archive_mode" not in args
        pos = args.get("offset", 0)
        body = {
            **REF,
            "text": "周六" if not pos else "出发",
            "next_offset": None if pos else 2,
            "offset": pos,
            "blob_oid": "b" * 40,
        }
        if broken and pos:
            body.update(broken)
        return {
            "provider": "kb",
            "resource": "example",
            "action": ACTION,
            "result": body,
        }

    def read(token=None, full=True, **options):
        host = x.d.sessions.authenticate(token or x.a)
        args = {
            "action_id": services.operation_id(host, sid, ACTION),
            "arguments": {"source_ref": REF, **options},
        }
        if full:
            args["archive_mode"] = "verify_full"
        return asyncio.run(
            entry.execute(
                x.hub, host, x.d.endpoints, "execute_read_tool", args, send, entry=OAUTH
            )
        )[0]

    read.stub = send
    return sid, read


def test_archive_verified_inheritance_after_earlier_dialog_deleted(daily):
    x = daily
    sid, read = setup(x)
    schema = next(
        t
        for t in mcp(x.d.http, x.d.path, x.a).json()["result"]["tools"]
        if t["name"] == "execute_read_tool"
    )
    assert "archive_mode" in schema["inputSchema"]["properties"]
    single = read(full=False)
    assert single.get("evidence", {}).get("body_state") == "partial", single
    for args in ({"offset": 2}, {"line_start": 1}):
        assert read(**args)["error"] == "invalid_arguments"
    first = read(offset=0, line_start=0)
    assert first["result"]["text"] == "周六出发"
    v1 = x.save(
        intent="continue_archive", source_proof=first["source_proof"], body="周日出发"
    )
    base = x.call("read", version_id=v1)
    v2 = x.save(
        intent="continue",
        title="郊外出行",
        body="东门周日出发",
        base_proof=base["base_proof"],
    )
    x.post("delete_confirm", status=200, **preview(x, base["conversation_id"]))
    b = read(x.b)["archive_match_proof"]
    result = x.call("search", x.b, query="春游", archive_match_proof=b)
    assert (
        result["matches"][0]["version_id"] == v2
        and result["matches"][0]["continues_source"]["verified"]
    )
    assert "continues_source" not in x.call(
        "read", x.b, version_id=v2, archive_match_proof=first["archive_match_proof"]
    )
    services.service_status(x.hub, x.owner, sid, "disabled")
    result = x.call("read", x.b, version_id=v2, archive_match_proof=b)
    assert "continues_source" not in result and REF["path"] not in str(result)


@pytest.mark.parametrize(
    "broken",
    [
        {"commit": "b" * 40},
        {"next_offset": 2},
        {"offset": 1},
        {"blob_oid": "other"},
        {"repository_id": "different"},
        {"status": "source_unavailable"},
        {"text": "x" * 262144},
        None,
    ],
)
def test_reference_only_and_incomplete_pages(daily, broken):
    _, read = setup(daily, copy=False, broken=broken)
    r = read()
    assert "source_proof" not in r
    assert ("archive_match_proof" in r) == (broken is None)


def test_archive_proof_through_real_tool_and_restore_content(daily, monkeypatch):
    from test_hub import rpc

    x = daily
    sid, read = setup(x)
    invoke = services.invoke

    async def local(hub, s, ep, action, params, client, **options):
        return await invoke(hub, s, ep, action, params, read.stub, **options)

    monkeypatch.setattr(services, "invoke", local)

    def archive(token):
        h = x.d.sessions.authenticate(token)
        return rpc(
            x.d.http,
            token,
            "execute_read_tool",
            {
                "action_id": services.operation_id(h, sid, ACTION),
                "arguments": {"source_ref": REF},
                "archive_mode": "verify_full",
            },
        )

    first = archive(x.a)
    v1 = x.save(
        body="稿件一",
        intent="continue_archive",
        source_proof=first["source_proof"],
        delivery_role="main",
    )
    old = x.call("read", version_id=v1)["base_proof"]
    v2 = x.save(body="新稿", intent="continue", base_proof=old)
    v3 = x.save(
        body="稿件一",
        intent="restore_content",
        user="恢复第一版",
        choice_message=2,
        restore_source_proof=old,
        base_proof=x.call("read", version_id=v2)["base_proof"],
    )
    b = archive(x.b)
    matched = x.call(
        "read", x.b, version_id=v3, archive_match_proof=b["archive_match_proof"]
    )
    assert matched["continues_source"]["verified"] and matched["body"] == "稿件一"
    assert matched["delivery_role"] == "main"
    with x.hub.db() as db:
        bindings = [
            r[0] for r in db.execute("SELECT source_binding FROM daily_deliveries")
        ]
        assert len(set(bindings)) == 1 and "周六出发" not in bindings[0]
