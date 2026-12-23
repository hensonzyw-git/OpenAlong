import asyncio

import pytest
from daily_fixture import daily_domain  # noqa: F401
from starlette.requests import Request
from test_hub import auth

from personal_open_platform.hub import entry, remote_mcp
from personal_open_platform.hub.store import Fault


@pytest.mark.parametrize("method", ["GET", "OPTIONS", "HEAD"])
def test_probes_never_receive(method):
    async def blocked():
        raise AssertionError

    for length in ([], [(b"content-length", b"0")]):
        req = Request({"type": "http", "method": method, "headers": length})
        assert asyncio.run(entry.bounded_receive(req, blocked)) is blocked
    req = Request(
        {"type": "http", "method": method, "headers": [(b"content-length", b"2")]}
    )
    with pytest.raises(Fault):
        asyncio.run(entry.bounded_receive(req, blocked))


def test_count_chunked_body_and_replay():
    async def run(chunks, headers=()):
        async def receive():
            return chunks.pop(0)

        req = Request({"type": "http", "method": "POST", "headers": headers})
        replay = await entry.bounded_receive(req, receive)
        return (await replay())["body"] if replay else None

    def chunk(b, last=False):
        return {"type": "http.request", "body": b, "more_body": not last}

    buf = b"a" * 4194304
    with pytest.raises(Fault, match="request_too_large"):
        asyncio.run(run([chunk(buf), chunk(b"z", True)]))
    assert asyncio.run(run([chunk(buf, True)])) == buf
    assert asyncio.run(run([{"type": "http.disconnect"}])) is None
    for header in (
        (b"content-length", b"-2"),
        (b"content-length", b"3"),
        (b"content-encoding", b"gzip"),
    ):
        with pytest.raises(Fault):
            asyncio.run(run([chunk(b"x", True)], [header]))


def test_guard_and_monitoring(daily):
    x = daily
    assert (
        x.d.http.post("/mcp/", headers=auth(x.a), content=b"x" * 4194305).status_code
        == 413
    )
    req = x.request(body="\x01" * 120000)
    out = x.call("submit", **req)
    assert out["verification"] == "verified"
    event = {k: v for k, v in req.items() if k.startswith("submission_")}
    host = x.d.sessions.authenticate(x.a)
    with x.hub.db(True) as db:
        db.execute("UPDATE sessions SET last_used=1 WHERE host=?", (host.id,))
    x.call("receipt", **event)
    x.call("status", purpose="inspect")
    assert x.call("submit", **req)["replayed"]
    x.call("search", query="不存在的词")
    with x.hub.db() as db:
        assert (
            db.execute(
                "SELECT last_used FROM sessions WHERE host=?", (host.id,)
            ).fetchone()[0]
            == 1
        )
        assert db.execute(
            "SELECT 1 FROM audit WHERE action='daily_project_submit'"
        ).fetchone()
    assert remote_mcp.inspect_tool(
        {"name": "daily_project_read", "inputSchema": {"type": "object"}}
    )["reason"]


def test_failure_after_commit_is_pending_until_receipt(daily, monkeypatch):
    from personal_open_platform.hub import daily_delivery

    x = daily
    req = x.request()

    def unavailable(*args):
        raise OSError("synthetic storage interruption")

    with monkeypatch.context() as patch:
        patch.setattr(daily_delivery, "receipt", unavailable)
        out = x.call("submit", **req)
        assert out["verification"] == "pending_readback" and "prefix_proof" not in out
    event = {k: v for k, v in req.items() if k.startswith("submission_")}
    assert x.call("receipt", **event)["status"] == "verified"
    assert x.call("submit", **req)["replayed"]
    assert len(x.call("search")["matches"]) == 1
