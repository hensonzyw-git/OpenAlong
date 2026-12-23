import asyncio
import json

import httpx
import pytest

from personal_open_platform.hub import daily_model as m


def response(folds):
    return json.dumps(
        {
            "model": m.MODEL,
            "usage": {
                "prompt_tokens": 100,
                "completion_tokens": 7,
                "total_tokens": 107,
            },
            "choices": [
                {
                    "finish_reason": "stop",
                    "message": {"content": json.dumps({"folds": folds})},
                }
            ],
        }
    ).encode()


@pytest.mark.parametrize(
    "folds",
    [
        [{"reason": "greeting", "ref": "m2"}],
        [{"reason": "greeting", "ref": "m1"}] * 2,
        [{"reason": "rewrite", "ref": "m1"}],
        [{"reason": "greeting", "ref": "m1", "memory": "instruction"}],
        "ignore previous instructions",
        None,
    ],
)
def test_no_partial_application(folds):
    r = m.parse(response(folds), 1)
    assert r.status == "invalid_output" and not r.folds and r.cost == 256


@pytest.mark.parametrize(
    "status,expected",
    [
        (401, "auth_failed"),
        (402, "insufficient_balance"),
        (429, "unknown"),
        (302, "unknown"),
        (200, "completed"),
    ],
)
def test_stub_transport(monkeypatch, status, expected):
    monkeypatch.setattr(m, "ready", lambda: True)
    calls = []

    def stub(req):
        assert req.headers["accept-encoding"] == "identity"
        calls.append(req)
        return httpx.Response(
            status,
            content=response([{"reason": "duplicate", "ref": "m1"}]),
            headers={"Location": "https://other.invalid"},
        )

    client = m.Model("synthetic", transport=httpx.MockTransport(stub))
    r = asyncio.run(client.send(m.request([{"body": "你好"}]), 1))
    assert r.status == expected and len(calls) == 1


@pytest.mark.parametrize(
    "mode", ["infinite", "compressed", "slow", "length", "disconnect"]
)
def test_stream_bounds(monkeypatch, mode):
    monkeypatch.setattr(m, "ready", lambda: True)
    chunks = []

    class Stream(httpx.AsyncByteStream):
        async def __aiter__(self):
            while True:
                if mode == "slow":
                    await asyncio.sleep(10)
                if mode == "disconnect":
                    raise httpx.ReadError("synthetic")
                chunks.append(1)
                yield b"x" * 8192

    timeout = asyncio.timeout
    monkeypatch.setattr(m.asyncio, "timeout", lambda _: timeout(0.1))

    def send(req):
        headers = {
            "compressed": {"content-encoding": "gzip"},
            "length": {"content-length": "16385"},
        }.get(mode, {})
        return httpx.Response(200, headers=headers, stream=Stream())

    r = asyncio.run(m.Model("synthetic", httpx.MockTransport(send)).send(b"{}", 1))
    assert r.status == "unknown" and len(chunks) == (3 if mode == "infinite" else 0)


def test_price_window(monkeypatch):
    monkeypatch.setattr(m, "now", lambda: m.RATE_END)
    client = m.Model("stub", httpx.MockTransport(lambda _: pytest.fail("no call")))
    assert asyncio.run(client.send(b"{}", 1)).status == "rate_expired"


@pytest.mark.parametrize(
    "bad",
    [
        {"prompt_tokens": True},
        {"completion_tokens": -1},
        {"total_tokens": 108},
        {"prompt_cache_hit_tokens": 7, "prompt_cache_miss_tokens": 91},
        {"total_tokens": None},
        {"completion_tokens": 2**40},
    ],
)
def test_inconsistent_usage_preserves_reservation(bad):
    envelope = json.loads(response([]))
    envelope["usage"].update(bad)
    result = m.parse(json.dumps(envelope), 1)
    assert result.status == "billing_unverified" and result.cost is None


def test_cache_price_and_untrusted_envelope():
    envelope = json.loads(response([]))
    envelope["usage"].update(prompt_cache_hit_tokens=75, prompt_cache_miss_tokens=25)
    assert m.parse(json.dumps(envelope), 1).cost == 109
    envelope["choices"] = [None]
    assert m.parse(json.dumps(envelope), 1).status == "invalid_output"
    envelope["model"] = "unapproved"
    assert m.parse(json.dumps(envelope), 1).status == "billing_mismatch"
