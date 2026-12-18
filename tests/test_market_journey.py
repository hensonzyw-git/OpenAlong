"""Two separate connections and an independent loopback MCP service."""

import asyncio
import json
import os
import secrets
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from test_hub import BASE, FULL, OWNER, new, rpc
from vault_fixture import restored_copy

from personal_open_platform.hub import install, memory, projects, services
from personal_open_platform.hub.cli import endpoint_config
from personal_open_platform.hub.entry import create_entry
from personal_open_platform.hub.store import Fault, Hub

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


def test_local_lifecycle(tmp_path):
    async def run(entry):
        async with (
            stdio_client(StdioServerParameters(**entry)) as (rx, tx),
            ClientSession(rx, tx) as session,
        ):
            await session.initialize()
            result = await session.call_tool("lookup_title", {"code": "fir"})
            assert result.structuredContent["title"] == "Solaris"

    file = tmp_path / ".mcp.json"
    file.write_text('{"mcpServers":{"other":{"command":"existing"}},"version":2}')
    initial = json.loads(file.read_text())
    item = install.config(script=EXAMPLES / "reading_room.py")
    old = install.change(tmp_path, "install", "reading", item)
    asyncio.run(run(json.loads(file.read_text())["mcpServers"]["reading"]))
    with pytest.raises(ValueError):
        install.change(tmp_path, "install", "reading", item)
    changed = install.config(url=BASE + "/mcp/", token_env="POP_READING")
    new_id = install.change(tmp_path, "update", "reading", changed, old)
    assert "POP_READING" in file.read_text()
    with pytest.raises(ValueError):
        install.change(tmp_path, "remove", "reading", previous=old)
    install.change(tmp_path, "remove", "reading", previous=new_id)
    assert json.loads(file.read_text()) == initial


@pytest.fixture()
def room(tmp_path):
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    config = tmp_path / "reviewed.json"
    config.write_text(
        (EXAMPLES / "reading-room.json").read_text().replace(":8032/", f":{port}/")
    )
    endpoints = endpoint_config(config)
    key = secrets.token_urlsafe()
    with subprocess.Popen(
        [sys.executable, str(EXAMPLES / "reading_room.py"), "--http"],
        env={
            "ROOM_TOKEN": key,
            "ROOM_PORT": str(port),
            "HOME": str(tmp_path),
            "PATH": os.defpath,
        },
    ) as process:
        try:
            with httpx.Client(trust_env=False) as client:
                for _ in range(100):
                    try:
                        assert (
                            client.get(f"http://127.0.0.1:{port}/mcp").status_code
                            == 401
                        )
                        break
                    except httpx.ConnectError:
                        time.sleep(0.05)
                else:
                    pytest.fail("Local extension did not start")
            yield endpoints, key
        finally:
            process.terminate()
            process.wait(timeout=10)


def test_journey(tmp_path, room):
    endpoints, key = room
    root = tmp_path / "live"
    cipher = secrets.token_bytes(32)
    hub = Hub(root, cipher)
    a, ta = new(hub, "A")
    b, tb = new(hub, "B")
    pid = projects.create(hub, OWNER, "书会", "确定今晚选书", "筹备")

    def connect(label, credential=key):
        return services.connect(
            hub,
            endpoints,
            OWNER,
            "ext.reading",
            label,
            "books",
            ["lookup_title"],
            credential,
        )

    def discover(c, token):
        return rpc(c, token, "search_services", {"query": "选书"})["operations"]

    def read(c, token, op):
        return rpc(
            c,
            token,
            "execute_read_tool",
            {"action_id": op, "arguments": {"code": "fir"}},
        )

    for h in (a, b):
        hub.grant(OWNER, h.id, "collection", "个人", FULL)
        hub.grant(OWNER, h.id, "project", pid, ["read", "append"])
    with TestClient(create_entry(hub, endpoints), base_url=BASE) as c:
        assert discover(c, ta) == []
        sid = connect("room")
        hub.grant(OWNER, a.id, "service", sid, ["lookup_title"])
        op = discover(c, ta)[0]["action_id"]
        assert discover(c, tb) == [] and "error" in read(c, tb, op)
        assert read(c, ta, op)["result"] == {"title": "Solaris", "code": "fir"}
        result = rpc(
            c,
            ta,
            "project.append",
            {
                "project_id": pid,
                "mode": "requested",
                "kind": "proposal",
                "text": "Solaris",
                "reason": "适合讨论",
                "idempotency_key": "1",
            },
        )
        projects.approve(hub, OWNER, pid, result["record_id"], "选书", "筹备", "v1")
        memo = rpc(c, ta, "save_memory", {"topic": "书会", "value": "先列主题"})
        memory.manage(
            hub,
            OWNER,
            operation="save",
            collection="不共享",
            topic="书会地点",
            value="东楼",
        )
        hub.grant(OWNER, b.id, "service", sid, ["lookup_title"])
        op_b = discover(c, tb)[0]["action_id"]
        assert read(c, tb, op_b)["result"]["title"] == "Solaris"
        assert (
            rpc(c, tb, "project.context", {"project_id": pid})["current_decisions"][0][
                "basis"
            ]["reason"]
            == "适合讨论"
        )
        matches = rpc(c, tb, "recall_memory", {"query": "书会"})["matches"]
        assert len(matches) == 1 and matches[0]["id"] == memo["id"]
        assert (
            rpc(
                c,
                tb,
                "save_memory",
                {
                    "topic": "书会",
                    "value": "先列问题",
                    "memory_id": memo["id"],
                    "version": 1,
                },
            )["version"]
            == 2
        )
        assert (
            rpc(c, ta, "recall_memory", {"query": "书会"})["matches"][0]["value"]
            == "先列问题"
        )
        hub.revoke(OWNER, a.id)
    dest = tmp_path / "restored"
    restored = restored_copy(hub, dest)
    with pytest.raises(Fault):
        restored.authenticate(ta, "hub")
    with TestClient(create_entry(restored, endpoints), base_url=BASE) as c:
        assert read(c, tb, op_b)["result"]["title"] == "Solaris"
        assert (
            rpc(c, tb, "recall_memory", {"query": "书会"})["matches"][0]["version"] == 2
        )
        assert rpc(c, tb, "project.context", {"project_id": pid})["current_decisions"]
        ep = endpoints["ext.reading", "books"]
        ep.fees = "changed"
        assert not discover(c, tb) and "error" in read(c, tb, op_b)
        ep.fees = "合成示例，免费"
        services.service_status(restored, OWNER, sid, "disabled")
        assert not discover(c, tb)
        services.service_status(restored, OWNER, sid, "removed")
    invalid = connect("expired", secrets.token_urlsafe())
    hub.grant(OWNER, b.id, "service", invalid, ["lookup_title"])
    with pytest.raises(Fault, match="service_reauthorization_required"):
        asyncio.run(
            services.read(
                hub,
                b,
                endpoints,
                services.operation_id(b, invalid, "lookup_title"),
                {"code": "fir"},
            )
        )
    with hub.db() as db:
        assert (
            db.execute("SELECT status FROM services WHERE id=?", (invalid,)).fetchone()[
                0
            ]
            == "needs_reauth"
        )
    assert services.search(hub, b, endpoints)["operations"][0]["account"] == "room"
