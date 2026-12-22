"""Real loopback process, isolated SQLite and standard MCP client. No user data."""

import asyncio
import base64
import os
import secrets
import socket
import subprocess
import sys
import time
from contextlib import asynccontextmanager
from pathlib import Path
from tempfile import TemporaryDirectory

import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from personal_open_platform.hub import projects
from personal_open_platform.hub.proposal_delivery import Proposal, ProposalCall, handoff
from personal_open_platform.hub.store import Hub


def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@asynccontextmanager
async def connected(url, token):
    async with (
        httpx.AsyncClient(
            headers={"Authorization": "Bearer " + token}, trust_env=False
        ) as client,
        streamable_http_client(url + "/mcp/", http_client=client) as (rx, tx, _),
        ClientSession(rx, tx) as session,
    ):
        from personal_open_platform.hub.release_info import PRODUCT_VERSION

        initial = await session.initialize()
        assert initial.serverInfo.version == PRODUCT_VERSION
        names = {t.name for t in (await session.list_tools()).tools}

        async def call(name, **args):
            assert name in names
            result = await session.call_tool(name, args)
            assert not result.isError and result.structuredContent
            return result.structuredContent

        async def read(project_id, record_id):
            return await call(
                "project.read", project_id=project_id, record_id=record_id
            )

        yield names, call, read


async def verify_mcp(url, writer, reader, mid, pid):
    proposal = Proposal(
        ("试演 v1 提议在听到铃声后移交一张提示卡。", "试演 v2 提议增加一次交接。"),
        ("两轮共用同一侧台，首轮优先核实声音，以免错过交接。",),
    )
    async with connected(url, writer) as (names, call, read):
        assert {"project.append", "project.read"} <= names
        request = ProposalCall(proposal, pid, "rehearsal-v1", "requested", read)
        receipt = await call("project.append", **request.arguments())
        delivery = await request.deliver(receipt)
        assert delivery.status == "recorded" and delivery.verified
        assert delivery.text == proposal.text
        rid = receipt["record_id"]
        assert rid not in delivery.answer

    async with connected(url, reader) as (names, call, read):
        assert {
            "save_memory",
            "recall_memory",
            "project.context",
            "search_services",
            "project.read",
        } <= names
        assert "project.append" not in names

        async def context(project_id):
            return await call("project.context", project_id=project_id)

        answer = await handoff(pid, rid, read, context, suggestion="先空台走一遍。")
        assert delivery.text in answer and "未核实" in answer
        assert "本端新建议\n先空台走一遍。" in answer and rid not in answer
        view = await context(pid)
        assert not view["can_append"]
        assert [r["id"] for r in view["recent_records"]] == [rid]
        assert (await call("recall_memory", query="周报"))["matches"][0]["id"] == mid
        r = await call(
            "save_memory", topic="周报", value="先列风险", memory_id=mid, version=1
        )
        assert r["version"] == 2


def run(browser=None):
    with TemporaryDirectory() as temp:
        root = Path(temp) / "hub"
        separate = Path(temp) / "recovery"
        separate.mkdir(mode=0o700)
        key = secrets.token_bytes(32)
        hub = Hub(root, key, managed=True, create=True, recovery=separate)
        a, ta = hub.connect("local", "客户端 A")
        b, tb = hub.connect("local", "客户端 B")
        for h in (a, b):
            hub.grant("local", h, "collection", "个人", ["read", "update", "auto"])
        pid = projects.create(hub, "local", "试演", "核对交接", "准备")
        hub.grant("local", a, "project", pid, ["read", "append"])
        hub.grant("local", b, "project", pid, ["read"])
        api, admin = port(), port()
        origin = f"http://127.0.0.1:{api}"
        console = f"http://127.0.0.1:{admin}"
        password = secrets.token_urlsafe(24)
        with subprocess.Popen(
            [
                sys.executable,
                "-m",
                "personal_open_platform.hub.cli",
                "--root",
                str(root),
                "--recovery-directory",
                str(separate),
                "--port",
                str(api),
                "--admin-port",
                str(admin),
            ],
            env={
                "PATH": os.environ["PATH"],
                "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src"),
                "POP_HUB_KEY": base64.b64encode(key).decode(),
                "POP_OWNER_LOGIN": password,
            },
        ) as process:
            try:
                with httpx.Client(
                    base_url=origin,
                    headers={"Authorization": "Bearer " + ta},
                    trust_env=False,
                ) as c:
                    for _ in range(100):
                        try:
                            if c.get("/").status_code == 404:
                                break
                        except httpx.ConnectError:
                            time.sleep(0.1)
                    r = c.post(
                        "/tools/save_memory",
                        json={"topic": "周报", "value": "先列结果"},
                    )
                    r.raise_for_status()
                    asyncio.run(verify_mcp(origin, ta, tb, r.json()["id"], pid))
                    assert (
                        c.post("/tools/recall_memory", json={"query": "周报"}).json()[
                            "matches"
                        ][0]["value"]
                        == "先列风险"
                    )
                    assert c.get("/?tab=memory").status_code == 404
                    if browser:
                        browser(console, password)
                    hub.revoke("local", a)
                    assert (
                        c.post(
                            "/tools/recall_memory", json={"query": "周报"}
                        ).status_code
                        == 403
                    )
            finally:
                process.terminate()
                process.wait(timeout=8)
    print("Loopback MCP + HTTP + revocation OK")


if __name__ == "__main__":
    run()
