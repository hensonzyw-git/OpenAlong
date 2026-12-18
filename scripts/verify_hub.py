"""Real loopback process, isolated SQLite and standard MCP client. No user data."""

import asyncio
import base64
import os
import secrets
import socket
import subprocess
import sys
import time
from pathlib import Path
from tempfile import TemporaryDirectory

import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from personal_open_platform.hub.store import Hub


def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


async def verify_mcp(url, token, mid):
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
        tools = await session.list_tools()
        assert {
            "save_memory",
            "recall_memory",
            "project.context",
            "search_services",
        } <= {t.name for t in tools.tools}
        assert "project.append" not in {t.name for t in tools.tools}
        r = await session.call_tool("recall_memory", {"query": "周报"})
        assert r.structuredContent["matches"][0]["id"] == mid
        r = await session.call_tool(
            "save_memory",
            {"topic": "周报", "value": "先列风险", "memory_id": mid, "version": 1},
        )
        assert not r.isError and r.structuredContent["version"] == 2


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
                    asyncio.run(verify_mcp(origin, tb, r.json()["id"]))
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
