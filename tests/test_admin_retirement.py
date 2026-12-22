"""Switch only the platform owner UI. All credentials, tasks and users are fixtures."""

import base64
import json
import os
import sys
import time
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from test_semantic_flow import OWNER, Flow

from personal_open_platform.hub import admin, cli, diagnostics, semantic, website
from personal_open_platform.hub.store import uid

ORIGIN = "http://127.0.0.1:8021"
SITE = "https://fixture.invalid"
PASSWORD = "synthetic-loopback-password"


def client(hub, *, restricted):
    return TestClient(
        admin.create_admin(
            hub,
            OWNER,
            PASSWORD,
            complete=True,
            memory_console_origin=SITE if restricted else None,
        ),
        base_url=ORIGIN,
        headers={"Origin": ORIGIN},
    )


def login(c):
    r = c.post("/", data={"op": "login", "login": PASSWORD})
    assert r.status_code == 200
    return r.text


@pytest.mark.parametrize("freeze", [False, True])
def test_retired_pages_sessions_snapshots_and_direct_posts(tmp_path, freeze):
    f = Flow(tmp_path)
    h = f.hub
    mid = f.save("合成主题", "合成私密内容")[2:]
    hid, _ = h.connect(OWNER, "test host")
    h.grant(OWNER, hid, "collection", "hidden-scope", ["read"])
    host = SimpleNamespace(owner=OWNER, id=hid)
    h.audit(host, "recall_memory", "ok", uid())
    h.audit(host, "project.list", "ok", uid())

    old = client(h, restricted=False)
    assert "hidden-scope" in login(old)
    assert "合成私密内容" in old.get("/?tab=memory").text

    h.memory_frozen = freeze
    c = client(h, restricted=True)
    c.cookies.update(old.cookies)
    assert c.post("/", data={"op": "export"}).status_code == 401
    if freeze:
        assert c.get("/oauth/callback").status_code == 410
    home = login(c)
    for label in ("hidden-scope", "共享记忆", "记忆迁移", "语义整理"):
        assert label not in home
    for tab in ("memory", "transfer", "organize"):
        r = c.get("/?tab=" + tab)
        assert r.status_code == 410 and "合成私密内容" not in r.text
        assert (SITE + "/console/memory" in r.text) is not freeze
    for op in (
        "save",
        "delete",
        "restore",
        "export",
        "filter",
        "preview",
        "import",
        "tr_apply",
        "mr_update",
        "ai_confirm",
        "connect",
    ):
        response = c.post(
            "/",
            data={
                "op": op,
                "mid": mid,
                "tab": "hosts",
                "version": "1",
                "confirm": "yes",
            },
        )
        assert response.status_code == 410, op
    for kind, target in (("collection", "hidden-scope"), ("memory", mid)):
        assert (
            c.post(
                "/",
                data={
                    "op": "grant",
                    "kind": kind,
                    "host": hid,
                    "target": target,
                    "rights": "update",
                },
            ).status_code
            == 410
        )
    assert c.post("/", data={"op": "project", "tab": "memory"}).status_code == 410
    snap = admin.snapshot(h, OWNER, {}, "hosts", include_memory=False)
    assert not any(snap[k] for k in ("history", "memories", "review", "grants"))
    assert [x["action"] for x in snap["events"]] == ["project.list"]
    assert "recall_memory" not in c.get("/?tab=audit").text
    response = c.post(
        "/",
        data={
            "op": "project",
            "title": "项目试验",
            "stage": "合成",
            "goal": "核验",
            "tab": "projects",
        },
    )
    assert "项目试验" in response.text
    assert c.get("/?tab=services").is_success
    if freeze:
        assert c.get("/oauth/callback?state=expired").status_code == 410
        for op in ("service", "renew"):
            assert c.post("/", data={"op": op}).status_code == 409
    with h.db() as db:
        assert (
            db.execute("SELECT version FROM memories WHERE id=?", (mid,)).fetchone()[0]
            == 1
        )
        assert db.execute("SELECT rights FROM grants").fetchone()[0] == '["read"]'


@pytest.mark.parametrize("mode", ["full", "freeze", "restricted", "off"])
def test_server_switch(monkeypatch, tmp_path, mode):
    from personal_open_platform.hub.store import Hub

    recovery = tmp_path / "recover"
    recovery.mkdir(mode=0o700)
    key = os.urandom(32)
    Hub(tmp_path / "hub", key, managed=True, create=True, recovery=recovery)
    monkeypatch.setenv("POP_RECOVERY_DIRECTORY", str(recovery))
    monkeypatch.setattr(diagnostics, "safe_logging", lambda: None)
    cfg = tmp_path / "test.json"
    cfg.write_text(json.dumps({"web": {"origin": SITE, "port": 18033}}))
    cfg.chmod(0o600)
    argv = [
        "hub",
        "--root",
        str(tmp_path / "hub"),
        "--complete",
        "--public-origin",
        "https://mcp.fixture.invalid",
        "--continuous-config",
        str(cfg),
    ]
    if mode != "full":
        argv += ["--legacy-admin", mode]
    monkeypatch.setattr(sys, "argv", argv)
    monkeypatch.setenv("POP_HUB_KEY", base64.b64encode(key).decode())
    monkeypatch.setenv("POP_ISSUER", SITE)
    monkeypatch.setenv("POP_JWKS", SITE + "/test")
    monkeypatch.delenv("POP_OWNER_LOGIN", raising=False)
    if mode != "off":
        monkeypatch.setenv("POP_OWNER_LOGIN", PASSWORD)
    monkeypatch.setattr(
        cli.getpass, "getpass", lambda *a: pytest.fail("unexpected login")
    )
    apps = {}

    async def serve(loaded):
        apps.update((port, app) for app, port in loaded)

    monkeypatch.setattr(cli, "serve", serve)
    monkeypatch.setattr(
        cli,
        "configure_organizer",
        lambda hub, *a, **kw: setattr(hub, "organizer", "synthetic"),
    )
    monkeypatch.setattr(cli, "create_entry", lambda hub, *a, **kw: hub)
    monkeypatch.setattr(
        website, "create_site", lambda *a, memory_console: memory_console
    )
    cli.main()
    assert apps[18033] == (mode in ("restricted", "off"))
    assert (8021 in apps) == (mode != "off")
    assert apps[8020].memory_frozen == (mode == "freeze")
    assert (apps[8020].organizer == "synthetic") == (mode != "freeze")


@pytest.mark.parametrize("extra", [[], ["--complete", "--personal-service", "kb"]])
def test_cannot_disable_standalone_ui(tmp_path, monkeypatch, extra):
    monkeypatch.setattr(
        sys, "argv", ["hub", "--root", str(tmp_path), "--legacy-admin", "off", *extra]
    )
    with pytest.raises(SystemExit) as e:
        cli.main()
    assert e.value.code == 2
    assert not list(tmp_path.iterdir())


def test_export_whitelist_trace_filters_and_read_only_preflight(
    tmp_path, monkeypatch, capsys
):
    f = Flow(tmp_path)
    # Project the task inside the live diagnostic window on its first write.
    # Rewriting started afterwards would leave the original projection index time.
    f.now = int(time.time()) - semantic.WEEK
    ids = [f.save("周报开头", "先报结论")]
    f.approve(ids=ids)
    f.drain(weeks=1)
    (task,) = f.tasks()
    hub = f.hub
    hid, _ = hub.connect(OWNER, "test host")
    host = SimpleNamespace(id=hid, owner=OWNER)
    request = uid()
    hub.audit(host, "recall_memory", "ok", request, started=time.monotonic() - 0.125)
    hub.audit(host, "project.list", "sensitive-detail", uid())
    hub.audit(host, "sensitive-action", "ok", uid())
    hub.audit(host, "project.list", "ok", "sensitive-id")

    def invoke(*args):
        monkeypatch.setattr(
            sys, "argv", ["diagnostics", "--root", str(tmp_path), *args]
        )
        diagnostics.main()
        return [json.loads(line) for line in capsys.readouterr().out.splitlines()]

    from test_operations import authority

    with authority(tmp_path, monkeypatch) as auth:
        auth.issue("support")

        def traces():
            return sum(
                1
                for event in auth.events
                if event["action"] == "diagnostics.export" and event["status"] == "ok"
            )

        rows = invoke()
        assert traces() == 1 and len(rows) == 3
        output = str(rows)
        for secret in (
            *ids,
            "周报开头",
            "先报结论",
            hid,
            OWNER,
            "fixture-billing",
            "sensitive",
        ):
            assert secret not in output
        (row,) = invoke("--action", "memory.weekly")
        assert row["request_id"] == task["id"]
        assert row["time"] == task["started"] == f.now
        assert row["cost_micro_cny"] == task["cost"] > 0
        assert row["stage"] == "done" and row["billing"] == "recorded"
        assert row["elapsed_ms"] >= 0 and row["comparisons"] == 1
        (historical,) = invoke("--action", "project.list")
        assert historical["elapsed_ms"] is None and historical["result"] == "other"
        (detail,) = invoke("--request-id", request)
        assert detail["operation"] == "recall_memory" and detail["elapsed_ms"] >= 125
        assert invoke("--action", "memory.weekly", "--until", str(row["time"])) == []
        assert invoke(
            "--action",
            "memory.weekly",
            "--since",
            str(row["time"]),
            "--until",
            str(row["time"] + 1),
        ) == [row]
        with hub.db(True) as db:
            db.execute(
                "UPDATE model_tasks SET state='unknown',cost=NULL,problem='sensitive-state',reserved='sensitive-amount'"
            )
        (row,) = invoke("--action", "memory.weekly")
        assert row["error"] == "other" and row["reserved_micro_cny"] is None
        assert row["billing"] == "unsettled"
        previous = traces()
        (report,) = invoke("--readiness")
        assert report["model_unsettled"] == 1 and report["legacy_callbacks"] is None
        assert report["manual_checks"] and traces() == previous
        assert report["memory_totals"]["entries_including_inactive"] == 1
        assert report["memory_totals"]["versions"] == 1
        assert report["memory_totals"]["receipts"] == 1
        assert OWNER not in str(report) and "先报结论" not in str(report)
        for args in (
            ("--request-id", "bad"),
            ("--readiness", "--until", "100"),
            ("--since", "20", "--until", "19"),
        ):
            with pytest.raises(SystemExit):
                invoke(*args)
        assert traces() == previous
        # The daemon may read only the projection. The encrypted working file
        # has no role in a diagnostics export and missing metrics stay unknown.
        path = diagnostics.path_for(hub)
        path.chmod(0o644)
        with pytest.raises(SystemExit):
            invoke()
