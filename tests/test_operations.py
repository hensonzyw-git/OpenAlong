"""Isolated socket tests. Production UID isolation and off-host retention are separate checks."""

import json
import logging
import os
import tempfile
import threading
import time
from contextlib import contextmanager
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from test_web_console import SUB, Browser, web_domain

from personal_open_platform.hub import accounts, entry
from personal_open_platform.hub import diagnostics as diag
from personal_open_platform.hub import operations as op
from personal_open_platform.hub import ops_server as server
from personal_open_platform.hub.store import Fault, Hub, uid


class Authority:
    def __init__(self, root, monkeypatch, socket, *, assets=None):
        self.root = root
        self.assets = root if assets is None else Path(assets) / uid()
        self.assets.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.mp = monkeypatch
        self.files = {}
        state = self.assets / "test-ops"
        witness = self.assets / "test-witness"
        self.queue = self.assets / "emergency"
        for d in state, witness, self.queue:
            d.mkdir(mode=0o700)
        self.issuer = self.key()
        self.use(self.issuer)
        revocations = self.assets / "issuer"
        revocations.mkdir(mode=0o700)
        self.mp.setenv("OPENALONG_OPS_REVOCATIONS", str(revocations / "list.json"))
        op.update_revocations(root, initialize=True)
        self.ledger = server.Ledger(
            state, witness, root, issuer=self.issuer, uid=os.getuid()
        )
        self.server = server.Server(socket, self.ledger)
        self.thread = threading.Thread(
            target=self.server.serve_forever, args=(0.01,), daemon=True
        )
        self.thread.start()
        self.mp.setenv("OPENALONG_OPS_QUEUE", str(self.queue))
        self.mp.setenv("OPENALONG_OPS_SOCKET", str(socket))
        self.mp.setenv("OPENALONG_OPS_PUBLIC", self.ledger.pub)
        self.mp.delenv("OPENALONG_OPS_PROJECTION", raising=False)

    def key(self):
        path = self.assets / uid()
        key = op.create_key(path)
        self.files[key] = path
        return key

    def use(self, key):
        self.mp.setenv("OPENALONG_OPS_CREDENTIAL", str(self.files[key]))

    def issue(self, role, **changes):
        key = self.key()
        now = int(server.time.time())
        grant = {
            "key": key,
            "uid": os.getuid(),
            "actions": sorted(op.ROLES[role]),
            "role": role,
            "kind": "agent" if changes.get("delegator") else "person",
            "case": uid(),
            "since": 0,
            "until": now + 3600,
            "expires": now + 3600,
            "target": "*",
            "delegator": "",
        }
        grant.update(changes)
        self.use(self.issuer)
        with op.privileged(self.root, "grant.issue", grant=grant):
            pass
        self.use(key)
        return key

    def revoke(self, key):
        self.use(self.issuer)
        op.update_revocations(self.root, key=key)
        self.use(key)

    @property
    def events(self):
        with self.ledger.lock:
            return self.ledger.load()["events"]

    def stop(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()


@contextmanager
def authority(root, monkeypatch, *, assets=None):
    # Keep the AF_UNIX path within the platform limit even under pytest's long tmp_path.
    with tempfile.TemporaryDirectory() as d:
        actor = Authority(root, monkeypatch, Path(d) / "ops", assets=assets)
        try:
            yield actor
        finally:
            actor.stop()


def test_diagnostics_no_body_and_no_replay(tmp_path, monkeypatch):
    h = Hub(tmp_path)
    host, key = h.connect("owner", "Synthetic Name")
    h.grant("owner", host, "collection", "group", ["read", "update", "auto"])
    headers = {"Authorization": f"Bearer {key}"}
    with TestClient(entry.create_entry(h), base_url="http://127.0.0.1:8020") as c:

        def call(tool, **data):
            return c.post("/tools/" + tool, json=data, headers=headers).json()

        saved = call(
            "save_memory",
            topic="Synthetic Topic",
            collection="group",
            value="Synthetic Body",
        )
        assert saved["status"] == "saved"
        miss = call("recall_memory", query="SyntheticNotfound")
        hit = call("recall_memory", query="Synthetic Topic")
        assert hit["matches"] and not miss["matches"]
        denied = c.post("/tools/recall_memory", json={}).json()
        assert denied["request_id"]

        def fail(*args, **kwargs):
            raise ValueError("Synthetic Failure")

        with monkeypatch.context() as blocked:
            blocked.setattr(entry.memory, "recall", fail)
            failed = call("recall_memory", query="Synthetic Topic")
        assert failed["error"] == "internal_error"
    path = diag.path_for(h)
    for forbidden in (key, "Synthetic", host):
        assert forbidden.encode() not in path.read_bytes()
    with authority(tmp_path, monkeypatch) as auth:
        auth.issue("support")
        # Protected work storage is absent. Only the safe projection remains.
        h.path.rename(tmp_path / "offline")
        with op.privileged(tmp_path, "diagnostics.export") as tx:
            lines = {r["request_id"]: r for r in tx.rows}
            tx.count = len(lines)
        assert lines[miss["request_id"]]["result"] == "miss"
        assert lines[hit["request_id"]]["result"] == "hit"
        assert lines[denied["request_id"]]["stage"] == "identity"
        assert lines[failed["request_id"]]["result"] == "internal_error"
        assert not diag.personal(h, "different")
        assert hit["request_id"] in str(diag.personal(h, "owner"))
        assert auth.events[-1]["count"] == len(lines)
        with (
            pytest.raises(BrokenPipeError),
            op.privileged(tmp_path, "diagnostics.export") as tx,
        ):
            tx.count = 1
            raise BrokenPipeError()
        assert auth.events[-1]["status"] == "interrupted"
        assert auth.events[-1]["count"] == 1


def test_issuer_operator_auditor_distinct_same_uid(tmp_path, monkeypatch):
    with authority(tmp_path, monkeypatch) as auth:
        actor = auth.issue(
            "maintenance", actions=["rotate"], delegator=uid(), target=op.code("scope")
        )
        with op.privileged(tmp_path, "rotate", "scope") as tx:
            tx.before, tx.after = 5, 6
        assert auth.events[-1]["delegator"] and auth.events[-1]["after"] == 6
        for action, target in (
            ("backup", "scope"),
            ("rotate", "other"),
            ("audit.export", ""),
            ("grant.issue", ""),
            ("diagnostics.export", ""),
        ):
            with pytest.raises(Fault), op.privileged(tmp_path, action, target):
                pytest.fail("cross-scope request")
            assert auth.events[-1]["status"] == "denied"
        auth.revoke(actor)
        with pytest.raises(Fault), op.privileged(tmp_path, "rotate", "scope"):
            pytest.fail("revoked actor")
        auth.issue("review")
        with op.privileged(tmp_path, "audit.export") as receipt:
            receipt.count = len(receipt.rows)
            assert any(r["id"] == tx.id and r["status"] == "ok" for r in receipt.rows)
        assert auth.events[-1]["action"] == "audit.export"
        assert "scope" not in str([r.get("target") for r in auth.events])
        auth.issue("maintenance", uid=os.getuid() + 1)
        with pytest.raises(Fault), op.privileged(tmp_path, "backup"):
            pytest.fail("wrong peer")


def test_safe_debug(monkeypatch, caplog):
    previous = logging.getLogRecordFactory()
    try:
        diag.safe_logging()
        with caplog.at_level(logging.DEBUG):
            try:
                raise RuntimeError("synthetic-secrets")
            except RuntimeError:
                logging.getLogger("httpx").exception(
                    "payload %s", "synthetic-secret-text"
                )
            op.alert("audit_integrity_failed")
            op.alert("backup_failed")
            op.alert("storage_integrity_failed")
        assert (
            "synthetic-secret" not in caplog.text
            and "audit_integrity_failed" in caplog.text
            and "backup_failed" in caplog.text
            and "storage_integrity_failed" in caplog.text
        )
    finally:
        logging.setLogRecordFactory(previous)


@pytest.mark.parametrize("tamper", ["reset", "forged", "missing", "truncate"])
def test_tamper_blocks_operations(tmp_path, monkeypatch, tamper):
    with authority(tmp_path, monkeypatch) as auth:
        auth.issue("maintenance")
        ledger = auth.ledger
        old = ledger.path.read_bytes()
        with op.privileged(tmp_path, "backup"):
            pass
        if tamper == "reset":
            ledger.path.write_bytes(old)
        if tamper == "forged":
            body = json.loads(ledger.head.read_text())
            body["body"]["sequence"] -= 1
            ledger.head.write_text(json.dumps(body))
        if tamper == "missing":
            ledger.head.unlink()
        if tamper == "truncate":
            ledger.path.write_bytes(ledger.path.read_bytes()[:-1])
        with pytest.raises(Fault), op.privileged(tmp_path, "backup"):
            pytest.fail("unverified audit state")


def test_no_repeat_and_uncertain_result(tmp_path, monkeypatch):
    with authority(tmp_path, monkeypatch) as auth:
        auth.issue("maintenance")
        wrote = []
        with (
            pytest.raises(Fault, match="operation_outcome_unknown"),
            op.privileged(tmp_path, "restore"),
        ):
            wrote.append(1)
            auth.ledger.head.unlink()
        assert wrote == [1]


def test_disable_during_outage_reconcile_commit(tmp_path, monkeypatch):
    with contextmanager(web_domain)(tmp_path, monkeypatch) as d:
        admin = Browser(d).login(SUB)
        member = Browser(d).login("human", admin.invite())
        root = d.hub.path.parent
        with authority(root, monkeypatch) as auth:
            auth.issue("account")
            d.hub.managed = True
            with monkeypatch.context() as blocked:
                blocked.setenv("OPENALONG_OPS_SOCKET", str(tmp_path / "unavailable"))
                assert (
                    admin.post(
                        "disable", target=member.owner, confirm="yes"
                    ).status_code
                    == 303
                )
                assert (
                    admin.post("enable", target=member.owner, confirm="yes").status_code
                    >= 400
                )
            with d.hub.db() as db:
                assert not db.execute(
                    "SELECT enabled FROM members WHERE owner=?", (member.owner,)
                ).fetchone()[0]
                with pytest.raises(Fault):
                    accounts.session(db, member.token)
                (file,) = list(auth.queue.iterdir())
                op.reconcile(root, db)
                op.reconcile(root, db)
                assert not file.exists()
            matches = [
                x
                for x in auth.events
                if x["action"] == "account.reconcile" and x["status"] == "applied"
            ]
            assert len(matches) == 1 and matches[0]["scope"]["original"] == file.name
            assert (
                admin.post("enable", target=member.owner, confirm="yes").status_code
                == 303
            )


def test_health_expiry_and_projection_retention(tmp_path, monkeypatch):
    from types import SimpleNamespace

    clock = int(time.time())
    fake = SimpleNamespace(time=lambda: clock, monotonic=time.monotonic)
    for module in server, op, diag:
        monkeypatch.setattr(module, "time", fake)
    h = Hub(tmp_path)
    ref = diag.record(h, "a", "recall_memory", "mcp", "miss")
    with authority(tmp_path, monkeypatch) as auth:
        auth.issue("support", target=ref)
        with pytest.raises(Fault), op.privileged(tmp_path, "diagnostics.read"):
            pytest.fail("overbroad")
        with op.privileged(
            tmp_path, "diagnostics.read", filters={"request_id": ref}
        ) as tx:
            assert len(tx.rows) == 1
            tx.count = len(tx.rows)
        ledger = auth.ledger
        assert server.monitor(ledger.head, ledger.pub, tmp_path)
        clock += 91
        with (
            pytest.raises(Fault, match="operations_unavailable"),
            op.privileged(tmp_path, "diagnostics.read", filters={"request_id": ref}),
        ):
            pytest.fail("stale heartbeat")
        ledger.heartbeat()
        clock += 86400 * 14
        assert diag.personal(h, "a") == []
        with (
            pytest.raises(Fault),
            op.privileged(tmp_path, "diagnostics.read", filters={"request_id": ref}),
        ):
            pytest.fail("expired")
        clock += 86400 * 90
        auth.use(auth.issuer)
        op.update_revocations(tmp_path)
        ledger.heartbeat()
        auth.issue("retention")
        with op.privileged(tmp_path, "audit.expire"):
            pass
        assert all(r["at"] > clock - server.RETENTION for r in auth.events)
        assert any(r.get("cleared") for r in auth.events)


def test_offline_revocation_and_rollback(tmp_path, monkeypatch):
    with authority(tmp_path, monkeypatch) as auth:
        with pytest.raises(Fault):
            auth.issue("maintenance", kind="agent", delegator="")
        actor = auth.issue("maintenance")
        path = auth.ledger.revocations
        previous = path.read_bytes()
        auth.use(auth.issuer)
        # No ephemeral Hub process, socket, or business database can grant access.
        with monkeypatch.context() as blocked:
            blocked.setenv("OPENALONG_OPS_SOCKET", str(tmp_path / "no-socket"))
            op.update_revocations(tmp_path, key=actor)
        auth.use(actor)
        with pytest.raises(Fault), op.privileged(tmp_path, "backup"):
            pytest.fail("revoked actor")
        revocations = [e for e in auth.events if e["action"] == "grant.revoke"]
        assert (
            len(revocations) == 1
            and revocations[0]["effective"] <= revocations[0]["at"]
        )
        for content in previous, b"malformed":
            path.write_bytes(content)
            with (
                pytest.raises(Fault, match="operations_unavailable"),
                op.privileged(tmp_path, "backup"),
            ):
                pytest.fail("invalid external revocation state")


def test_external_monitor_detects_rollback_and_stopped_heartbeat(tmp_path, monkeypatch):
    with authority(tmp_path, monkeypatch) as auth:
        ledger = auth.ledger
        original = ledger.head.read_bytes()
        auth.issue("review")
        checkpoint = tmp_path / "external"
        checkpoint.mkdir(mode=0o700)
        checkpoint = checkpoint / "last"
        server.monitor(ledger.head, ledger.pub, tmp_path, checkpoint)
        alternate = tmp_path / "rolled-back"
        alternate.write_bytes(original)
        with pytest.raises(ValueError):
            server.monitor(alternate, ledger.pub, tmp_path, checkpoint)
        from types import SimpleNamespace

        monkeypatch.setattr(
            server,
            "time",
            SimpleNamespace(time=lambda: time.time() + 91, monotonic=time.monotonic),
        )
        with pytest.raises(ValueError):
            server.monitor(ledger.head, ledger.pub, tmp_path, checkpoint)


def test_owner_share_is_local_only(tmp_path, monkeypatch):
    with contextmanager(web_domain)(tmp_path, monkeypatch) as d:
        admin = Browser(d).login(SUB)
        member = Browser(d).login("human", admin.invite())
        marker = diag.record(
            d.hub,
            member.owner,
            "memory.migrate",
            "model",
            "done",
            error="Synthetic provider detail",
        )
        own = member.http.get("/console")
        assert marker in own.text and "Synthetic" not in own.text
        assert "data-copy-summary" in own.text and "data-cancel-summary" in own.text
        assert marker not in admin.http.get("/console").text
        assert admin.http.get("/diagnostics").status_code == 404
        assert member.http.get("/operations").status_code == 404
        script = member.http.get("/website.js").text.split("[data-diagnostic]")[-1]
        assert "clipboard.writeText" in script and "preview();" in script
        assert all(
            word not in script
            for word in ("localStorage", "fetch(", "submit(", "XMLHttpRequest")
        )


def test_unavailable_projection_does_not_repeat_writes(tmp_path, monkeypatch, caplog):
    h = Hub(tmp_path)
    host, key = h.connect("owner", "Synthetic Name")
    h.grant("owner", host, "collection", "group", ["read", "update", "auto"])
    monkeypatch.setenv("OPENALONG_OPS_PROJECTION", str(tmp_path / "missing" / "path"))
    with TestClient(entry.create_entry(h), base_url="http://127.0.0.1:8020") as client:
        reply = client.post(
            "/tools/save_memory",
            headers={"Authorization": "Bearer " + key},
            json={
                "topic": "one",
                "value": "Synthetic retry marker",
                "collection": "group",
            },
        )
    assert reply.json()["status"] == "saved"
    with h.db() as db:
        assert db.execute("SELECT count(*) FROM history").fetchone()[0] == 1
    assert (
        "diagnostic_projection_failed" in caplog.text
        and "Synthetic retry marker" not in caplog.text
    )


@pytest.mark.parametrize("queue_failed", [False, True])
def test_corrupt_audit_still_allows_disable(
    tmp_path, monkeypatch, queue_failed, caplog
):
    with contextmanager(web_domain)(tmp_path, monkeypatch) as d:
        admin = Browser(d).login(SUB)
        member = Browser(d).login("human", admin.invite())
        root = d.hub.path.parent
        with authority(root, monkeypatch) as auth:
            auth.issue("account")
            d.hub.managed = True
            old = auth.ledger.path.read_bytes()
            auth.ledger.path.write_bytes(b"{}")
            if queue_failed:
                auth.queue.rmdir()
            assert (
                admin.post("disable", target=member.owner, confirm="yes").status_code
                == 303
            )
            assert (
                admin.post("enable", target=member.owner, confirm="yes").status_code
                >= 400
            )
            with d.hub.db() as db:
                assert not db.execute(
                    "SELECT enabled FROM members WHERE owner=?", (member.owner,)
                ).fetchone()[0]
            assert "emergency_change_pending" in caplog.text
            if queue_failed:
                assert "emergency_queue_unavailable" in caplog.text
                return
            auth.ledger.path.write_bytes(old)
            (file,) = list(auth.queue.iterdir())
            contents = file.read_bytes()
            diag.housekeeping(d.hub)
            assert not file.exists()
            # Simulate a crash between audit receipt and queue unlink.
            file.write_bytes(contents)
            file.chmod(0o600)
            diag.housekeeping(d.hub)
            assert not file.exists()
            matched = [
                e
                for e in auth.events
                if e["action"] == "account.reconcile" and e["status"] == "applied"
            ]
            assert len(matched) == 1


def test_storage_and_upstream_failure_categories(tmp_path, monkeypatch):
    from httpx import ConnectError

    from personal_open_platform.hub.protected import ProtectionError

    h = Hub(tmp_path)
    host, key = h.connect("owner", "Synthetic Name")
    h.grant("owner", host, "collection", "group", ["read"])
    for exc, expected, stage in (
        (ConnectError("Synthetic provider cause"), "upstream_unavailable", "upstream"),
        (ProtectionError("Synthetic corrupt marker"), "integrity_failed", "storage"),
    ):

        def fail(*args, failure=exc, **kwargs):
            raise failure

        monkeypatch.setattr(entry.memory, "recall", fail)
        with TestClient(entry.create_entry(h), base_url="http://127.0.0.1:8020") as c:
            res = c.post(
                "/tools/recall_memory",
                json={"query": "Synthetic search"},
                headers={"Authorization": "Bearer " + key},
            ).json()
        assert res["error"] == expected and "Synthetic" not in str(res)
        (row,) = diag.query_projection(
            diag.path_for(h),
            {"request_id": res["request_id"]},
            identity=op.instance(tmp_path),
        )
        assert (
            row["stage"] == stage
            and row["error"] == expected
            and "Synthetic" not in str(row)
        )


def test_expire_request_history_without_touching_memory(tmp_path):
    from types import SimpleNamespace

    h = Hub(tmp_path)
    host, _ = h.connect("owner", "Synthetic Name")
    ref = uid()
    h.audit(
        SimpleNamespace(id=host, owner="owner"),
        "recall_memory",
        "hit",
        ref,
        started=time.monotonic(),
    )
    with h.db(True) as db:
        db.execute(
            "UPDATE audit SET created=unixepoch()-? WHERE id=?", (diag.LIFETIME, ref)
        )
    diag.housekeeping(h)
    with h.db() as db:
        for table in ("audit", "request_metrics"):
            assert not db.execute(
                f"SELECT id FROM {table} WHERE id=?", (ref,)
            ).fetchone()
        assert db.execute("SELECT id FROM hosts WHERE id=?", (host,)).fetchone()


def test_separate_process_cli_and_stop_before_restart(tmp_path, monkeypatch):
    """The process is separate, the fixture UID is shared. ACLs need a deployment test."""
    import subprocess
    import sys

    root = tmp_path / "business"
    issuer = tmp_path / "issuer"
    witness = tmp_path / "witness"
    state = tmp_path / "state"
    monitor = tmp_path / "monitor"
    projection = tmp_path / "diagnostics" / "projection.sqlite3"
    projection.parent.mkdir()
    projection.parent.chmod(0o750)
    projection.touch(mode=0o600)
    projection.chmod(0o640)
    for directory in root, issuer, witness, state, monitor:
        directory.mkdir(mode=0o700)
    module = "personal_open_platform.hub.ops_server"
    command = [sys.executable, "-m", module, "--root", str(root)]
    clean = {k: v for k, v in os.environ.items() if k in ("PATH", "LANG", "LC_ALL")}
    clean["PYTHONPATH"] = str(Path(op.__file__).resolve().parents[2])
    clean["OPENALONG_OPS_REVOCATIONS"] = str(issuer / "revocations.json")
    monkeypatch.setenv("OPENALONG_OPS_PROJECTION", str(projection))
    ref = diag.record(Hub(root), "owner", "recall_memory", "mcp", "miss")

    def run(*args, env=None):
        return subprocess.run(
            command + list(args),
            env=env or clean,
            check=True,
            capture_output=True,
            text=True,
            timeout=10,
        ).stdout.strip()

    signer = issuer / "signer"
    signer_key = run("key", "--credential", str(signer))
    issuer_env = {**clean, "OPENALONG_OPS_CREDENTIAL": str(signer)}
    run("revocations-init", env=issuer_env)
    storage = ["--state", str(state), "--witness", str(witness)]
    pub = run("init", *storage, "--uid", str(os.getuid()), "--issuer", signer_key)
    actor = tmp_path / "operator"
    actor_key = run("key", "--credential", str(actor))
    grant = issuer / "grant.json"
    now = int(time.time())
    grant.write_text(
        json.dumps(
            {
                "key": actor_key,
                "role": "support",
                "actions": ["diagnostics.export"],
                "uid": os.getuid(),
                "target": ref,
                "since": now - 60,
                "until": now + 300,
                "expires": now + 300,
                "kind": "agent",
                "case": uid(),
                "delegator": uid(),
            }
        )
    )
    with tempfile.TemporaryDirectory() as d:
        sock = Path(d) / "ops"
        config = {"OPENALONG_OPS_SOCKET": str(sock), "OPENALONG_OPS_PUBLIC": pub}
        issuer_env.update(config)
        actor_env = {**clean, **config, "OPENALONG_OPS_CREDENTIAL": str(actor)}
        monitor_env = {**clean, **config}

        @contextmanager
        def running():
            sock.unlink(missing_ok=True)
            process = subprocess.Popen(
                command
                + [
                    "serve",
                    *storage,
                    "--socket",
                    str(sock),
                    "--projection",
                    str(projection),
                ],
                env=clean,
            )
            try:
                for _ in range(200):
                    if sock.exists() or process.poll() is not None:
                        break
                    time.sleep(0.01)
                assert process.poll() is None and sock.exists()
                yield
            finally:
                process.terminate()
                process.wait(timeout=5)

        diagnostics_command = [
            sys.executable,
            "-m",
            "personal_open_platform.hub.diagnostics",
            "--root",
            str(root),
            "--request-id",
            ref,
        ]
        with running():
            run("issue", "--grant", str(grant), env=issuer_env)
            reply = subprocess.run(
                diagnostics_command,
                env=actor_env,
                check=True,
                capture_output=True,
                text=True,
                timeout=10,
            )
            assert json.loads(reply.stdout)["request_id"] == ref
            assert (
                int(
                    run(
                        "monitor",
                        "--checkpoint",
                        str(monitor / "checkpoint"),
                        "--witness",
                        str(witness),
                        env=monitor_env,
                    )
                )
                > 0
            )
        grant.write_text(json.dumps({"key": actor_key}))
        run("revoke", "--grant", str(grant), env=issuer_env)
        with running():
            denied = subprocess.run(
                diagnostics_command,
                check=False,
                env=actor_env,
                capture_output=True,
                text=True,
                timeout=10,
            )
            assert denied.returncode != 0 and not denied.stdout


def test_unknown_operation_resolution_is_a_separate_review(tmp_path, monkeypatch):
    with authority(tmp_path, monkeypatch) as auth:
        auth.issue("maintenance")
        with pytest.raises(OSError), op.privileged(tmp_path, "restore") as tx:
            raise OSError("Synthetic unresolved write")
        assert auth.events[-1]["status"] == "unknown"
        filters = {"request_id": tx.id, "conclusion": "applied"}
        with (
            pytest.raises(Fault),
            op.privileged(tmp_path, "audit.resolve", filters=filters),
        ):
            pytest.fail("operator cannot resolve own change")
        auth.issue("review", target=tx.id, actions=["audit.resolve"])
        with op.privileged(tmp_path, "audit.resolve", filters=filters):
            pass
        assert auth.events[-1]["scope"] == filters
        with (
            pytest.raises(Fault),
            op.privileged(tmp_path, "audit.resolve", filters=filters),
        ):
            pytest.fail("cannot replace a verified conclusion")
        assert "Synthetic unresolved write" not in str(auth.events)


def test_revocation_source_and_output_count_cannot_be_bypassed(tmp_path, monkeypatch):
    h = Hub(tmp_path)
    diag.record(h, "owner", "recall_memory", "mcp", "miss")
    with authority(tmp_path, monkeypatch) as auth:
        actor = auth.issue("support")
        with (
            pytest.raises(Fault, match="operation_outcome_unknown"),
            op.privileged(tmp_path, "diagnostics.export") as receipt,
        ):
            assert len(receipt.rows) == 1
            receipt.count = 99
        assert (
            auth.events[-1]["status"] == "interrupted"
            and auth.events[-1]["offered"] == 1
        )
        auth.use(auth.issuer)
        with (
            pytest.raises(Fault),
            op.privileged(tmp_path, "grant.revoke", grant={"key": actor}),
        ):
            pytest.fail("bypassed independent revocation state")
        auth.revoke(actor)
        with pytest.raises(Fault):
            auth.issue("support", key=actor)


@pytest.mark.parametrize("policy", ["revoked", "wrong_target", "wrong_action"])
def test_verified_denial_cannot_be_an_emergency(tmp_path, monkeypatch, policy, caplog):
    with contextmanager(web_domain)(tmp_path, monkeypatch) as d:
        admin = Browser(d).login(SUB)
        member = Browser(d).login("person", admin.invite())
        root = d.hub.path.parent
        with authority(root, monkeypatch) as auth:
            key = auth.issue(
                "account",
                target=uid() if policy == "wrong_target" else "*",
                actions=["account.enable"]
                if policy == "wrong_action"
                else ["account.disable"],
            )
            if policy == "revoked":
                auth.revoke(key)
            d.hub.managed = True
            with pytest.raises(Fault, match="operations_denied"):
                accounts.manage_access(
                    d.hub,
                    admin.token,
                    admin.csrf,
                    admin.owner,
                    member.owner,
                    False,
                    True,
                )
            with d.hub.db() as db:
                assert accounts.session(db, member.token)["owner"] == member.owner
            assert not list(auth.queue.iterdir())
            assert auth.events[-1]["status"] == "denied"
            assert "emergency_change_pending" not in caplog.text


def test_emergency_precommit_rejection_and_uncertain_io(tmp_path, monkeypatch, caplog):
    with contextmanager(web_domain)(tmp_path, monkeypatch) as d:
        admin = Browser(d).login(SUB)
        root = d.hub.path.parent
        with authority(root, monkeypatch) as auth:
            auth.issue("account")
            d.hub.managed = True
            with monkeypatch.context() as blocked:
                blocked.setenv("OPENALONG_OPS_SOCKET", str(tmp_path / "unavailable"))
                for target, error in (
                    (admin.owner, "last_admin"),
                    (uid(), "stale_status"),
                ):
                    with pytest.raises(Fault, match=error):
                        accounts.manage_access(
                            d.hub,
                            admin.token,
                            admin.csrf,
                            admin.owner,
                            target,
                            False,
                            True,
                        )
                    assert not list(auth.queue.iterdir())
                assert "emergency_needs_review" not in caplog.text
                with (
                    pytest.raises(OSError),
                    op.privileged(
                        root,
                        "account.disable",
                        uid(),
                        actor=admin.owner,
                        emergency=True,
                    ) as receipt,
                ):
                    raise OSError("synthetic unknown commit")
                assert (auth.queue / receipt.id).exists()


def test_preprovisioned_projection_preserves_permissions(tmp_path, monkeypatch):
    root = tmp_path / "root"
    h = Hub(root)
    diag.record(h, "owner", "recall_memory", "mcp", "miss")
    assert diag.path_for(h).stat().st_mode & 0o777 == 0o600
    shared = tmp_path / "shared" / "projection"
    shared.parent.mkdir()
    shared.parent.chmod(0o750)
    monkeypatch.setenv("OPENALONG_OPS_PROJECTION", str(shared))
    with pytest.raises(OSError), diag._create(h):
        pytest.fail("missing preprovisioned projection")
    assert not shared.exists()
    shared.touch(mode=0o600)
    with pytest.raises(OSError), diag._create(h):
        pytest.fail("unreadable projection")
    assert shared.stat().st_mode & 0o777 == 0o600
    shared.chmod(0o640)
    original = os.umask(0o077)
    try:
        ref = diag.record(h, "owner", "recall_memory", "mcp", "miss")
    finally:
        os.umask(original)
    assert shared.stat().st_mode & 0o777 == 0o640
    with authority(root, monkeypatch) as auth:
        auth.ledger.projection = shared
        auth.issue("support")
        with op.privileged(root, "diagnostics.export") as tx:
            assert tx.rows[0]["request_id"] == ref
            tx.count = len(tx.rows)
        with op.privileged(root, "diagnostics.readiness") as tx:
            tx.count = len(tx.rows)


def test_ledger_local_changes_do_not_wait_for_client_receipt(tmp_path, monkeypatch):
    with authority(tmp_path, monkeypatch) as auth:

        def no_finish(*args):
            pytest.fail("server waited for receipt of its own mutation")

        monkeypatch.setattr(auth.ledger, "finish", no_finish)
        auth.issue("retention")
        with op.privileged(tmp_path, "audit.expire"):
            pass
        assert [(e["action"], e["status"]) for e in auth.events] == [
            ("grant.issue", "started"),
            ("grant.issue", "applied"),
            ("audit.expire", "started"),
            ("audit.expire", "applied"),
        ]


def test_refresh_heartbeat_before_listener(tmp_path, monkeypatch, caplog):
    from types import SimpleNamespace

    clock = int(time.time())
    fake = SimpleNamespace(time=lambda: clock, monotonic=lambda: 1)
    for module in server, op:
        monkeypatch.setattr(module, "time", fake)
    with authority(tmp_path, monkeypatch) as auth:
        auth.issue("maintenance")
        auth.stop()
        clock += 120
        path = Path(os.environ["OPENALONG_OPS_SOCKET"])
        auth.server = server.Server(path, auth.ledger)
        assert auth.ledger.previous["heartbeat"] == clock
        auth.thread = threading.Thread(
            target=auth.server.serve_forever, args=(0.01,), daemon=True
        )
        auth.thread.start()
        with op.privileged(tmp_path, "inspect"):
            pass
        assert "audit_integrity_failed" not in caplog.text


def test_ordinary_query_errors_do_not_signal_corrupt_audit(
    tmp_path, monkeypatch, caplog
):
    with authority(tmp_path, monkeypatch) as auth:
        auth.issue("support")
        for value in (None, b"not a database"):
            if value:
                auth.ledger.projection.write_bytes(value)
            with (
                pytest.raises(Fault, match="operations_query_failed"),
                op.privileged(tmp_path, "diagnostics.read"),
            ):
                pytest.fail("unavailable projection")
            assert auth.events[-1]["status"] == "failed"
        auth.issue("review")
        monkeypatch.setattr(op, "MAX_REPLY", 1400)
        with (
            pytest.raises(Fault, match="operations_query_failed"),
            op.privileged(tmp_path, "audit.export"),
        ):
            pytest.fail("unexpected partial reply")
        assert auth.events[-1]["status"] == "failed"
        assert "audit_integrity_failed" not in caplog.text
        assert "operations_channel_interrupted" not in caplog.text
