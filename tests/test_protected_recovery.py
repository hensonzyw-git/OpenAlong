"""Real encrypted files, synthetic tenants and injected power loss."""

import os
import shutil
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing

import pytest

from personal_open_platform.hub import maintenance as m
from personal_open_platform.hub import memory, protected, store
from personal_open_platform.hub.store import Hub

GROUP = "Synthetic category"
MARK = "oa-hidden-text-session"
ACCOUNT = "owner-a"


def seed(root, key=None):
    key = key or os.urandom(32)
    h = Hub(root, key)
    row = memory.manage(
        h, ACCOUNT, operation="save", collection=GROUP, topic="早餐", value=MARK
    )
    return h, key, row["id"]


def values(h):
    with h.db() as db:
        return [
            row[0] for row in db.execute("SELECT value FROM memories ORDER BY rowid")
        ]


def test_static_protection_and_incomplete_initialization(tmp_path):
    root = tmp_path / "live"
    recovery = tmp_path / "independent"
    key = os.urandom(32)
    recovery.mkdir(mode=0o700)
    with pytest.raises(protected.ProtectionError):
        Hub(root, key, managed=True, recovery=recovery)
    h = Hub(root, key, managed=True, recovery=recovery, create=True)
    memory.manage(
        h, ACCOUNT, operation="save", collection=GROUP, topic="早餐", value=MARK
    )
    for path in tmp_path.rglob("*"):
        if path.is_file():
            data = path.read_bytes()
            assert MARK.encode() not in data and key not in data
    with closing(sqlite3.connect(h.path)) as old, pytest.raises(sqlite3.DatabaseError):
        old.execute("CREATE TABLE bypass(x)")
    before = h.path.read_bytes()
    with pytest.raises(ValueError):
        Hub(root, os.urandom(32), managed=True, recovery=recovery)
    assert h.path.read_bytes() == before
    h.path.unlink()
    with pytest.raises(ValueError):
        Hub(root, key, recovery=recovery)
    assert not h.path.exists()


def test_concurrent_generation_and_rollback(tmp_path):
    h, key, mid = seed(tmp_path)
    content = h.path.read_bytes()
    receipt = h.storage.active.read_bytes()
    instances = [Hub(tmp_path, key) for _ in range(2)]

    def add(i):
        with instances[i % 2].db(True) as db:
            db.execute(
                "INSERT INTO projects VALUES(?,?,?,?,?)",
                (str(i), ACCOUNT, MARK, "t", "p"),
            )

    with ThreadPoolExecutor(max_workers=3) as pool:
        list(pool.map(add, range(8)))
    with h.db() as db:
        assert db.execute("SELECT count(*) FROM projects").fetchone()[0] == 8
    memory.manage(h, ACCOUNT, operation="delete", mid=mid, version=1)
    h.path.write_bytes(content)
    h.storage.active.write_bytes(receipt)
    with pytest.raises(protected.ProtectionError, match="recovery_required"):
        values(h)
    with pytest.raises(protected.ProtectionError, match="recovery_required"):
        Hub(tmp_path, key)


@pytest.mark.parametrize("committed", [False, True])
def test_crash_at_commit_boundary(tmp_path, monkeypatch, committed):
    h, key, mid = seed(tmp_path)
    orig = protected.atomic

    def fail(path, data, **opts):
        if path == (h.storage.active if committed else h.storage.head):
            raise OSError("simulated power cut")
        orig(path, data, **opts)

    with monkeypatch.context() as patch:
        patch.setattr(protected, "atomic", fail)
        with pytest.raises(OSError):
            memory.manage(h, ACCOUNT, operation="delete", mid=mid, version=1)
    after = Hub(tmp_path, key)
    assert values(after) == ([] if committed else [MARK])
    assert not after.storage.journal.exists()
    assert len(list(after.storage.recovery.glob("*.sealed"))) == 1


def test_restore_latest_preserves_corrections_and_fences_old_writer(tmp_path):
    root = tmp_path / "live"
    h, key, mid = seed(root)
    who, token = h.connect(ACCOUNT, "reader")
    source = tmp_path / "day1"
    m.backup(root, source, key)
    assert MARK.encode() not in source.read_bytes()
    memory.manage(h, ACCOUNT, operation="delete", mid=mid, version=1)
    other = memory.manage(
        h, ACCOUNT, operation="save", collection=GROUP, topic="饮食", value="later"
    )
    memory.manage(
        h, ACCOUNT, operation="save", mid=other["id"], version=1, value="corrected"
    )
    h.revoke(ACCOUNT, who)
    dest = tmp_path / "fresh"
    rec = h.storage.recovery
    m.restore(dest, source, key, recovery=rec)
    moved = Hub(dest, key, recovery=rec)
    assert values(moved) == ["corrected"]
    with pytest.raises(store.Fault):
        moved.authenticate(token, "hub")
    with pytest.raises(protected.ProtectionError, match="writer_fenced"):
        h.connect(ACCOUNT, "old")
    memory.manage(
        moved, ACCOUNT, operation="save", collection=GROUP, topic="地域", value="west"
    )
    assert values(moved) == ["corrected", "west"]


def test_lost_replica_only_verified_groups(tmp_path):
    root = tmp_path / "live"
    h, key, mid = seed(root)
    memory.manage(
        h, "untouched", operation="save", collection=GROUP, topic="颜色", value="green"
    )
    source = tmp_path / "daily"
    m.backup(root, source, key)
    memory.manage(h, ACCOUNT, operation="delete", mid=mid, version=1)
    rec = h.storage.recovery
    head = h.storage.state()
    (rec / h.storage.filename(head)).unlink()
    with pytest.raises(protected.ProtectionError, match="latest_state_required"):
        m.restore(tmp_path / "target", source, key, recovery=rec)
    candidate, missing = m.restore(
        tmp_path / "target", source, key, recovery=rec, activate=False
    )
    with closing(candidate):
        assert missing
        assert [r[0] for r in candidate.execute("SELECT value FROM memories")] == [
            "green"
        ]
    assert not (tmp_path / "target/hub.sqlite3").exists()


def test_rotate_and_substitute(tmp_path):
    h, key, _mid = seed(tmp_path)
    second = os.urandom(32)
    gen = m.rotate(tmp_path, key, second, recovery=h.storage.recovery)
    after = Hub(tmp_path, key, content_key=second)
    assert after.storage.state()["generation"] == gen and values(after) == [MARK]
    with pytest.raises(ValueError):
        Hub(tmp_path, key)
    data = bytearray(h.path.read_bytes())
    data[-1] ^= 1
    h.path.write_bytes(data)
    with pytest.raises(ValueError):
        after.connect("other", "attempt")
    assert h.path.read_bytes() == data


def test_backup_limits_original_timestamps(tmp_path, monkeypatch):
    root = tmp_path / "live"
    _h, key, _ = seed(root)
    dest = tmp_path / "backups"
    dest.mkdir()
    clock = int(m.time.time())
    monkeypatch.setattr(m.time, "time", lambda: clock)
    for i in range(9):
        m.backup(root, dest / f"hub-{i}", key)
        clock += 1
    assert m.expire(dest, key) == 2
    oldest = dest / "hub-2"
    assert oldest.is_file()
    copy = dest / "rollback-copied"
    shutil.copy(oldest, copy)
    clock += protected.LIFETIME
    with pytest.raises(protected.ProtectionError, match="expired"):
        m.point(copy, key)
    assert m.expire(dest, key) == 8 and not any(dest.iterdir())


def test_legacy_database_requires_verified_scope(tmp_path):
    dbfile = tmp_path / "hub.sqlite3"
    key = os.urandom(32)
    with closing(sqlite3.connect(dbfile)) as db, db:
        db.executescript(store.SCHEMA)
        db.execute(
            "INSERT INTO projects VALUES(?,?,?,?,?)", ("x", ACCOUNT, MARK, "a", "b")
        )
    initial = dbfile.read_bytes()
    rollback = tmp_path / "rollback-initial"
    recovery = tmp_path / ".oa-recovery"
    with pytest.raises(protected.ProtectionError, match="copy_inventory_required"):
        m.migrate(tmp_path, key, recovery=recovery, rollback=rollback)
    assert initial == dbfile.read_bytes()
    m.migrate(tmp_path, key, recovery=recovery, rollback=rollback, confirmed=True)
    assert MARK.encode() not in dbfile.read_bytes() + rollback.read_bytes()
    with Hub(tmp_path, key).db() as db:
        assert db.execute("SELECT title FROM projects").fetchone()[0] == MARK


@pytest.mark.parametrize("operation", ["migrate", "restore", "rotate"])
@pytest.mark.parametrize("after_head", [False, True])
def test_restart_interrupted_maintenance(tmp_path, monkeypatch, operation, after_head):
    key = os.urandom(32)
    rotated = os.urandom(32)
    root = tmp_path / "live"
    root.mkdir()
    recovery = tmp_path / "separate"
    recovery.mkdir()
    archive = tmp_path / "daily"
    destination = tmp_path / "other"
    if operation == "migrate":
        with closing(sqlite3.connect(root / "hub.sqlite3")) as db, db:
            db.executescript(store.SCHEMA)
            db.execute(
                "INSERT INTO projects VALUES(?,?,?,?,?)", ("x", ACCOUNT, MARK, "a", "b")
            )

        def action():
            m.migrate(root, key, recovery=recovery, rollback=archive, confirmed=True)
    else:
        hub = Hub(root, key, recovery=recovery)
        with hub.db(True) as db:
            db.execute(
                "INSERT INTO projects VALUES(?,?,?,?,?)", ("x", ACCOUNT, MARK, "a", "b")
            )
        m.backup(root, archive, key, recovery=recovery)

        def action():
            if operation == "rotate":
                m.rotate(root, key, rotated, recovery=recovery)
            else:
                m.restore(destination, archive, key, recovery=recovery)

    write = protected.atomic

    def interrupted(file, data, **opts):
        if file.name == ("head" if not after_head else ".oa-active"):
            raise OSError("power lost")
        write(file, data, **opts)

    with monkeypatch.context() as patch:
        patch.setattr(protected, "atomic", interrupted)
        with pytest.raises(OSError, match="power lost"):
            action()
    if operation == "migrate":
        m.resume(root, key, recovery=recovery)
    elif operation == "restore":
        action()
        root = destination
    elif not after_head:
        action()
    with Hub(
        root,
        key,
        recovery=recovery,
        content_key=rotated if operation == "rotate" else key,
    ).db() as db:
        assert db.execute("SELECT title FROM projects").fetchone()[0] == MARK
    assert len(list(recovery.glob("*.sealed"))) == 1


def test_unknown_replica_is_not_removed(tmp_path):
    hub, key, _ = seed(tmp_path)
    head = hub.storage.state()
    unknown = hub.storage.recovery / (head["instance"] + "-" + "0" * 64 + ".sealed")
    unknown.write_bytes(b"unknown future generation")
    with pytest.raises(protected.ProtectionError, match="unverified_replica"):
        Hub(tmp_path, key)
    assert unknown.read_bytes() == b"unknown future generation"
    with pytest.raises(protected.ProtectionError, match="same_recovery_directory"):
        Hub(tmp_path, key, recovery=tmp_path)


@pytest.mark.parametrize("committed", [False, True])
def test_interrupted_explicit_initialization(tmp_path, monkeypatch, committed):
    root, recovery = tmp_path / "data", tmp_path / "rec"
    recovery.mkdir(mode=0o700)
    key = os.urandom(32)
    orig = protected.atomic

    def fail(path, data, **opts):
        if path == (root / ".oa-active" if committed else recovery / "head"):
            raise OSError("power loss")
        orig(path, data, **opts)

    with monkeypatch.context() as patch:
        patch.setattr(protected, "atomic", fail)
        with pytest.raises(OSError):
            Hub(root, key, managed=True, recovery=recovery, create=True)
    with pytest.raises(ValueError):
        Hub(root, os.urandom(32), managed=True, recovery=recovery, create=True)
    h = Hub(root, key, managed=True, recovery=recovery, create=not committed)
    assert h.storage.state()["generation"] == 1
    assert len(list(recovery.glob("*.sealed"))) == 1


def test_retention_report_keeps_unknown_and_warns(tmp_path, monkeypatch):
    from personal_open_platform.hub import operations

    alerts = []
    monkeypatch.setattr(operations, "alert", alerts.append)
    root = tmp_path / "instance"
    folder = tmp_path / "points"
    folder.mkdir()
    h, key, _ = seed(root)
    repo = h.storage
    head = repo.state()
    clock = int(m.time.time())
    monkeypatch.setattr(m.time, "time", lambda: clock)
    assert repo.backup_status(head) is None
    m.backup(root, folder / "sample", key)
    assert m.expire(folder, key, recovery=repo.recovery) == 0
    assert repo.backup_status(head)["latest"] == clock
    clock += protected.LIFETIME - protected.DAY
    assert repo.backup_status(head)["stale"]
    m.expire(folder, key, recovery=repo.recovery)
    assert "recovery_point_at_risk" in alerts
    (folder / "unknown").write_bytes(b"unrecognized")
    clock += protected.DAY
    with pytest.raises(ValueError, match="unverified"):
        m.expire(folder, key, recovery=repo.recovery)
    report = repo.backup_status(head)
    assert report["deleted"] == report["unverified"] == 1 and report["latest"] is None
    assert (folder / "unknown").is_file()
    (repo.recovery / ".oa-backups").write_bytes(b"bad")
    assert repo.backup_status(head) is None and "storage_integrity_failed" in alerts


def test_recovery_dir_not_writable_by_others(tmp_path):
    recovery = tmp_path / "rec"
    recovery.mkdir()
    recovery.chmod(0o777)
    with pytest.raises(protected.ProtectionError, match="unsafe_storage"):
        Hub(
            tmp_path / "data",
            os.urandom(32),
            managed=True,
            recovery=recovery,
            create=True,
        )


def test_privilege_scope_and_offline_preview(tmp_path, monkeypatch, capsys):
    import base64
    import json
    from contextlib import contextmanager
    from types import SimpleNamespace

    from personal_open_platform.hub import operations

    h, key, _ = seed(tmp_path / "original")
    dest = tmp_path / "new"
    source = tmp_path / "copy"
    m.backup(h.path.parent, source, key)
    scope = []

    @contextmanager
    def record(root, action, target):
        scope.append((root, action, target))
        yield operations.Receipt(id="test")

    monkeypatch.setattr(operations, "privileged", record)
    for name in ("POP_CONTENT_KEY", "POP_HUB_KEY", "POP_BACKUP_KEY"):
        monkeypatch.delenv(name, raising=False)
    args = SimpleNamespace(
        root=dest,
        maintenance="inspect",
        backup=None,
        point=source,
        recovery_directory=h.storage.recovery,
    )
    with pytest.raises(ValueError, match="invalid_maintenance_point"):
        m.run(args)
    assert scope[-1] == (dest, "inspect", str(dest.resolve()))
    args.maintenance = "restore"
    args.verify_only = True
    with pytest.raises(ValueError, match="protection_key_required"):
        m.run(args)
    assert scope[-1] == (dest, "restore", str(source.resolve()))
    monkeypatch.setenv("POP_CONTENT_KEY", base64.b64encode(key).decode())
    m.run(args)
    output = json.loads(capsys.readouterr().out)
    assert not output["activated"] and not output["unverified_groups"]
    assert not (dest / "hub.sqlite3").exists()


def test_rotated_storage_still_authenticates_provider_key(tmp_path):
    from personal_open_platform.hub import vault

    hub, key, _ = seed(tmp_path)
    with hub.db(True) as db:
        db.execute(
            "INSERT INTO services(id,owner,audience,credential) VALUES('s',?,'hub',?)",
            (ACCOUNT, hub.seal(ACCOUNT, "s", "protected")),
        )
    new = os.urandom(32)
    m.rotate(tmp_path, key, new, recovery=hub.storage.recovery)
    before = hub.path.read_bytes()
    with pytest.raises(vault.VaultError):
        Hub(tmp_path, os.urandom(32), content_key=new)
    assert hub.path.read_bytes() == before
    assert values(Hub(tmp_path, key, content_key=new)) == [MARK]


@pytest.mark.parametrize("action", ["write", "rotate", "restore"])
def test_cleanup_can_be_interrupted_during_rollback(tmp_path, monkeypatch, action):
    root, recovery = tmp_path / "main", tmp_path / "rec"
    recovery.mkdir()
    key = os.urandom(32)
    hub = Hub(root, key, recovery=recovery)
    row = memory.manage(
        hub, ACCOUNT, operation="save", collection=GROUP, topic="item", value=MARK
    )
    point = tmp_path / "copy"
    m.backup(root, point, key, recovery=recovery)
    dest = tmp_path / "takeover" if action == "restore" else root
    write = protected.atomic

    def stop_before_commit(path, data, **kwargs):
        if path == recovery / "head":
            raise OSError("simulated commit interruption")
        write(path, data, **kwargs)

    def restart():
        if action == "restore":
            m.restore(dest, point, key, recovery=recovery)
        return Hub(dest, key, recovery=recovery)

    with monkeypatch.context() as patch:
        patch.setattr(protected, "atomic", stop_before_commit)
        with pytest.raises(OSError, match="commit interruption"):
            if action == "write":
                memory.manage(
                    hub, ACCOUNT, operation="delete", mid=row["id"], version=1
                )
            elif action == "rotate":
                m.rotate(root, key, os.urandom(32), recovery=recovery)
            else:
                restart()
    assert len(list(recovery.glob("*.sealed"))) == 2

    def unavailable(*args, **kwargs):
        raise OSError("simulated cleanup interruption")

    with monkeypatch.context() as patch:
        patch.setattr(protected.Repository, "clean", unavailable)
        with pytest.raises(OSError, match="cleanup interruption"):
            restart()
    assert (dest / ".oa-transition").is_file()
    assert values(restart()) == [MARK]
    assert len(list(recovery.glob("*.sealed"))) == 1


def test_takeover_after_commit_without_source_machine(tmp_path, monkeypatch):
    root, recovery, dest = tmp_path / "main", tmp_path / "rec", tmp_path / "takeover"
    recovery.mkdir()
    key = os.urandom(32)
    hub = Hub(root, key, recovery=recovery)
    row = memory.manage(
        hub, ACCOUNT, operation="save", collection=GROUP, topic="item", value=MARK
    )
    source = tmp_path / "backup"
    m.backup(root, source, key, recovery=recovery)

    def lose_machine(*args, **kwargs):
        raise OSError("source machine unavailable")

    with monkeypatch.context() as patch:
        patch.setattr(protected.Repository, "activate", lose_machine)
        with pytest.raises(OSError, match="source machine unavailable"):
            memory.manage(hub, ACCOUNT, operation="delete", mid=row["id"], version=1)
    root.rename(tmp_path / "offline")
    assert len(list(recovery.glob("*.sealed"))) == 2
    candidate, missing = m.restore(dest, source, key, recovery=recovery, activate=False)
    candidate.close()
    assert not missing and len(list(recovery.glob("*.sealed"))) == 2
    m.restore(dest, source, key, recovery=recovery)
    assert not values(Hub(dest, key, recovery=recovery))
    assert len(list(recovery.glob("*.sealed"))) == 1
