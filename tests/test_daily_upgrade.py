from contextlib import closing

import pytest
from test_web_console import web_domain

from personal_open_platform.hub import daily_schema, protected, vault_schema
from personal_open_platform.hub import maintenance as ops
from personal_open_platform.hub.store import encode


@pytest.fixture
def source(tmp_path, monkeypatch):
    (d,) = list(web_domain(tmp_path, monkeypatch))
    recovery = tmp_path / "independent"
    d.hub.storage.recovery.rename(recovery)
    yield d.root, d.key, recovery, tmp_path / "rollback", tmp_path / "baseline"


@pytest.mark.parametrize(
    "point", ["rollback", "marker", "journal", "head", "active", "baseline", None]
)
def test_upgrade_resume_exact_generation(monkeypatch, source, point):
    root, key, recovery, rollback, baseline = source
    repo = protected.Repository(root, key, recovery=recovery, managed=True)
    with repo.transaction() as db:
        old = vault_schema.inspect(db)
        rows = vault_schema.read(db, old)
    before = repo.state()
    marker = root / ".oa-maintenance"
    checkpoint = (root / ".authorization-checkpoint").read_bytes()
    original = protected.atomic
    targets = {
        "marker": marker,
        "journal": repo.journal,
        "head": repo.head,
        "active": repo.active,
        "baseline": baseline,
        "rollback": rollback,
    }

    def crash(path, *args, **kwargs):
        original(path, *args, **kwargs)
        if path == targets[point]:
            raise InterruptedError

    if point:
        with monkeypatch.context() as m:
            m.setattr(protected, "atomic", crash)
            m.setattr(ops, "atomic", crash)
            with pytest.raises(InterruptedError):
                ops.upgrade_schema(*source)
        if marker.exists():
            with pytest.raises(protected.ProtectionError):
                ops.upgrade_schema(
                    *source[:-1], baseline.with_name("other"), resume=True
                )
    assert (
        ops.upgrade_schema(*source, resume=marker.exists()) == before["generation"] + 1
    )
    assert not marker.exists() and repo.state()["term"] == before["term"]
    with closing(repo.load()[0]) as db:
        assert daily_schema.installed(db) and vault_schema.read(db, old) == rows
        assert (root / ".authorization-checkpoint").read_bytes() == checkpoint
    assert ops.point(rollback, key)[0]["purpose"] == "rollback"
    assert ops.point(baseline, key)[0]["purpose"] == "backup"
    with pytest.raises(protected.ProtectionError):
        ops.upgrade_schema(*source)


def test_target_path_and_denied_resume(source):
    root, _key, recovery, rollback, baseline = source
    assert ops.schema_target(recovery, rollback, baseline) == encode(
        ["daily-project-v2", str(recovery), str(rollback), str(baseline)]
    )
    with pytest.raises(protected.ProtectionError):
        ops.upgrade_schema(*source[:-1], rollback)
    baseline.symlink_to(root / "hub.sqlite3")
    with pytest.raises(protected.ProtectionError):
        ops.upgrade_schema(*source)


def test_ops_grant_requires_exact_target(source):
    from personal_open_platform.hub import operations, ops_server
    from personal_open_platform.hub.store import now, uid

    ledger = object.__new__(ops_server.Ledger)
    ledger.instance = uid()
    actor = uid()
    target = operations.code(ops.schema_target(*source[2:]))
    grant = {
        "since": 0,
        "until": now() + 60,
        "uid": 42,
        "actions": ["upgrade-schema"],
        "expires": now() + 60,
        "target": "*",
    }
    data = {"events": [], "grants": {actor: grant}}
    req = {
        "id": uid(),
        "action": "upgrade-schema",
        "instance": ledger.instance,
        "filters": {},
        "principal": "",
        "grant": None,
        "at": now(),
        "target": target,
    }
    with pytest.raises(ValueError):
        ledger._validate(data, actor, 42, req, now())
    grant["target"] = target
    ledger._validate(data, actor, 42, req, now())
