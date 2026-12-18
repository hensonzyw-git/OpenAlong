"""Isolated encrypted recovery exercises with synthetic material only."""

import shutil
from contextlib import closing, contextmanager

import pytest

from personal_open_platform.hub import maintenance, vault
from personal_open_platform.hub.protected import ProtectionError
from personal_open_platform.hub.store import Hub


@contextmanager
def daily_snapshot(hub, path):
    key = hub.storage.key
    maintenance.backup(hub.path.parent, path, key)
    header, body = maintenance.point(path, key)
    assert header["purpose"] == "backup"
    with closing(
        vault.open_db(
            body,
            key,
            instance=header["instance"],
            generation=header["generation"],
            purpose="backup",
        )
    ) as db:
        db.row_factory = None
        yield db


def restored_copy(hub, directory):
    # Keep the fixture's original writer intact on its own independent head.
    directory.mkdir(parents=True, exist_ok=True)
    key = hub.storage.key
    archive = directory / "daily.oa"
    recovery = directory / ".oa-recovery"
    maintenance.backup(hub.path.parent, archive, key)
    shutil.copytree(hub.storage.recovery, recovery)
    maintenance.restore(directory, archive, key, recovery=recovery)
    return Hub(directory, key if hub.cipher else None, content_key=key, create=False)


@contextmanager
def simulate_rollback(domain, folder):
    """Capture an old encrypted file, then make a real change before reverting it."""
    source = folder / "before-change.oa"
    previous = domain.hub.path.read_bytes()
    maintenance.backup(domain.root, source, domain.key)
    yield
    domain.hub.path.write_bytes(previous)
    with pytest.raises(ProtectionError, match="recovery_required"):
        domain.restart()
    recovery = folder / "after-recovery" / ".oa-recovery"
    shutil.copytree(domain.hub.storage.recovery, recovery)
    domain.root = recovery.parent
    maintenance.restore(domain.root, source, domain.key, recovery=recovery)
    domain.restart()
