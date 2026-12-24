import json
import sqlite3
from contextlib import closing

import pytest
from daily_fixture import daily_domain  # noqa: F401
from test_daily_recovery import preview

from personal_open_platform.hub import daily_schema, vault, vault_schema
from personal_open_platform.hub.store import now, uid


def denied(db, sql, args=()):
    with pytest.raises(sqlite3.IntegrityError):
        db.execute(sql, args)


def test_immutable_after_cached_and_cold_read(daily):
    x = daily
    x.post("model_enable")
    x.save()
    x.run()
    for cold in (False, True):
        if cold:
            x.hub.storage.cached = None
        with x.hub.db() as db, closing(vault.clone(db)) as copy:
            copy.execute("PRAGMA trusted_schema=OFF")
            for recursive in (0, 1):
                copy.execute(f"PRAGMA recursive_triggers={recursive}")
                for table in (
                    "daily_messages",
                    "daily_deliveries",
                    "daily_snapshots",
                    "daily_conversations",
                    "daily_versions",
                    "daily_job_messages",
                    "daily_folds",
                    "records",
                ):
                    denied(copy, f"DELETE FROM {table}")
                    denied(
                        copy, f"INSERT OR REPLACE INTO {table} SELECT * FROM {table}"
                    )
                for table in ("daily_messages", "daily_deliveries"):
                    denied(copy, f"UPDATE {table} SET body='改写'")
                denied(copy, "UPDATE daily_versions SET work_id='wrong'")
                denied(copy, "UPDATE daily_versions SET retired=1")
                denied(copy, "UPDATE daily_versions SET parent_id=id")
                denied(
                    copy,
                    """INSERT OR REPLACE INTO daily_messages(rowid,id,conversation,seq,role,body,byte_length,sha256,protected)
                    SELECT rowid,'new',conversation,100,role,body,byte_length,sha256,protected FROM daily_messages LIMIT 1""",
                )
                denied(copy, "UPDATE daily_jobs SET snapshot=NULL,state='sending'")
                denied(copy, "UPDATE daily_attempts SET call_no=0")
                denied(copy, "UPDATE daily_attempts SET call_no=5")
            copy.execute("UPDATE daily_jobs SET snapshot=NULL")
            with pytest.raises(vault_schema.VaultError):
                vault.inventory(copy, x.d.key)


def test_scope_and_tombstone(daily):
    x = daily
    vid = x.save()
    cid = x.call("read", version_id=vid)["conversation_id"]
    with x.hub.db() as db, closing(vault.clone(db)) as copy:
        pid = copy.execute("SELECT project FROM daily_projects").fetchone()[0]
        denied(copy, "INSERT INTO daily_delete_scopes VALUES(?,?)", (pid, cid))
        copy.execute(
            "INSERT INTO daily_tombstones VALUES(?,?,'conversation',?,?,?,?)",
            (uid(), pid, cid, cid, now(), now() + 600),
        )
        denied(copy, "DELETE FROM daily_messages")
        denied(copy, "INSERT INTO daily_delete_scopes VALUES('other',?)", (cid,))
        copy.execute("INSERT INTO daily_delete_scopes VALUES(?,?)", (pid, cid))
        with pytest.raises(vault_schema.VaultError):
            vault.inventory(copy, x.d.key)
    x.post("delete_confirm", status=200, **preview(x, cid))
    with x.hub.db(True) as db:
        denied(db, "DELETE FROM daily_tombstones")
        denied(db, "UPDATE daily_tombstones SET reject_until=0")
        denied(db, "UPDATE daily_versions SET retired=0")
        assert not db.execute("SELECT * FROM daily_delete_scopes").fetchone()


def test_restore_preserves_declared_and_legacy_anchors(daily):
    x = daily
    x.save()
    x.save(delivery_role="reference")
    with x.hub.db() as db:
        data = vault_schema.read(db, vault_schema.inspect(db))
    with closing(vault_schema.restore(data)) as restored:
        old, new = [
            json.loads(r[0])
            for r in restored.execute(
                "SELECT anchor FROM daily_deliveries ORDER BY rowid"
            )
        ]
        assert "delivery_role" not in old and new["delivery_role"] == "reference"
    idx = vault_schema.registry()[3]["daily_deliveries"].index("anchor") + 1
    rows = data["daily_deliveries"]
    for invalid in (None, "published", ["main"]):
        bad = json.dumps({**new, "delivery_role": invalid})
        rows[1] = (*rows[1][:idx], bad, *rows[1][idx + 1 :])
        with pytest.raises(vault_schema.VaultError):
            vault_schema.restore(data)


def test_restore_validates_rows_not_only_triggers(daily):
    x = daily
    x.save()
    with x.hub.db() as db:
        data = vault_schema.read(db, vault_schema.inspect(db))
        rows = data["daily_messages"]
        rows[0] = (*rows[0][:5], "tampered", *rows[0][6:])
        with pytest.raises(vault_schema.VaultError):
            vault_schema.restore(data)
        with closing(vault.clone(db)) as copy:
            copy.execute("DROP TRIGGER dp_vd")
            with pytest.raises(vault_schema.VaultError):
                daily_schema.check_integrity(copy)


def test_cross_owner_references_and_invalid_fold_edges(daily):
    from daily_fixture import Daily

    x = daily
    y = Daily(x.d, "alternate")
    for u in x, y:
        u.post("model_enable")
        u.save()
    assert x.run() == 2
    with x.hub.db() as db, closing(vault.clone(db)) as copy:
        first, second = copy.execute("SELECT id,snapshot FROM daily_jobs").fetchall()
        copy.execute("UPDATE daily_jobs SET state='sending'")
        for jid in first[0], second[0]:
            mid, cid = copy.execute(
                """SELECT m.id,m.conversation FROM daily_messages m
              JOIN daily_snapshots s ON s.conversation=m.conversation
              WHERE s.id=? AND m.seq=4""",
                (first[1],),
            ).fetchone()
            denied(
                copy,
                "INSERT INTO daily_folds VALUES(?,?,?,?,?,?,NULL,1)",
                (uid(), cid, mid, jid, "greeting", now()),
            )
            mid = copy.execute(
                "SELECT id FROM daily_messages WHERE conversation=? AND seq=2", (cid,)
            ).fetchone()[0]
            if jid == second[0]:
                denied(
                    copy,
                    "INSERT INTO daily_folds VALUES(?,?,?,?,?,?,NULL,1)",
                    (uid(), cid, mid, jid, "duplicate", now()),
                )
            denied(
                copy,
                "INSERT INTO daily_folds VALUES(?,?,?,?,?,?,NULL,1)",
                (uid(), cid, mid, jid, "duplicate", now() + 24 * 86400),
            )
        denied(copy, "INSERT INTO daily_job_messages VALUES(?,?)", (second[0], mid))
        data = vault_schema.read(db, vault_schema.inspect(db))
        for table, key in [
            ("daily_access", "owner"),
            ("daily_attempts", "owner"),
            ("daily_jobs", "project"),
            ("daily_conversations", "origin_host"),
            ("daily_folds", "job"),
        ]:
            rows = data[table]
            col = vault_schema.registry()[3][table].index(key) + 1
            wrong = next(r for r in rows if r[col] != rows[0][col])
            bad = (*rows[0][:col], wrong[col], *rows[0][col + 1 :])
            with pytest.raises((vault_schema.VaultError, sqlite3.IntegrityError)):
                vault_schema.restore({**data, table: [bad, *rows[1:]]})
