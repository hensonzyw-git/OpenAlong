"""D1-D6. Only synthetic data and ephemeral encryption keys."""

import json
import os
import sqlite3
from contextlib import closing

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from personal_open_platform.hub import accounts, continuous, semantic, store, vault
from personal_open_platform.hub.store import Hub, digest

OPTIONS = {"instance": "test-instance", "generation": 3, "purpose": "active"}


@pytest.fixture
def db():
    with closing(vault.new()) as current:
        with current:
            for owner in ("alpha", "beta"):
                current.execute(
                    "INSERT INTO hosts(id,owner,name,audience,created,expires) VALUES(?,?,?,'hub',1,100)",
                    (owner, owner, owner + "-connection"),
                )
                current.execute(
                    "INSERT INTO memories VALUES(?,?,?,'topic','topic',?,1,'owner',123,0)",
                    (owner, owner, owner + "-collection", owner + "-secret"),
                )
                current.execute(
                    "INSERT INTO history SELECT id,version,value,source,changed FROM memories WHERE owner=?",
                    (owner,),
                )
                current.execute(
                    "INSERT INTO projects(id,owner,title) VALUES(?,?,?)",
                    (owner, owner, owner + "-project"),
                )
                current.execute(
                    "INSERT INTO grants VALUES(?,'memory',?,'[\"read\"]')",
                    (owner, owner),
                )
        yield current


def test_logical_vault_roundtrip_and_restart(db, tmp_path):
    key = os.urandom(32)
    db.executescript(continuous.SCHEMA + semantic.CHECKPOINTS + accounts.web_schema())
    with db:
        db.executescript("""
        INSERT INTO domain VALUES(1, 'test', 1, NULL);
        INSERT INTO checkpoint VALUES(1,'initial');
        INSERT INTO members VALUES ('alpha','issuer','a',1,1,12,1,NULL);
        INSERT INTO members VALUES ('beta','issuer','b',0,1,13,1,NULL);
        INSERT INTO invites VALUES ('i','hashed','alpha',800,NULL,'beta');
        INSERT INTO events VALUES ('e','alpha','enable','beta',101,'ok');
        INSERT INTO records(rowid,id,project,actor,submitted,payload)
          VALUES (123,'r','beta','alpha',50,'{"text":"历史说明"}');
        INSERT INTO decisions(id,project,record,topic) VALUES('d','beta','r','决定依据');
        INSERT INTO audit VALUES ('request','alpha','alpha','test','ok',12);
        INSERT INTO request_metrics VALUES ('request',12,0,3.25);
        INSERT INTO services(id,owner,credential,audience)
          VALUES ('s','alpha',x'ff0081','hub');
        INSERT INTO import_batches VALUES ('b','alpha',10,1);
        INSERT INTO import_items(id,batch,state,payload) VALUES ('i','b','pending','draft-marker');
        """)
    logical = vault.inventory(db, key)
    data = vault.seal(db, key, **OPTIONS)
    assert data != vault.seal(db, key, **OPTIONS)
    for marker in ("alpha", "beta", "决定依据", "历史说明", "draft-marker"):
        assert marker.encode() not in data
        assert marker not in json.dumps(logical, ensure_ascii=False)
    file = tmp_path / "hub.sqlite3"
    file.write_bytes(data)
    with closing(sqlite3.connect(file)) as old, pytest.raises(sqlite3.DatabaseError):
        old.execute("SELECT * FROM sqlite_schema")
    with closing(vault.open_db(data, key, **OPTIONS)) as reopened:
        assert reopened.execute("PRAGMA database_list").fetchone()[2] == ""
        assert reopened.execute("PRAGMA temp_store").fetchone()[0] == 2
        assert reopened.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        assert reopened.execute("PRAGMA journal_mode").fetchone()[0] == "memory"
        assert vault.inventory(reopened, key) == logical
        assert reopened.execute("SELECT rowid FROM records").fetchone()[0] == 123
        assert reopened.execute("SELECT credential FROM services").fetchone()[
            0
        ] == bytes.fromhex("ff0081")
        # Do not fire a reauthorization trigger during restore; enable it afterwards.
        before = db.execute("SELECT marker FROM checkpoint").fetchone()[0]
        reopened.execute("UPDATE members SET enabled=0 WHERE owner='beta'")
        assert reopened.execute("SELECT marker FROM checkpoint").fetchone()[0] != before
        assert (
            db.execute("SELECT enabled FROM members WHERE owner='beta'").fetchone()[0]
            == 1
        )
    assert list(tmp_path.iterdir()) == [file]


@pytest.mark.parametrize(
    "mutation",
    [
        "INSERT INTO memory_candidates VALUES('c','alpha','beta','r','topic','topic','x',1,9,'reason')",
        "INSERT INTO memory_names VALUES('alpha','beta','x','','x',NULL)",
        "INSERT INTO project_bindings VALUES('alpha','repo','beta','alias','author',3,NULL,NULL)",
        "INSERT INTO memory_stops VALUES('alpha','reason','beta','x',1,'{}','[]'); UPDATE memories SET subject=NULL WHERE id='alpha'",
        "INSERT INTO import_batches VALUES ('batch','alpha',10,1); INSERT INTO import_items(id,batch,state,memory) VALUES('i','batch','added','beta')",
        "INSERT INTO records(id,project) VALUES('r','alpha'); INSERT INTO decisions(id,project,record) VALUES('d','beta','r')",
        """INSERT INTO records(id,project,payload) VALUES ('r','alpha','{}'),('s','beta','{"corrects":"r"}')""",
        """INSERT INTO model_scopes VALUES ('s','alpha','fixture','model','','{"ids":["m:beta"]}',1,'active',1,1)""",
        """INSERT INTO memory_changes VALUES ('e','alpha','change',1,'{}','{"beta":{"sharing":{}}}')""",
        "DELETE FROM memory_epoch",
        "INSERT INTO services(id,owner,audience) VALUES('s','beta','hub'); INSERT INTO requests(id,owner,host,service) VALUES('r','alpha','alpha','s')",
        "UPDATE grants SET target='beta' WHERE host='alpha'",
        "UPDATE memories SET owner='' WHERE id='alpha'",
        "UPDATE projects SET owner=NULL",
        "INSERT INTO request_metrics(id) VALUES('missing')",
        "INSERT INTO audit(id, action) VALUES('a','opaque_system_action')",
        "CREATE TABLE unexpected(id TEXT)",
        "ALTER TABLE projects ADD COLUMN unexpected TEXT",
        "DROP TABLE history",
    ],
)
def test_reject_ownership_and_schema_drift(db, mutation):
    db.executescript(mutation)
    with pytest.raises(vault.VaultError, match="^vault_integrity_failed$"):
        vault.seal(db, os.urandom(32), **OPTIONS)
    with pytest.raises(vault.VaultError):
        vault.import_legacy(db)


def test_legacy_import_reads_committed_wal_and_does_not_import_sql(db, tmp_path):
    file = tmp_path / "legacy"
    with closing(sqlite3.connect(file)) as writer:
        db.backup(writer)
        writer.execute("PRAGMA journal_mode=WAL")
        writer.executescript("""
        CREATE TRIGGER unknown AFTER INSERT ON projects BEGIN
          SELECT RAISE(ABORT,'old trigger ran');
        END;
        INSERT INTO audit VALUES ('a',NULL,'uid:7','diagnostics.export','started',1);
        """)
        assert (tmp_path / "legacy-wal").exists()
        with closing(sqlite3.connect(file.as_uri() + "?mode=ro", uri=True)) as legacy:
            with closing(vault.import_legacy(legacy)) as candidate:
                assert candidate.execute("SELECT id FROM audit").fetchone()[0] == "a"
                assert (
                    candidate.execute(
                        "SELECT count(*) FROM sqlite_schema WHERE name='unknown'"
                    ).fetchone()[0]
                    == 0
                )
                candidate.execute("INSERT INTO projects(id,owner) VALUES('p','owner')")
            assert legacy.execute("SELECT count(*) FROM projects").fetchone()[0] == 2


def test_early_import_has_reproducible_inventory_for_resume():
    key = os.urandom(32)
    with closing(sqlite3.connect(":memory:")) as source:
        source.executescript(store.SCHEMA)
        with closing(vault.import_legacy(source)) as first:
            before = vault.inventory(first, key)
        with closing(vault.import_legacy(source)) as again:
            assert vault.inventory(again, key) == before
        source.execute("INSERT INTO projects(id,owner) VALUES('p','beta')")
        with closing(vault.import_legacy(source)) as changed:
            assert vault.inventory(changed, key) != before


def test_manifest_context_missing_group_and_independent_data_keys(db):
    key = os.urandom(32)
    data = vault.seal(db, key, **OPTIONS)
    for options in ({"instance": "other"}, {"purpose": "backup"}, {"generation": 4}):
        with pytest.raises(vault.VaultError):
            vault.open_db(data, key, **(OPTIONS | options))
    with pytest.raises(vault.VaultError):
        vault.open_db(data, os.urandom(32), **OPTIONS)

    context = vault._context(**OPTIONS)
    cipher = AESGCM(vault._derive(key, "wrap", OPTIONS["instance"]))
    frames = []
    start = offset = len(vault.MAGIC) + vault.MAC
    while offset < len(data):
        alias, wrapped, size = vault.FRAME.unpack_from(data, offset)
        offset += vault.FRAME.size
        aad = context + alias
        frames.append(
            (vault._decrypt(cipher, wrapped, aad), data[offset : offset + size], aad)
        )
        offset += size
    assert len({f[0] for f in frames}) == 3
    with pytest.raises(InvalidTag):
        vault._decrypt(AESGCM(frames[1][0]), *frames[2][1:])
    for damaged in (
        data[:-1],
        data + b"extra",
        data[:start] + data[start + 1 :],
        data[:start] + data[start + vault.FRAME.size + len(frames[0][1]) :],
    ):
        with pytest.raises(vault.VaultError):
            vault.open_db(damaged, key, **OPTIONS)


def test_partial_recovery_proves_unchanged_group_only(db):
    key = os.urandom(32)
    before = vault.inventory(db, key)
    with closing(vault.clone(db)) as latest, closing(vault.clone(db)) as daily:
        continuous.invalidate_snapshot(daily)
        daily.commit()
        latest.execute("DELETE FROM grants WHERE host='alpha'")
        latest.execute("DELETE FROM memories WHERE owner='alpha'")
        latest.commit()
        current = vault.inventory(latest, key)
        old = vault.inventory(daily, key)
        assert before["authority"] != current["authority"]
        candidate, missing = vault.recover_groups(
            daily, key, old, current, source_inventory=before
        )
        with closing(candidate):
            assert len(missing) == 1
            assert len(missing[0]) == 64
            with pytest.raises(sqlite3.OperationalError, match="readonly"):
                candidate.execute("DELETE FROM history")
            assert (
                candidate.execute("SELECT owner FROM memories").fetchone()[0] == "beta"
            )
            assert candidate.execute("SELECT count(*) FROM history").fetchone()[0] == 1
            assert not candidate.execute(
                "SELECT 1 FROM hosts WHERE owner='alpha'"
            ).fetchone()
            assert daily.execute("SELECT count(*) FROM memories").fetchone()[0] == 2
        latest.execute("UPDATE memory_epoch SET rev='other'")
        with pytest.raises(vault.VaultError):
            vault.recover_groups(db, key, before, vault.inventory(latest, key))
        with pytest.raises(vault.VaultError):
            vault.recover_groups(daily, key, before, current)
        with pytest.raises(vault.VaultError):
            vault.recover_groups(db, key, before, before | {"authority": "0" * 64})


def test_partial_recovery_quarantines_dependent_invites_only(db):
    key = os.urandom(32)
    db.executescript(continuous.SCHEMA + semantic.CHECKPOINTS + accounts.web_schema())
    db.executescript("""
        INSERT INTO members VALUES ('alpha','issuer','a',1,1,1,1,NULL);
        INSERT INTO members VALUES ('beta','issuer','b',0,1,1,1,NULL);
        INSERT INTO members VALUES ('gamma','issuer','c',1,1,1,1,NULL);
        INSERT INTO invites VALUES ('i','hashed','alpha',800,NULL,'beta');
        INSERT INTO events VALUES ('i','alpha','invite','i',100,'ok');
        INSERT INTO events VALUES ('r','beta','registered','i',101,'ok');
        INSERT INTO events VALUES ('k','beta','issue_key','beta',102,'ok');
        """)
    before = vault.inventory(db, key)
    with closing(vault.clone(db)) as latest:
        latest.execute("UPDATE memories SET value='changed' WHERE owner='beta'")
        candidate, missing = vault.recover_groups(
            db, key, before, vault.inventory(latest, key)
        )
    with closing(candidate):
        assert len(missing) == 2
        assert [r[0] for r in candidate.execute("SELECT owner FROM members")] == [
            "gamma"
        ]
        assert not candidate.execute("SELECT 1 FROM invites").fetchone()
        assert {r[0] for r in candidate.execute("SELECT action FROM events")} == {
            "invite",
            "registered",
        }


def test_legacy_credentials_verified_without_guessing_wiki_locator(db, tmp_path):
    key = os.urandom(32)
    hub = Hub(tmp_path, key)
    assert vault.verify_credentials(db, key) == 0
    db.executescript(continuous.SCHEMA + semantic.CHECKPOINTS + accounts.web_schema())

    def seal(ref):
        return hub.seal("alpha", ref, "测试内容")

    with db:
        db.execute(
            "INSERT INTO services(id,owner,audience,credential) VALUES('s','alpha','hub',?)",
            (seal("s"),),
        )
        db.execute(
            "INSERT INTO requests(id,owner,host,service,payload) VALUES('p','alpha','alpha','s',?)",
            (seal("p"),),
        )
        db.execute(
            "INSERT INTO requests(id,owner,host,service,receipt) VALUES('r','alpha','alpha','s',?)",
            (seal("r"),),
        )
        db.execute(
            "INSERT INTO requests(id,host,service,receipt) VALUES('t','alpha','s','historical text')"
        )
        db.execute(
            "INSERT INTO confirmations(id,owner,host,payload) VALUES('c','alpha','alpha',?)",
            (seal("c"),),
        )
        db.execute(
            "INSERT INTO wiki_refs VALUES(?,'s',?)",
            (digest("old-locator"), seal("old-locator")),
        )
    before = db.total_changes
    assert vault.verify_credentials(db, key) == 1
    with pytest.raises(vault.VaultError, match="^vault_integrity_failed$"):
        vault.verify_credentials(db, os.urandom(32))
    assert db.total_changes == before
    for table, column, ref in (
        ("services", "credential", "s"),
        ("requests", "payload", "p"),
        ("requests", "receipt", "r"),
        ("confirmations", "payload", "c"),
    ):
        with pytest.raises(vault.VaultError), db:
            db.execute(
                f"UPDATE {table} SET {column}=? WHERE id=?", (seal("other"), ref)
            )
            vault.verify_credentials(db, key)
        assert vault.verify_credentials(db, key) == 1
