"""Optional SQL regression with an empty, private PostgreSQL cluster and tenant RLS."""

import os
import subprocess
from concurrent.futures import ThreadPoolExecutor
from itertools import repeat
from pathlib import Path
from tempfile import TemporaryDirectory

import psycopg
import pytest

from personal_open_platform.hub.identity import RoleView
from personal_open_platform.hub.store import Fault

RESOURCE = "https://platform.invalid/mcp/"
TEMPLATE = Path(__file__).parents[1] / "scripts" / "continuous_view.sql"


@pytest.fixture()
def cluster(monkeypatch):
    location = os.getenv("POP_TEST_POSTGRES_BIN")
    if not location:
        pytest.skip("set POP_TEST_POSTGRES_BIN to a PostgreSQL 14+ bin directory")
    for key in list(os.environ):
        if key.startswith("PG"):
            monkeypatch.delenv(key)

    def run(name, *args):
        subprocess.run([Path(location) / name, *args], check=True, capture_output=True)

    # A long pytest path may exceed the Unix socket limit on macOS.
    with TemporaryDirectory(dir="/tmp") as root:
        data = Path(root) / "data"
        run(
            "initdb",
            "-D",
            data,
            "-U",
            "operator",
            "--auth-local=trust",
            "--auth-host=reject",
            "--no-locale",
            "-E",
            "UTF8",
        )
        run(
            "pg_ctl",
            "-D",
            data,
            "-l",
            Path(root) / "log",
            "-o",
            f"-h '' -k {root}",
            "-w",
            "start",
        )
        try:
            yield root, run
        finally:
            run("pg_ctl", "-D", data, "-m", "fast", "-w", "stop")


@pytest.fixture()
def tenant_db(cluster):
    root, run = cluster
    dsn = f"host={root} dbname=postgres"
    with psycopg.connect(dsn + " user=operator", autocommit=True) as db:
        db.execute("""
            CREATE ROLE tenant;
            CREATE ROLE reader LOGIN NOINHERIT;
            CREATE TABLE tenants(id text, db_user text);
            CREATE TABLE resources(tenant_id text,id text,indicator text);
            CREATE TABLE users(tenant_id text,id text,is_suspended bool,is_password_expired bool);
            CREATE TABLE users_roles(tenant_id text,user_id text,role_id text);
            CREATE TABLE roles_scopes(tenant_id text,role_id text,scope_id text);
            CREATE TABLE scopes(tenant_id text,id text,resource_id text,name text);
            GRANT SELECT ON ALL TABLES IN SCHEMA public TO tenant;
            ALTER TABLE resources ENABLE ROW LEVEL SECURITY;
            CREATE POLICY owner_only ON resources USING (
                tenant_id IN (SELECT id FROM tenants WHERE db_user=CURRENT_USER)
            );
            INSERT INTO tenants VALUES ('a','tenant'),('b','other');
            INSERT INTO users VALUES ('a','one',false,false),('b','one',false,false);
            INSERT INTO users_roles VALUES ('a','one','r');
            INSERT INTO roles_scopes VALUES ('a','r','s'),('a','r','other');
            INSERT INTO scopes VALUES ('a','s','hub','platform.use'),
                ('a','other','elsewhere','private'),('b','s','hub','other');
        """)
        db.execute(
            "INSERT INTO resources VALUES ('a','hub',%s),('b','hub',%s)",
            (RESOURCE, RESOURCE),
        )
        yield db, dsn, run


def assert_unavailable(reader):
    with pytest.raises(Fault) as exc:
        reader("one", RESOURCE)
    assert exc.value.status == 503 and exc.value.code == "temporarily_unavailable"


def test_malformed_role_record_never_signals_suspension(tenant_db):
    db, dsn, _ = tenant_db
    reader = RoleView(dsn + " user=reader", "limited")
    db.execute("""
        CREATE SCHEMA limited;
        CREATE TABLE limited.account(subject text, resource text, suspended bool, scopes text[]);
        GRANT USAGE ON SCHEMA limited TO reader;
        GRANT SELECT ON limited.account TO reader;
    """)
    db.execute(
        "INSERT INTO limited.account VALUES ('one', %s, true, '{}')", (RESOURCE,)
    )
    assert reader("one", RESOURCE) is None

    for suspended, scopes in [
        (None, None),
        (None, []),
        (True, None),
        (False, None),
        (True, ["platform.use", None]),
    ]:
        db.execute(
            "UPDATE limited.account SET suspended=%s, scopes=%s", (suspended, scopes)
        )
        assert_unavailable(reader)
    db.execute("ALTER TABLE limited.account ALTER scopes TYPE int[] USING ARRAY[1]")
    assert_unavailable(reader)


@pytest.mark.parametrize("multi", [False, True])
def test_tenant_policy_minimal_grants_and_authoritative_absence(tenant_db, multi):
    db, dsn, run = tenant_db
    reader = RoleView(dsn + " user=reader", "limited", multi=multi)

    def install():
        run(
            "psql",
            "-X",
            "--dbname",
            dsn + " user=operator",
            "--set=schema_name=limited",
            "--set=reader=reader",
            "--set=tenant=a",
            "--set=subject=one",
            f"--set=resource={RESOURCE}",
            "-f",
            TEMPLATE.with_name("continuous_members_view.sql") if multi else TEMPLATE,
        )

    # NOINHERIT still permits SET ROLE. Refuse that reader before creating objects.
    db.execute("GRANT tenant TO reader")
    with pytest.raises(subprocess.CalledProcessError):
        install()
    db.execute("REVOKE tenant FROM reader")
    install()
    assert reader("one", RESOURCE) == ["platform.use"]
    with psycopg.connect(dsn + " user=reader", autocommit=True) as limited:
        assert limited.execute(
            "SELECT subject,resource FROM limited.read_member('one')"
            if multi
            else "SELECT subject,resource FROM limited.account"
        ).fetchall() == [("one", RESOURCE)]
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            limited.execute("SELECT * FROM users")
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            limited.execute("SET ROLE tenant")
    if multi:
        db.execute("INSERT INTO users VALUES ('a','two',false,false)")
        subjects = ["one", "two", "nobody", "one"]
        with ThreadPoolExecutor(4) as pool:
            assert list(pool.map(reader, subjects, repeat(RESOURCE))) == [
                ["platform.use"],
                [],
                None,
                ["platform.use"],
            ]
    # An ambiguous match must not revoke the account, even if one row is disabled.
    db.execute("INSERT INTO users VALUES ('a','one',true,false)")
    assert_unavailable(reader)
    db.execute("DELETE FROM users WHERE is_suspended")
    db.execute("GRANT SELECT (role_id) ON users_roles TO reader")
    assert_unavailable(reader)
    db.execute("REVOKE SELECT (role_id) ON users_roles FROM reader")
    db.execute("GRANT DELETE ON users TO reader")
    assert_unavailable(reader)
    db.execute("REVOKE DELETE ON users FROM reader")
    db.execute("UPDATE users_roles SET role_id='replacement'")
    db.execute("INSERT INTO roles_scopes VALUES ('a','replacement','alt')")
    db.execute("INSERT INTO scopes VALUES ('a','alt','hub','project.append')")
    assert reader("one", RESOURCE) == ["project.append"]
    db.execute("DELETE FROM users_roles")
    assert reader("one", RESOURCE) == []
    db.execute("UPDATE users SET is_suspended=true WHERE tenant_id='a'")
    assert reader("one", RESOURCE) is None
    db.execute("DELETE FROM users WHERE tenant_id='a'")
    assert reader("one", RESOURCE) is None
    db.execute("DELETE FROM resources WHERE tenant_id='a'")
    assert_unavailable(reader)
