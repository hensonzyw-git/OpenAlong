"""Small SQLite control-plane store; no provider business data or credentials."""

import os
import sqlite3
import stat
from contextlib import closing
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS metadata (
    key TEXT PRIMARY KEY, value TEXT NOT NULL
);
INSERT OR IGNORE INTO metadata(key, value) VALUES ('schema_version', '1');
CREATE TABLE IF NOT EXISTS developers (
    id TEXT PRIMARY KEY, name TEXT NOT NULL, status TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS apps (
    id TEXT PRIMARY KEY, developer_id TEXT NOT NULL REFERENCES developers(id),
    name TEXT NOT NULL, status TEXT NOT NULL, updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS providers (
    id TEXT PRIMARY KEY, name TEXT NOT NULL, description TEXT NOT NULL,
    status TEXT NOT NULL, updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS services (
    id TEXT PRIMARY KEY, provider_id TEXT NOT NULL REFERENCES providers(id),
    name TEXT NOT NULL, version TEXT NOT NULL, description TEXT NOT NULL,
    documentation_url TEXT, api_base_url TEXT, protocol TEXT,
    status TEXT NOT NULL, updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS capabilities (
    service_id TEXT NOT NULL REFERENCES services(id), id TEXT NOT NULL,
    document TEXT NOT NULL, status TEXT NOT NULL, exposure TEXT NOT NULL,
    updated_at INTEGER NOT NULL, PRIMARY KEY(service_id,id)
);
CREATE TABLE IF NOT EXISTS api_keys (
    id TEXT PRIMARY KEY, app_id TEXT NOT NULL REFERENCES apps(id),
    token_hash TEXT UNIQUE NOT NULL, audience TEXT NOT NULL,
    scopes TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
    revoked_at INTEGER, replaced_by TEXT
);
CREATE INDEX IF NOT EXISTS api_keys_app ON api_keys(app_id);
CREATE TABLE IF NOT EXISTS credential_issuances (
    request_key TEXT PRIMARY KEY, request_hash TEXT NOT NULL,
    key_id TEXT NOT NULL REFERENCES api_keys(id)
);
CREATE TABLE IF NOT EXISTS access_requests (
    id TEXT PRIMARY KEY, app_id TEXT NOT NULL REFERENCES apps(id),
    service_id TEXT NOT NULL REFERENCES services(id),
    capability_ids TEXT NOT NULL, capability_snapshot TEXT NOT NULL,
    state TEXT NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS request_idempotency (
    app_id TEXT NOT NULL REFERENCES apps(id), request_key TEXT NOT NULL,
    request_hash TEXT NOT NULL, access_request_id TEXT NOT NULL
        REFERENCES access_requests(id),
    PRIMARY KEY(app_id,request_key)
);
CREATE TABLE IF NOT EXISTS rate_windows (
    app_id TEXT NOT NULL REFERENCES apps(id), window INTEGER NOT NULL,
    count INTEGER NOT NULL, PRIMARY KEY(app_id,window)
);
CREATE TABLE IF NOT EXISTS audit (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id TEXT NOT NULL, occurred_at INTEGER NOT NULL,
    actor TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL,
    outcome TEXT NOT NULL
);
"""


class Database:
    def __init__(self, data_root: Path):
        data_root.mkdir(parents=True, exist_ok=True, mode=0o700)
        if data_root.is_symlink() or not data_root.is_dir():
            raise ValueError("Data root must be a real directory")
        self.path = data_root / "platform.sqlite3"
        if self.path.is_symlink():
            raise ValueError("Database must not be a symlink")
        try:
            descriptor = os.open(
                self.path, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW, 0o600
            )
        except FileExistsError:
            existing = self.path.stat()
            if not stat.S_ISREG(existing.st_mode):
                raise ValueError("Database must be a regular file") from None
            if existing.st_size:
                self._validate_existing_schema()
        else:
            os.close(descriptor)
        # Existing files are validated without writing or changing permissions.
        # This baseline has no implicit migration path from unknown databases.
        os.chmod(self.path, 0o600)
        with closing(self.connect()) as connection:
            connection.executescript(SCHEMA)

    def _validate_existing_schema(self):
        # immutable=1 also prevents SQLite from creating recovery/WAL sidecars
        # while examining an unrecognized file. The baseline uses DELETE mode.
        # Refuse existing recovery state: ignoring a WAL could otherwise inspect
        # an older accepted version and then mutate a newer live schema.
        if any(
            Path(str(self.path) + suffix).exists()
            or Path(str(self.path) + suffix).is_symlink()
            for suffix in ("-wal", "-shm", "-journal")
        ):
            raise ValueError(
                "Database recovery state requires explicit operator recovery"
            )
        uri = self.path.resolve().as_uri() + "?mode=ro&immutable=1"
        try:
            with closing(sqlite3.connect(uri, uri=True)) as connection:
                version = connection.execute(
                    "SELECT value FROM metadata WHERE key='schema_version'"
                ).fetchall()
                if version != [("1",)]:
                    raise ValueError("Unsupported platform database schema")
        except sqlite3.DatabaseError:
            raise ValueError("Unsupported platform database schema") from None

    def connect(self):
        connection = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA busy_timeout=10000")
        return connection
