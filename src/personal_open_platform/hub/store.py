"""Owner and connection state. Each request opens a short SQLite transaction."""

import hashlib
import json
import os
import secrets
import sqlite3
import time
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path
from time import monotonic

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .wire_values import encode, uid

SCHEMA = """
CREATE TABLE IF NOT EXISTS hosts(
 id TEXT PRIMARY KEY, owner TEXT NOT NULL, name TEXT NOT NULL,
 audience TEXT NOT NULL, digest TEXT UNIQUE, issuer TEXT, subject TEXT, client TEXT,
 created INTEGER NOT NULL, expires INTEGER NOT NULL, revoked INTEGER,
 UNIQUE(issuer,subject,client,audience)
);
CREATE TABLE IF NOT EXISTS grants(
 host TEXT REFERENCES hosts, kind TEXT, target TEXT, rights TEXT NOT NULL,
 PRIMARY KEY(host,kind,target)
);
CREATE TABLE IF NOT EXISTS memories(
 id TEXT PRIMARY KEY, owner TEXT NOT NULL, collection TEXT, topic TEXT, subject TEXT,
 value TEXT, version INTEGER NOT NULL, source TEXT, changed INTEGER, sensitive INTEGER,
 UNIQUE(owner,collection,subject)
);
CREATE TABLE IF NOT EXISTS history(
 memory TEXT REFERENCES memories ON DELETE CASCADE, version INTEGER,
 value TEXT, source TEXT, changed INTEGER, PRIMARY KEY(memory,version)
);
CREATE TABLE IF NOT EXISTS services(
 id TEXT PRIMARY KEY, owner TEXT, provider TEXT, label TEXT, resource TEXT,
 actions TEXT, credential BLOB, status TEXT, created INTEGER, contract TEXT, audience TEXT NOT NULL, verified INTEGER
);
CREATE TABLE IF NOT EXISTS wiki_refs(
 ref TEXT PRIMARY KEY, service TEXT REFERENCES services, handle BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS audit(
 id TEXT PRIMARY KEY, owner TEXT, host TEXT, action TEXT, result TEXT, created INTEGER
);
CREATE TABLE IF NOT EXISTS projects(
 id TEXT PRIMARY KEY, owner TEXT, title TEXT, goal TEXT, stage TEXT
);
CREATE TABLE IF NOT EXISTS project_bindings(
 owner TEXT NOT NULL, repository_id TEXT NOT NULL, project TEXT NOT NULL REFERENCES projects,
 alias TEXT NOT NULL, actor TEXT NOT NULL, attached INTEGER NOT NULL, detached INTEGER,
 last_commit_at INTEGER
);
CREATE UNIQUE INDEX IF NOT EXISTS project_current_binding
 ON project_bindings(owner,repository_id) WHERE detached IS NULL;
CREATE INDEX IF NOT EXISTS project_binding_history
 ON project_bindings(project,repository_id);
CREATE TABLE IF NOT EXISTS git_reviews(project TEXT PRIMARY KEY REFERENCES projects);
CREATE TABLE IF NOT EXISTS records(
 id TEXT PRIMARY KEY, project TEXT REFERENCES projects, actor TEXT, submitted INTEGER,
 idem TEXT, payload TEXT, UNIQUE(project,actor,idem)
);
CREATE INDEX IF NOT EXISTS project_chronology
 ON records(project,coalesce(json_extract(payload,'$.occurred_at'),submitted));
CREATE TABLE IF NOT EXISTS decisions(
 id TEXT PRIMARY KEY, project TEXT REFERENCES projects, record TEXT REFERENCES records,
 topic TEXT, stage TEXT, version TEXT, approved INTEGER, expires INTEGER, supersedes TEXT
);
CREATE TABLE IF NOT EXISTS requests(
 id TEXT PRIMARY KEY, owner TEXT, host TEXT REFERENCES hosts, service TEXT REFERENCES services,
 action TEXT, idem TEXT, fingerprint TEXT, payload BLOB, state TEXT, created INTEGER, receipt TEXT,
 UNIQUE(host,service,idem)
);
CREATE TABLE IF NOT EXISTS review_prompts(
 task TEXT PRIMARY KEY REFERENCES requests, channel TEXT NOT NULL,
 nonce_hash TEXT NOT NULL, snapshot TEXT NOT NULL, expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS review_origins(
 task TEXT PRIMARY KEY REFERENCES requests, reference TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS review_decisions(
 task TEXT PRIMARY KEY REFERENCES requests, choice TEXT NOT NULL, source TEXT NOT NULL, decided INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS review_drafts(
 task TEXT PRIMARY KEY REFERENCES requests, draft_id TEXT, expected_revision INTEGER NOT NULL
);
"""

# Diagnostics keep counts only. Capture the original number of comparisons
# before a partial result, revocation or retry can narrow or remove task.pairs.
METRICS = """
CREATE TABLE IF NOT EXISTS request_metrics(
 id TEXT PRIMARY KEY, elapsed_ms INTEGER, comparisons INTEGER, began REAL
);
CREATE TRIGGER IF NOT EXISTS metrics_claim AFTER UPDATE OF state ON model_tasks
 WHEN NEW.state='sending' AND OLD.state='pending' BEGIN
 INSERT OR REPLACE INTO request_metrics(id,comparisons,began)
 VALUES(NEW.id,CASE WHEN json_valid(NEW.pairs) THEN json_array_length(NEW.pairs) END,julianday('now'));
 END;
CREATE TRIGGER IF NOT EXISTS metrics_finish AFTER UPDATE OF state ON model_tasks
 WHEN OLD.state='sending' AND NEW.state NOT IN ('sending','unknown') BEGIN
 UPDATE request_metrics SET elapsed_ms=round((julianday('now')-began)*86400000)
 WHERE id=OLD.id AND began<=julianday('now');
 END;
"""


def now():
    return int(time.time())


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


class Fault(Exception):
    def __init__(self, code="forbidden", status=403):
        super().__init__(code)
        self.code, self.status = code, status


def require(condition, code="forbidden", status=403):
    if not condition:
        raise Fault(code, status)


def clean(s, limit=128):
    require(
        isinstance(s, str) and 0 < len(s.strip()) <= limit and "\x00" not in s,
        "invalid_input",
        400,
    )
    return s.strip()


@dataclass(frozen=True)
class Host:
    id: str
    owner: str
    audience: str
    scopes: frozenset[str] | None = None
    version: int | None = None
    valid_until: int | None = None


class Hub:
    def __init__(self, root: Path, key: bytes | None = None):
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.path = root / "hub.sqlite3"
        self.checkpoint = root / ".authorization-checkpoint"
        if self.path.is_symlink() or (key is not None and len(key) != 32):
            raise ValueError("Invalid hub file or encryption key")
        self.path.touch(mode=0o600, exist_ok=True)
        os.chmod(self.path, 0o600)
        self.cipher = AESGCM(key) if key is not None else None
        self.continuous = None
        self.relay = None
        self.organizer = None
        from . import consolidation, memory, semantic, weekly

        with closing(sqlite3.connect(self.path)) as db:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript(
                SCHEMA
                + memory.SCHEMA
                + consolidation.SCHEMA
                + semantic.SCHEMA
                + weekly.SCHEMA
                + METRICS
            )
            memory.check_integrity(db)

    @contextmanager
    def db(self, write=False):
        with closing(sqlite3.connect(self.path, timeout=5)) as db:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA foreign_keys=ON")
            with db:
                db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
                tracking = write and self.continuous is not None
                if tracking:
                    require(
                        self.checkpoint_matches(db),
                        "authorization_checkpoint_mismatch",
                        503,
                    )
                yield db
                if tracking and not self.checkpoint_matches(db):
                    self.save_checkpoint(db)

    def checkpoint_matches(self, db):
        return (
            self.checkpoint.is_file()
            and self.checkpoint.read_text()
            == db.execute("SELECT marker FROM checkpoint").fetchone()[0]
        )

    def save_checkpoint(self, db):
        # A crash between replacement and COMMIT fails closed on next startup.
        tmp = self.checkpoint.with_suffix("." + uid())
        try:
            with os.fdopen(
                os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w"
            ) as f:
                f.write(db.execute("SELECT marker FROM checkpoint").fetchone()[0])
                f.flush()
                os.fsync(f.fileno())
            tmp.replace(self.checkpoint)
        finally:
            tmp.unlink(missing_ok=True)

    def seal(self, owner, ref, secret):
        require(self.cipher is not None, "key_required", 503)
        nonce = os.urandom(12)
        return nonce + self.cipher.encrypt(
            nonce, secret.encode(), encode([owner, ref]).encode()
        )

    def open_secret(self, owner, ref, sealed):
        from cryptography.exceptions import InvalidTag

        require(self.cipher is not None and sealed, "key_required", 503)
        try:
            return self.cipher.decrypt(
                sealed[:12], sealed[12:], encode([owner, ref]).encode()
            ).decode()
        except InvalidTag:
            raise Fault("key_mismatch", 503) from None

    def connect(self, owner, name, *, ttl=86400, oauth=None, audience="hub"):
        require(not self.continuous, "use_browser_authorization", 400)
        require(
            audience in ("hub", "kb", "finance", "wardrobe", "project"),
            "invalid_audience",
            400,
        )
        require(0 < ttl <= 90 * 86400, "invalid_lifetime", 400)
        host = uid()
        token = None if oauth else "pop_host_" + secrets.token_urlsafe(32)
        values = (
            (None, None, None) if oauth is None else tuple(clean(v, 500) for v in oauth)
        )
        with self.db(True) as db:
            try:
                db.execute(
                    "INSERT INTO hosts VALUES(?,?,?,?,?,?,?,?,?,?,NULL)",
                    (
                        host,
                        clean(owner),
                        clean(name),
                        audience,
                        digest(token) if token else None,
                        *values,
                        now(),
                        now() + ttl,
                    ),
                )
            except sqlite3.IntegrityError:
                raise Fault("use_new_oauth_binding", 409) from None
        return host, token

    def authenticate(self, token, audience, claims=None):
        with self.db() as db:
            if claims:
                row = db.execute(
                    "SELECT * FROM hosts WHERE issuer=? AND subject=? AND client=? AND audience=?",
                    (claims.issuer, claims.sub, claims.client_id, audience),
                ).fetchone()
            else:
                require(token and token.startswith("pop_host_"), "unauthorized", 401)
                row = db.execute(
                    "SELECT * FROM hosts WHERE digest=? AND audience=?",
                    (digest(token), audience),
                ).fetchone()
            require(row, "unauthorized", 401)
            host = Host(
                row["id"], row["owner"], audience, claims.scopes if claims else None
            )
            active(db, host)
            return host

    def revoke(self, owner, host):
        with self.db(True) as db:
            require(revoke_host(db, owner, host))

    def requesting_host(self, db, host, owner):
        row = db.execute(
            "SELECT audience FROM hosts WHERE id=? AND owner=?", (host, owner)
        ).fetchone()
        require(row)
        if self.continuous:
            return self.continuous.for_approval(db, host)
        return Host(host, owner, row[0])

    def grant(self, owner, host, kind, target, rights, *, inherit=False):
        target = clean(target)
        rights = set(rights)
        require(not inherit or kind == "memory", "invalid_grant", 400)
        if self.continuous:
            self.continuous.check_grant(owner, host, kind, target, rights, inherit)
        with self.db(True) as db:
            h = db.execute(
                "SELECT * FROM hosts WHERE id=? AND owner=? AND revoked IS NULL",
                (host, owner),
            ).fetchone()
            require(
                h
                and (
                    h["expires"] > now()
                    or (
                        self.continuous
                        and not inherit
                        and rights
                        <= permissions(
                            db, Host(host, owner, h["audience"]), kind, target
                        )
                    )
                )
            )
            audience = h["audience"]
            if self.continuous and self.continuous.multi:
                from . import account_policy

                require(not account_policy.settings(db, owner), "policy_changed", 409)
            if kind == "service":
                s = db.execute(
                    "SELECT * FROM services WHERE id=? AND owner=? AND status='active'",
                    (target, owner),
                ).fetchone()
                require(s and audience == s["audience"])
                require(rights <= set(json.loads(s["actions"])))
                for revoked in (
                    permissions(db, Host(host, owner, audience), kind, target) - rights
                ):
                    db.execute(
                        "UPDATE requests SET state='cancelled',payload=NULL WHERE host=? AND service=? AND action=? AND state='pending'",
                        (host, target, revoked),
                    )
                if audience != "hub" and rights:
                    require(
                        not db.execute(
                            "SELECT 1 FROM grants WHERE host=? AND kind='service' AND target<>? AND rights<>'[]'",
                            (host, target),
                        ).fetchone(),
                        "direct_already_bound",
                        409,
                    )
            elif kind == "project":
                require(
                    audience in ("hub", "project")
                    and rights <= {"read", "append", "export"}
                )
                require(
                    db.execute(
                        "SELECT 1 FROM projects WHERE id=? AND owner=?", (target, owner)
                    ).fetchone()
                )
            else:
                require(kind in ("collection", "memory") and audience == "hub")
                require(
                    rights <= {"read", "update", "auto"}
                    and ("auto" not in rights or "update" in rights),
                    "invalid_grant",
                    400,
                )
                if kind == "memory":
                    from .memory import effective

                    entry = db.execute(
                        "SELECT * FROM memories WHERE id=? AND owner=?",
                        (target, owner),
                    ).fetchone()
                    require(entry and effective(db, entry))
                    if entry["sensitive"]:
                        require(
                            not inherit and rights <= {"read"}, "invalid_grant", 400
                        )
                    elif inherit:
                        db.execute(
                            "DELETE FROM grants WHERE host=? AND kind='memory' AND target=?",
                            (host, target),
                        )
                        return
            db.execute(
                "INSERT OR REPLACE INTO grants VALUES(?,?,?,?)",
                (host, kind, target, encode(sorted(rights))),
            )

    def audit(self, host, action, outcome, ref, *, used_at=None, started=None):
        with self.db(True) as db:
            db.execute(
                "INSERT INTO audit VALUES(?,?,?,?,?,?)",
                (ref, host.owner, host.id, action, outcome, now()),
            )
            if started is not None:
                db.execute(
                    "INSERT OR IGNORE INTO request_metrics(id,elapsed_ms) VALUES(?,?)",
                    (ref, round((monotonic() - started) * 1000)),
                )
            if self.continuous and used_at is not None:
                self.continuous.record_use(db, host, used_at)
                if getattr(self.continuous, "multi", False):
                    db.execute(
                        """INSERT INTO last_business VALUES(?,?,?) ON CONFLICT(host)
                        DO UPDATE SET action=excluded.action,created=excluded.created
                        WHERE last_business.created<=excluded.created""",
                        (host.id, action, used_at),
                    )


def revoke_host(db, owner, host):
    changed = db.execute(
        "UPDATE hosts SET revoked=? WHERE id=? AND owner=? AND revoked IS NULL",
        (now(), host, owner),
    ).rowcount
    if changed:
        db.execute("DELETE FROM grants WHERE host=?", (host,))
        cancel_pending(db, host)
    return changed


def cancel_pending(db, host):
    db.execute(
        "UPDATE requests SET state='cancelled',payload=NULL WHERE host=? AND state='pending'",
        (host,),
    )


def active(db, host):
    if host.version is not None:
        require(
            host.valid_until
            and host.valid_until > now()
            and db.execute(
                "SELECT 1 FROM sessions WHERE host=? AND version=? AND checked_until>?",
                (host.id, host.version, now()),
            ).fetchone(),
            "host_inactive",
            401,
        )
    require(
        db.execute(
            "SELECT 1 FROM hosts WHERE id=? AND owner=? AND audience=? AND revoked IS NULL AND expires>?",
            (host.id, host.owner, host.audience, now()),
        ).fetchone(),
        "host_inactive",
    )


def permissions(db, host, kind, target):
    row = db.execute(
        "SELECT rights FROM grants WHERE host=? AND kind=? AND target=?",
        (host.id, kind, target),
    ).fetchone()
    rights = set(json.loads(row[0])) if row else set()
    if rights and host.audience == "hub":
        from . import account_policy

        if account_policy.settings(db, host.owner):
            rights &= account_policy.current(db, host.owner, kind, target)
    return rights
