"""One isolated authorization domain per resource. No upstream tokens are persisted."""

import hmac
import json
import secrets
from dataclasses import dataclass

from .store import (
    Fault,
    Host,
    active,
    cancel_pending,
    digest,
    encode,
    now,
    permissions,
    require,
    revoke_host,
    uid,
)

IDLE = 90 * 86400
LIFETIME = 600
# Reserved outside the OAuth client identifier grammar. Never register it for OAuth.
MUSE = ":muse"
MUSE_APP = {"name": "Muse", "scopes": ["platform.use", "memory.write"]}
MUSE_BUSINESS_APP = {
    "name": "Muse",
    "scopes": [*MUSE_APP["scopes"], "project.append", "service.request"],
}
# Delegations have no idle deadline. The account check still expires in ten minutes.
NO_IDLE = 253402300799

SCHEMA = """
CREATE TABLE IF NOT EXISTS domain(
 id INTEGER PRIMARY KEY CHECK(id=1), identity TEXT NOT NULL, epoch INTEGER NOT NULL,
 last_event TEXT);
CREATE TABLE IF NOT EXISTS checkpoint(id INTEGER PRIMARY KEY CHECK(id=1), marker TEXT);
CREATE TRIGGER IF NOT EXISTS host_checkpoint AFTER UPDATE OF revoked ON hosts
 BEGIN UPDATE checkpoint SET marker=hex(randomblob(32)); END;
CREATE TRIGGER IF NOT EXISTS grant_checkpoint AFTER INSERT ON grants
 BEGIN UPDATE checkpoint SET marker=hex(randomblob(32)); END;
CREATE TRIGGER IF NOT EXISTS drop_checkpoint AFTER DELETE ON grants
 BEGIN UPDATE checkpoint SET marker=hex(randomblob(32)); END;
CREATE TRIGGER IF NOT EXISTS service_checkpoint AFTER UPDATE OF status,credential ON services
 BEGIN UPDATE checkpoint SET marker=hex(randomblob(32)); END;
CREATE TABLE IF NOT EXISTS sessions(
 host TEXT PRIMARY KEY REFERENCES hosts, client TEXT NOT NULL, registration TEXT NOT NULL,
 proof TEXT NOT NULL, version INTEGER NOT NULL, delegated INTEGER NOT NULL,
 scopes TEXT NOT NULL, checked_until INTEGER NOT NULL, last_used INTEGER);
CREATE TABLE IF NOT EXISTS refreshes(
 hash TEXT PRIMARY KEY, host TEXT REFERENCES sessions, version INTEGER, spent INTEGER NOT NULL);
CREATE UNIQUE INDEX IF NOT EXISTS current_refresh ON refreshes(host) WHERE spent=0;
CREATE INDEX IF NOT EXISTS refresh_host ON refreshes(host);
CREATE TRIGGER IF NOT EXISTS rotation_checkpoint AFTER INSERT ON refreshes
 BEGIN UPDATE checkpoint SET marker=hex(randomblob(32)); END;
CREATE TRIGGER IF NOT EXISTS request_checkpoint AFTER UPDATE OF state ON requests
 BEGIN UPDATE checkpoint SET marker=hex(randomblob(32)); END;
CREATE TABLE IF NOT EXISTS accesses(
 hash TEXT PRIMARY KEY, host TEXT REFERENCES sessions, version INTEGER, expires INTEGER);
CREATE INDEX IF NOT EXISTS access_host ON accesses(host);
CREATE TRIGGER IF NOT EXISTS forget_host AFTER UPDATE OF revoked ON hosts
 WHEN NEW.revoked IS NOT NULL BEGIN
 DELETE FROM accesses WHERE host=NEW.id;
 DELETE FROM refreshes WHERE host=NEW.id;
 END;
CREATE TABLE IF NOT EXISTS write_rights(
 host TEXT PRIMARY KEY REFERENCES sessions, request INTEGER NOT NULL, receipt INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS review_licenses(
 host TEXT REFERENCES sessions, service TEXT REFERENCES services, ref TEXT NOT NULL,
 owner TEXT NOT NULL, client TEXT NOT NULL, binding INTEGER NOT NULL,
 contract TEXT NOT NULL, action TEXT NOT NULL, version TEXT NOT NULL,
 enabled INTEGER NOT NULL, relay INTEGER NOT NULL, no_fee INTEGER NOT NULL,
 PRIMARY KEY(host,service,ref));
CREATE TRIGGER IF NOT EXISTS review_revoke AFTER UPDATE OF revoked ON hosts
 WHEN NEW.revoked IS NOT NULL BEGIN
 DELETE FROM review_licenses WHERE host=NEW.id;
 DELETE FROM write_rights WHERE host=NEW.id;
 END;
CREATE TRIGGER IF NOT EXISTS review_rebind AFTER UPDATE OF version ON sessions
 WHEN NEW.version<>OLD.version BEGIN
 DELETE FROM review_licenses WHERE host=NEW.host;
 END;
CREATE TRIGGER IF NOT EXISTS review_service AFTER UPDATE OF status,contract ON services
 WHEN NEW.status<>'active' OR NEW.contract<>OLD.contract BEGIN
 DELETE FROM review_licenses WHERE service=NEW.id;
 END;
CREATE TRIGGER IF NOT EXISTS review_narrow AFTER INSERT ON grants
 WHEN NEW.kind='service' AND NOT EXISTS(
   SELECT 1 FROM json_each(NEW.rights) WHERE value='kb.propose_update') BEGIN
 DELETE FROM review_licenses WHERE host=NEW.host AND service=NEW.target;
 END;
CREATE TRIGGER IF NOT EXISTS review_drop AFTER DELETE ON grants
 WHEN OLD.kind='service' BEGIN
 DELETE FROM review_licenses WHERE host=OLD.host AND service=OLD.target;
 END;
""" + "".join(
    f"""CREATE TRIGGER IF NOT EXISTS {table}_{verb} AFTER {verb} ON {table}
    BEGIN UPDATE checkpoint SET marker=hex(randomblob(32)); END;"""
    for table in ("review_licenses", "write_rights", "review_prompts", "review_origins")
    for verb in ("INSERT", "UPDATE", "DELETE")
)
JOIN = """SELECT h.*,s.client AS app,s.registration,s.proof,s.version,s.delegated,
s.last_used,s.scopes,s.checked_until FROM hosts h JOIN sessions s ON s.host=h.id """


def secret():
    return secrets.token_urlsafe(32)


@dataclass(frozen=True)
class Consent:
    client: str
    scopes: frozenset[str]
    epoch: int
    binding: str | None
    version: int | None
    new_binding: str
    owner: str | None = None
    generation: int = 0
    options: dict | None = None
    ceiling: frozenset = frozenset()
    upgrade: bool = False
    recover: bool = False
    unified: bool = False


def invalidate_snapshot(db):
    from . import memory

    memory.invalidate_snapshot(db)
    tables = {
        r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")
    }
    if "daily_projects" in tables:
        from .daily_project import close

        for row in db.execute("SELECT owner FROM daily_projects").fetchall():
            close(db, row[0])
    if "model_scopes" in tables:
        from .semantic import invalidate_snapshot as stop_models

        stop_models(db)
    if "rule_reviews" in tables:
        db.execute("DELETE FROM rule_reviews")
    if "import_batches" in tables:
        from .consolidation import invalidate_snapshot as stop_imports

        stop_imports(db)
    if "domain" not in tables:
        return
    db.execute("UPDATE domain SET epoch=epoch+1")
    db.execute("UPDATE hosts SET revoked=? WHERE revoked IS NULL", (now(),))
    db.execute("DELETE FROM grants")
    db.execute("DELETE FROM wiki_refs")
    db.execute("UPDATE services SET status='removed', credential=NULL")
    db.execute(
        "UPDATE requests SET state='cancelled',payload=NULL WHERE state='pending'"
    )
    db.execute(
        "UPDATE requests SET state='unknown',payload=NULL WHERE state='in_progress'"
    )
    db.execute("DELETE FROM accesses")
    db.execute("DELETE FROM refreshes")
    # Backups can be made before an older domain has started with this schema.
    if db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='review_licenses'"
    ).fetchone():
        db.execute("DELETE FROM review_licenses")
        db.execute("DELETE FROM write_rights")
        db.execute("DELETE FROM review_prompts")
    if db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='members'"
    ).fetchone():
        db.execute("DELETE FROM browsers")
        db.execute("UPDATE invites SET revoked=? WHERE used IS NULL", (now(),))
        db.execute("UPDATE members SET enabled=0 WHERE admin=0")
        db.execute("UPDATE confirmations SET status='cancelled',payload=NULL")
        db.execute("DELETE FROM policies")
        if "account_policy" in tables:
            db.execute("DELETE FROM account_grants")
            db.execute("DELETE FROM account_policy")


class Sessions:
    def __init__(
        self,
        hub,
        owner,
        audience,
        resource,
        issuer,
        subject,
        clients,
        authority,
        *,
        multi=False,
        muse=False,
        muse_business=False,
    ):
        self.hub, self.owner, self.audience = hub, owner, audience
        self.resource, self.issuer, self.subject = resource, issuer, subject
        self.clients, self.authority = clients, authority
        require(
            type(muse) is bool and (not muse or audience == "hub"),
            "invalid_registration",
            400,
        )
        self.multi = multi
        self.muse = muse
        require(
            type(muse_business) is bool and (not muse_business or muse),
            "invalid_registration",
            400,
        )
        self.muse_business = muse_business
        self.identity = encode([owner, audience, resource, issuer, subject])
        with hub.db(True, initialize_continuous=True) as db:
            require(
                not db.execute(
                    "SELECT 1 FROM hosts WHERE digest IS NOT NULL OR issuer IS NOT NULL"
                ).fetchone(),
                "use_isolated_root",
                400,
            )
            require(
                multi
                or not db.execute(
                    "SELECT 1 FROM sqlite_master WHERE name='members'"
                ).fetchone(),
                "web_profile_required",
                400,
            )
            from .semantic import CHECKPOINTS

            db.executescript(SCHEMA + CHECKPOINTS)
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                "INSERT OR IGNORE INTO domain VALUES(1,?,1,NULL)", (self.identity,)
            )
            require(
                db.execute("SELECT identity FROM domain").fetchone()[0]
                == self.identity,
                "different_domain",
                400,
            )
            marker = db.execute("SELECT marker FROM checkpoint").fetchone()
            if not marker:
                db.execute("INSERT INTO checkpoint VALUES(1,?)", (secret(),))
            elif not hub.checkpoint_matches(db):
                invalidate_snapshot(db)
                db.execute("UPDATE checkpoint SET marker=?", (secret(),))
            for row in db.execute(JOIN + "WHERE revoked IS NULL").fetchall():
                if not self.registered(row):
                    revoke_host(db, row["owner"], row["id"])
        hub.continuous = self
        if multi:
            from .accounts import setup

            setup(hub, issuer, subject, owner)

    def registered(self, row):
        if self.multi and row["app"] == ":console":
            return row["registration"] == ":console"
        if row["app"] == MUSE:
            if not self.muse:
                return False
            app = MUSE_APP
            if self.muse_business and row["scopes"] == encode(
                sorted(MUSE_BUSINESS_APP["scopes"])
            ):
                app = MUSE_BUSINESS_APP
            if row["scopes"] != encode(sorted(app["scopes"])):
                return False
        else:
            app = self.clients.get(row["app"])
        return app and row["registration"] == digest(encode(app))

    def issue_muse_key(self, *, business=False):
        """Operator only. A new, unprivileged binding with no OAuth token family."""
        require(
            self.muse
            and type(business) is bool
            and (not business or self.muse_business)
        )
        app = MUSE_BUSINESS_APP if business else MUSE_APP
        with self.hub.db() as db:
            epoch = db.execute("SELECT epoch FROM domain").fetchone()[0]
        allowed, until = self.check()
        scopes = app["scopes"]
        require(set(scopes) <= allowed, "invalid_scope", 400)
        host, key = uid(), "oa_muse_" + secret()
        with self.hub.db(True) as db:
            current = now()
            require(
                until > current
                and db.execute("SELECT epoch FROM domain").fetchone()[0] == epoch
            )
            db.execute(
                "INSERT INTO hosts(id,owner,name,audience,created,expires) VALUES(?,?,?,?,?,?)",
                (
                    host,
                    self.owner,
                    app["name"],
                    self.audience,
                    current,
                    current + IDLE,
                ),
            )
            db.execute(
                "INSERT INTO sessions VALUES(?,?,?,?,1,0,?,?,NULL)",
                (
                    host,
                    MUSE,
                    digest(encode(app)),
                    digest("tools:" + key),
                    encode(sorted(scopes)),
                    until,
                ),
            )
            db.execute("UPDATE checkpoint SET marker=?", (secret(),))
            if self.multi:
                from . import account_policy
                from .accounts import maximum

                account_policy.bind(db, self.owner, host, maximum(scopes))
        return host, key

    def authenticate_muse(self, key):
        require(self.muse and key.startswith("oa_muse_"), "invalid_token", 401)
        with self.hub.db() as db:
            row = db.execute(
                JOIN
                + "WHERE s.client=? AND s.proof=? AND h.revoked IS NULL AND h.expires>?",
                (MUSE, digest("tools:" + key), now()),
            ).fetchone()
            require(row and self.registered(row), "invalid_token", 401)
        self.check_current(row)
        with self.hub.db() as db:
            return self.for_approval(db, row["id"])

    def begin(self, client, scopes, binding):
        with self.hub.db() as db:
            epoch = db.execute("SELECT epoch FROM domain").fetchone()[0]
            row = db.execute(
                JOIN + "WHERE h.id=? AND s.client=? AND revoked IS NULL",
                (binding, client),
            ).fetchone()
            return Consent(
                client,
                frozenset(scopes),
                epoch,
                row["id"] if row else None,
                row["version"] if row else None,
                uid(),
            )

    def disable(self, db):
        from . import semantic

        semantic.disable(db, self.owner)
        db.execute("UPDATE domain SET epoch=epoch+1")
        for row in db.execute("SELECT id FROM hosts WHERE revoked IS NULL").fetchall():
            revoke_host(db, self.owner, row[0])

    def event(self, stamp, disabled, subject=None):
        if self.multi:
            from .accounts import end_access, lookup

            with self.hub.db(True) as db:
                row = lookup(
                    db, self.issuer, self.subject if subject is None else subject
                )
                if row and (not row["stamp"] or stamp > row["stamp"]):
                    db.execute(
                        "UPDATE members SET stamp=? WHERE owner=?",
                        (stamp, row["owner"]),
                    )
                    if disabled:
                        end_access(db, row["owner"])
            return
        with self.hub.db(True) as db:
            if (
                db.execute(
                    "UPDATE domain SET last_event=? WHERE last_event IS NULL OR last_event<?",
                    (stamp, stamp),
                ).rowcount
                and disabled
            ):
                self.disable(db)

    def check(self, owner=None):
        owner = owner or self.owner
        subject = self.subject
        if self.multi:
            from .accounts import member

            with self.hub.db() as db:
                subject = member(db, owner)["subject"]
        since = now()
        scopes = self.authority(subject, self.resource)
        if scopes is None:
            with self.hub.db(True) as db:
                if self.multi:
                    from .accounts import end_access

                    end_access(db, owner)
                else:
                    self.disable(db)
            raise Fault("invalid_grant", 400)
        require(now() < since + LIFETIME, "temporarily_unavailable", 503)
        return frozenset(scopes), since + LIFETIME

    def issue(self, consent, proof):
        owner = consent.owner if self.multi else self.owner
        scopes, until = self.check(owner)
        require(consent.scopes <= scopes, "invalid_scope", 400)
        app = self.clients[consent.client]
        delegated = bool(app.get("secret_hash"))
        with self.hub.db(True) as db:
            require(
                db.execute("SELECT epoch FROM domain").fetchone()[0] == consent.epoch,
                "invalid_grant",
                400,
            )
            current = now()
            deadline = NO_IDLE if delegated else current + IDLE
            restore = False
            if consent.binding:
                row = db.execute(
                    JOIN
                    + "WHERE h.id=? AND s.client=? AND revoked IS NULL AND version=?",
                    (consent.binding, consent.client, consent.version),
                ).fetchone()
                require(row and self.registered(row), "invalid_grant", 400)
                require(row["owner"] == owner, "invalid_grant", 400)
                if consent.upgrade:
                    require(row["expires"] > current, "invalid_grant", 400)
                if consent.recover:
                    require(
                        row["expires"] <= current
                        and consent.scopes <= set(json.loads(row["scopes"])),
                        "invalid_grant",
                        400,
                    )
                restore = (
                    consent.upgrade
                    or consent.recover
                    or bool(proof and hmac.compare_digest(row["proof"], digest(proof)))
                )
            installation = secret()
            if restore:
                host = consent.binding
                version = consent.version + 1
                db.execute("UPDATE hosts SET expires=? WHERE id=?", (deadline, host))
                db.execute("DELETE FROM accesses WHERE host=?", (host,))
                db.execute("DELETE FROM refreshes WHERE host=?", (host,))
                cancel_pending(db, host)
                db.execute(
                    "UPDATE sessions SET proof=?,version=?,scopes=?,checked_until=? WHERE host=?",
                    (
                        digest(installation),
                        version,
                        encode(sorted(consent.scopes)),
                        until,
                        host,
                    ),
                )
            else:
                host = consent.new_binding
                version = 1
                db.execute(
                    "INSERT INTO hosts(id,owner,name,audience,created,expires) VALUES(?,?,?,?,?,?)",
                    (host, owner, app["name"], self.audience, current, deadline),
                )
                db.execute(
                    "INSERT INTO sessions VALUES(?,?,?,?,?,?,?,?,NULL)",
                    (
                        host,
                        consent.client,
                        digest(encode(app)),
                        digest(installation),
                        version,
                        delegated,
                        encode(sorted(consent.scopes)),
                        until,
                    ),
                )
            if self.multi:
                from .accounts import after_issue

                after_issue(db, consent, host, restore)
            return {
                **self.mint(db, host, version, consent.scopes, until),
                "binding": host,
                "installation": installation,
                "restored": restore,
                "subject": self.subject if delegated else None,
            }

    def mint(self, db, host, version, scopes, until):
        access, refresh = secret(), secret()
        current = now()
        require(until > current, "temporarily_unavailable", 503)
        db.execute("DELETE FROM accesses WHERE expires<=?", (current - LIFETIME,))
        db.execute(
            "INSERT INTO accesses VALUES(?,?,?,?)",
            (digest(access), host, version, until),
        )
        db.execute(
            "INSERT INTO refreshes VALUES(?,?,?,0)", (digest(refresh), host, version)
        )
        return {
            "access_token": access,
            "refresh_token": refresh,
            "expires_in": until - current,
            "scope": " ".join(sorted(scopes)),
            "token_type": "Bearer",
            "resource": self.resource,
        }

    def lookup(self, db, client, token):
        row = db.execute(
            JOIN
            + """JOIN refreshes r ON r.host=h.id AND r.version=s.version
            WHERE r.hash=? AND s.client=? AND h.revoked IS NULL AND h.expires>?""",
            (digest(token), client, now()),
        ).fetchone()
        require(row and self.registered(row), "invalid_grant", 400)
        return row

    def refresh(self, client, token, requested):
        # Never hold a SQLite write transaction during an upstream check.
        with self.hub.db(True) as db:
            row = self.lookup(db, client, token)
            spent = db.execute(
                "SELECT spent FROM refreshes WHERE hash=?", (digest(token),)
            ).fetchone()[0]
            if spent:
                revoke_host(db, row["owner"], row["id"])
        require(not spent, "invalid_grant", 400)
        allowed, until = self.check(row["owner"])
        with self.hub.db(True) as db:
            row = self.lookup(db, client, token)
            host = row["id"]
            scopes = frozenset(json.loads(row["scopes"]))
            require(requested is None or requested == scopes, "invalid_scope", 400)
            if (
                not scopes <= allowed
                or not db.execute(
                    "UPDATE refreshes SET spent=1 WHERE hash=? AND spent=0",
                    (digest(token),),
                ).rowcount
            ):
                # Commit the revocation before returning the error, including on a race.
                revoke_host(db, row["owner"], host)
            else:
                db.execute(
                    "UPDATE sessions SET checked_until=? WHERE host=?", (until, host)
                )
                return self.mint(db, host, row["version"], scopes, until)
        raise Fault("invalid_grant", 400)

    def revoke(self, client, token):
        with self.hub.db(True) as db:
            row = db.execute(
                """SELECT host,h.owner FROM sessions s JOIN hosts h ON h.id=s.host WHERE s.client=? AND host IN
                (SELECT host FROM refreshes WHERE hash=? UNION SELECT host FROM accesses WHERE hash=?)""",
                (client, digest(token), digest(token)),
            ).fetchone()
            if row:
                revoke_host(db, row[1], row[0])

    def for_approval(self, db, host):
        row = db.execute(JOIN + "WHERE h.id=?", (host,)).fetchone()
        require(row and self.registered(row))
        result = Host(
            host,
            row["owner"],
            self.audience,
            frozenset(json.loads(row["scopes"])),
            row["version"],
            row["checked_until"],
        )
        active(db, result)
        return result

    def check_pending(self, owner, task):
        """Refresh account status for a human approval, without extending device activity."""
        with self.hub.db() as db:
            row = db.execute(
                JOIN
                + """JOIN requests q ON q.host=h.id
                WHERE q.id=? AND q.owner=? AND q.state='pending'
                AND h.revoked IS NULL AND h.expires>?""",
                (task, owner, now()),
            ).fetchone()
            require(row and self.registered(row), "no_pending_task", 409)
        self.check_current(row)

    def check_current(self, row):
        if row["checked_until"] > now():
            return
        scopes, until = self.check(row["owner"])
        require(set(json.loads(row["scopes"])) <= scopes)
        with self.hub.db(True) as db:
            require(
                db.execute(
                    "UPDATE sessions SET checked_until=? WHERE host=? AND version=?",
                    (until, row["id"], row["version"]),
                ).rowcount
            )
            self.for_approval(db, row["id"])

    def check_grant(self, owner, host, kind, target, rights, inherit):
        with self.hub.db() as db:
            row = db.execute(
                JOIN + "WHERE h.id=? AND h.owner=? AND h.revoked IS NULL", (host, owner)
            ).fetchone()
            require(row and self.registered(row))
            if not inherit and rights <= permissions(
                db, Host(host, owner, self.audience), kind, target
            ):
                return
            require(row["expires"] > now(), "host_inactive")
        self.check_current(row)

    def authenticate(self, token):
        with self.hub.db() as db:
            row = db.execute(
                """SELECT a.host,a.expires AS deadline,h.expires FROM accesses a
                JOIN sessions s ON a.host=s.host AND a.version=s.version
                JOIN hosts h ON h.id=s.host WHERE a.hash=? AND h.revoked IS NULL""",
                (digest(token),),
            ).fetchone()
            require(row, "invalid_token", 401)
            require(row["expires"] > now(), "idle_expired", 401)
            require(row["deadline"] > now(), "access_expired", 401)
            host = self.for_approval(db, row["host"])
            return Host(
                host.id,
                host.owner,
                host.audience,
                host.scopes,
                host.version,
                row["deadline"],
            )

    def record_use(self, db, host, received):
        try:
            active(db, host)
        except Fault:
            return
        db.execute(
            "UPDATE sessions SET last_used=max(coalesce(last_used,0),?) WHERE host=? AND version=?",
            (received, host.id, host.version),
        )
        db.execute(
            "UPDATE hosts SET expires=max(expires,?) WHERE id=?",
            (received + IDLE, host.id),
        )
