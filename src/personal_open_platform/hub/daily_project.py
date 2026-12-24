"""Daily access is a separate, explicit grant on one OAuth binding."""

import base64
import json
import os
from dataclasses import dataclass

from . import account_policy, accounts, continuous
from .daily_schema import installed
from .store import Fault, active, encode, now, require, uid

RIGHTS = {
    "search": "project.search",
    "read": "project.read",
    "context": "project.context",
    "submit": "project.append",
}


@dataclass(frozen=True)
class EntryContext:
    transport: str
    authentication: str
    audience: str
    complete: bool
    multi: bool


OAUTH = EntryContext("mcp", "oauth_access", "hub", True, True)


@dataclass
class Access:
    hub: object
    host: object
    rights: set
    scope: dict
    submit_epoch: str

    @property
    def project(self):
        return self.scope["project"]

    def proof(self, purpose, value, *, until=None):
        expires = min(now() + 1800, until) if until else now() + 1800
        payload = encode([self.scope, expires, value])
        return base64.urlsafe_b64encode(
            self.hub.seal(self.host.owner, "dp/" + purpose, payload)
        ).decode()

    def open(self, purpose, proof, *, expired=False):
        try:
            raw = base64.b64decode(proof, altchars=b"-_", validate=True)
            scope, expires, value = json.loads(
                self.hub.open_secret(self.host.owner, "dp/" + purpose, raw)
            )
        except (Fault, TypeError, ValueError):
            raise Fault("invalid_proof", 400) from None
        require(scope == self.scope)
        require(expired or expires > now(), "submission_expired", 409)
        return value


def project(db, owner):
    return db.execute("SELECT * FROM daily_projects WHERE owner=?", (owner,)).fetchone()


def cancel(db, pid):
    db.execute(
        """UPDATE daily_attempts SET status='unknown' WHERE project=? AND status='sending'""",
        (pid,),
    )
    db.execute(
        """UPDATE daily_attempts SET status='cancelled', cost=0,finished=? WHERE project=? AND status='claimed'""",
        (now(), pid),
    )
    db.execute(
        """UPDATE daily_jobs SET state=CASE WHEN state='sending' THEN 'unknown' ELSE 'cancelled' END
               WHERE project=? AND state IN ('pending','claimed','deferred','sending','blocked_budget')""",
        (pid,),
    )


def close(db, owner):
    if not installed(db) or not (p := project(db, owner)):
        return
    cancel(db, p["project"])
    db.execute("DELETE FROM daily_access WHERE owner=?", (owner,))
    db.execute("DELETE FROM daily_model_grants WHERE owner=?", (owner,))
    db.execute(
        """UPDATE daily_projects SET state='closed',revision=?,access_epoch=?,submit_epoch=?,changed=? WHERE owner=?""",
        (uid(), uid(), uid(), now(), owner),
    )


def change(db, owner, action):
    p = project(db, owner)
    if action == "enable" and not p:
        pid = uid()
        db.execute(
            "INSERT INTO projects VALUES(?,?,'日常项目','','系统专用')", (pid, owner)
        )
        db.execute(
            "INSERT INTO daily_projects VALUES(?,?,'active',?,?,?,30,?,?)",
            (owner, pid, uid(), uid(), uid(), now(), now()),
        )
        return
    require(p)
    if action == "close":
        return close(db, owner)
    require(
        {"enable": "closed", "resume": "paused", "pause": "active"}.get(action)
        == p["state"],
        "stale_revision",
        409,
    )
    if action == "pause":
        cancel(db, p["project"])
    db.execute(
        "UPDATE daily_projects SET state=?,revision=?,submit_epoch=?,changed=? WHERE owner=?",
        ("paused" if action == "pause" else "active", uid(), uid(), now(), owner),
    )


def binding(db, sessions, owner, hid):
    row = db.execute(
        continuous.JOIN + "WHERE h.id=? AND h.owner=? AND h.audience='hub'",
        (hid, owner),
    ).fetchone()
    require(
        row
        and row["app"] not in (accounts.KEY, continuous.MUSE)
        and not row["delegated"]
        and row["app"] in sessions.clients
        and sessions.registered(row)
    )
    return row


def ceiling(db, host):
    allowed = accounts.effective(db, host)
    require(allowed is not None and "platform.use" in host.scopes)
    rights = {k for k, v in RIGHTS.items() if v in allowed}
    if "read" not in rights:
        rights -= {"submit", "context"}
    return rights


def grant(db, sessions, owner, hid, rights):
    p = project(db, owner)
    require(p and p["state"] != "closed" and rights <= RIGHTS.keys())
    old = db.execute(
        "SELECT * FROM daily_access WHERE project=? AND host=?", (p["project"], hid)
    ).fetchone()
    if not old or not rights <= set(json.loads(old["rights"])):
        row = binding(db, sessions, owner, hid)
        host = sessions.for_approval(db, hid)
        require(rights <= ceiling(db, host))
        version = row["version"]
    else:
        version = old["binding_version"]
    require("read" in rights or not rights & {"submit", "context"})
    db.execute("DELETE FROM daily_access WHERE owner=? AND host=?", (owner, hid))
    if rights:
        db.execute(
            "INSERT INTO daily_access VALUES(?,?,?,?,?,?,?,?,?)",
            (
                owner,
                p["project"],
                hid,
                version,
                accounts.member(db, owner)["generation"],
                p["access_epoch"],
                encode(sorted(rights)),
                uid(),
                now(),
            ),
        )


def allowed_account(db, sessions, owner):
    """Use the authenticated principal, never an admin role or form field."""
    scope = os.environ.get("POP_DAILY_OWNER_ONLY")
    if scope is None:
        return True
    return (
        scope == "1"
        and owner == sessions.owner
        and db.execute(
            """SELECT 1 FROM members m JOIN domain d ON d.id=1
               WHERE m.owner=? AND m.issuer=? AND m.subject=? AND m.enabled=1
               AND d.identity=?""",
            (owner, sessions.issuer, sessions.subject, sessions.identity),
        ).fetchone()
        is not None
    )


def access(db, hub, host, entry):
    sessions = hub.continuous
    require(
        entry == OAUTH
        and sessions
        and sessions.multi
        and sessions.audience == host.audience == "hub"
        and installed(db)
        and allowed_account(db, sessions, host.owner)
        and hub.checkpoint_matches(db)
    )
    active(db, host)
    require(
        db.execute("SELECT identity FROM domain").fetchone()[0] == sessions.identity
    )
    row = binding(db, sessions, host.owner, host.id)
    require(
        row["version"] == host.version
        and frozenset(json.loads(row["scopes"])) == host.scopes
    )
    p = project(db, host.owner)
    g = db.execute(
        "SELECT * FROM daily_access WHERE owner=? AND host=?", (host.owner, host.id)
    ).fetchone()
    generation = accounts.member(db, host.owner)["generation"]
    require(
        p
        and g
        and p["state"] != "closed"
        and g["project"] == p["project"]
        and g["binding_version"] == host.version
        and g["member_generation"] == generation
        and g["access_epoch"] == p["access_epoch"]
    )
    rights = ceiling(db, host) & set(json.loads(g["rights"]))
    if "read" not in rights:
        rights -= {"context", "submit"}
    if p["state"] != "active" or not account_policy.proactive(db, host):
        rights.discard("submit")
    require(rights)
    return Access(
        hub,
        host,
        rights,
        {
            "owner": host.owner,
            "project": p["project"],
            "host": host.id,
            "binding_version": host.version,
            "member_generation": generation,
            "access_epoch": p["access_epoch"],
            "grant_revision": g["revision"],
            "storage_term": hub.storage.term,
        },
        p["submit_epoch"],
    )


def lookup_hint(*, can_read):
    text = (
        "找以前的文稿或素材时，遵守本人限定的来源。日常交付独立于普通项目和知识库，"
        "即使已找到旧归档，也用 daily_project_search 查主稿和配套材料。"
    )
    if can_read:
        text += "用 daily_project_read 读完候选正文再推荐，只找稿不提交。"
    return text


def lookup_capability(db, hub, host, entry):
    """For cached tool lists, recheck in the caller's existing read transaction."""
    if entry != OAUTH:
        return {}
    try:
        rights = access(db, hub, host, entry).rights
    except Fault:
        return {}
    if "search" not in rights:
        return {}
    return {"daily_search_hint": lookup_hint(can_read="read" in rights)}
