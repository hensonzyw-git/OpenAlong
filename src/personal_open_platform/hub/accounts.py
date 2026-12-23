"""Opt-in web identity registry. Only a verified issuer/subject can select an owner."""

import json
from dataclasses import dataclass, replace
from html import escape

from . import account_policy, relations
from .continuous import IDLE, JOIN, secret
from .store import Host, clean, digest, encode, now, require, revoke_host, uid

KEY = ":console"
# Set-based equivalent of relations.effective for the public console and MCP.
CURRENT_MEMORY_IDS = """
SELECT m.id FROM memories m LEFT JOIN memory_details d ON d.memory=m.id
WHERE m.owner=? AND m.subject IS NOT NULL AND (d.expires IS NULL OR d.expires>?)
"""
SCHEMA = """
CREATE TABLE IF NOT EXISTS members(
 owner TEXT PRIMARY KEY, issuer TEXT NOT NULL, subject TEXT NOT NULL,
 admin INTEGER NOT NULL, enabled INTEGER NOT NULL, created INTEGER NOT NULL,
 generation INTEGER DEFAULT 1, stamp TEXT, UNIQUE(issuer,subject));
CREATE TABLE IF NOT EXISTS invites(
 id TEXT PRIMARY KEY, hash TEXT UNIQUE NOT NULL, issued TEXT REFERENCES members,
 expires INTEGER, revoked INTEGER, used TEXT REFERENCES members);
CREATE TABLE IF NOT EXISTS browsers(
 hash TEXT PRIMARY KEY, owner TEXT REFERENCES members, expires INTEGER, csrf TEXT);
CREATE TABLE IF NOT EXISTS events(
 id TEXT PRIMARY KEY, actor TEXT, action TEXT, target TEXT, created INTEGER, result TEXT);
CREATE TABLE IF NOT EXISTS policies(
 host TEXT PRIMARY KEY REFERENCES hosts, ceiling TEXT, enabled TEXT, preset TEXT);
CREATE TABLE IF NOT EXISTS creations(
 host TEXT REFERENCES hosts, idem TEXT, signature TEXT, project TEXT REFERENCES projects, PRIMARY KEY(host,idem));
CREATE TABLE IF NOT EXISTS confirmations(
 id TEXT PRIMARY KEY, owner TEXT, host TEXT REFERENCES hosts, payload BLOB, created INTEGER, status TEXT, target TEXT, collection TEXT);
CREATE TABLE IF NOT EXISTS remotes(
 service TEXT PRIMARY KEY REFERENCES services, url TEXT, method TEXT, catalog TEXT, checks TEXT,
 version INTEGER, reason TEXT, alias TEXT);
CREATE TABLE IF NOT EXISTS last_business(
 host TEXT PRIMARY KEY REFERENCES hosts, action TEXT, created INTEGER);
CREATE TABLE IF NOT EXISTS calls(
 ref TEXT PRIMARY KEY, owner TEXT, host TEXT, service TEXT, tool TEXT, outcome TEXT, created INTEGER);
"""
GROUPS = {
    "memory": ("读取记忆", ["recall_memory"]),
    "save": ("写入记忆", ["save_memory"]),
    "projects": (
        "读取项目",
        ["project.list", "project.context", "project.search", "project.read"],
    ),
    "create": ("创建项目", ["project.create"]),
    "append": ("追加项目记录", ["project.append"]),
    "query": ("服务只读查询", ["search_services", "execute_read_tool"]),
    "request": ("提交写入申请", ["request_service_write"]),
    "receipt": ("读取回执", ["service_task"]),
}
LABELS = dict(
    zip(
        [n for _, names in GROUPS.values() for n in names],
        [
            "查询记忆",
            "保存与更正",
            "列出项目",
            "项目概览",
            "搜索历史",
            "读取记录",
            "创建项目",
            "追加记录",
            "发现工具",
            "执行查询",
            "申请写入",
            "查询回执",
        ],
        strict=True,
    )
)
ALL = set(LABELS)
READ_PROJECT = set(GROUPS["projects"][1])
PROTOCOL = {
    "save_memory": "memory.write",
    "project.append": "project.append",
    "request_service_write": "service.request",
    "service_task": "service.request",
}


def maximum(scopes):
    return {tool for tool in ALL if PROTOCOL.get(tool, "platform.use") in scopes}


def web_schema():
    triggers = "".join(
        f"""CREATE TRIGGER IF NOT EXISTS web_{table}_{verb} AFTER {verb} ON {table}
        BEGIN UPDATE checkpoint SET marker=hex(randomblob(32)); END;"""
        for table in (
            "account_policy",
            "members",
            "invites",
            "policies",
            "remotes",
            "confirmations",
            "browsers",
        )
        for verb in ("INSERT", "DELETE", "UPDATE")
    )
    return (
        SCHEMA
        + account_policy.SCHEMA
        + triggers
        + """
    CREATE TRIGGER IF NOT EXISTS cancel_notes AFTER UPDATE OF revoked ON hosts
    WHEN NEW.revoked IS NOT NULL BEGIN
      UPDATE confirmations SET payload=NULL,status='cancelled' WHERE host=NEW.id AND status='pending';
      DELETE FROM policies WHERE host=NEW.id;
    END;
    CREATE TRIGGER IF NOT EXISTS cancel_deleted_notes AFTER DELETE ON memories BEGIN
      UPDATE confirmations SET payload=NULL,status='cancelled'
        WHERE owner=OLD.owner AND target=OLD.id AND status='pending';
    END;
    CREATE TRIGGER IF NOT EXISTS cancel_changed_notes AFTER UPDATE OF version,subject ON memories BEGIN
      UPDATE confirmations SET payload=NULL,status='cancelled'
        WHERE owner=OLD.owner AND target=OLD.id AND status='pending';
    END;
    -- Scene and alias edits replace the details row without changing the value version.
    CREATE TRIGGER IF NOT EXISTS cancel_reconfigured_notes AFTER INSERT ON memory_details BEGIN
      UPDATE confirmations SET payload=NULL,status='cancelled'
        WHERE target=NEW.memory AND status='pending';
    END;"""
    )


def setup(hub, issuer, subject, owner):
    with hub.db(True) as db:
        db.executescript(web_schema())
        db.execute("BEGIN IMMEDIATE")
        added = db.execute(
            "INSERT OR IGNORE INTO members(owner,issuer,subject,admin,enabled,created) VALUES(?,?,?,1,1,?)",
            (owner, issuer, subject, now()),
        ).rowcount
        if added and not any(
            db.execute(
                f"SELECT 1 FROM {table} WHERE owner=? LIMIT 1", (owner,)
            ).fetchone()
            for table in ("hosts", "memories", "projects", "services")
        ):
            account_policy.initialize(db, owner)
        require(
            db.execute(
                "SELECT 1 FROM members WHERE owner=? AND issuer=? AND subject=?",
                (owner, issuer, subject),
            ).fetchone(),
            "domain_mismatch",
            503,
        )
        # Transfer single-owner limits once. From now on the website's policy
        # is the only editable source of request and receipt permissions.
        for limits in db.execute("SELECT * FROM write_rights").fetchall():
            if limits["request"] and limits["receipt"]:
                continue
            hid = limits["host"]
            p = policy(db, hid) or legacy(db, owned_host(db, owner, hid))
            enabled = p["enabled"].copy()
            if not limits["request"]:
                enabled.discard("request_service_write")
            if not limits["receipt"]:
                enabled.discard("service_task")
            _save_policy(db, hid, p["ceiling"], enabled, p["preset"])
        db.execute("DELETE FROM write_rights")


def member(db, owner, admin=False):
    row = db.execute(
        "SELECT * FROM members WHERE owner=? AND enabled=1", (owner,)
    ).fetchone()
    require(row and (not admin or row["admin"]), "account_unavailable", 403)
    return row


def lookup(db, issuer, subject):
    return db.execute(
        "SELECT * FROM members WHERE issuer=? AND subject=?",
        (issuer, clean(subject, 500)),
    ).fetchone()


def log(db, actor, action, target, result="ok"):
    db.execute(
        "INSERT INTO events VALUES(?,?,?,?,?,?)",
        (uid(), actor, action, target, now(), result),
    )


def invitation(db, admin, days):
    member(db, admin, True)
    require(days in (1, 7, 30), "invalid_invitation", 400)
    code = secret()
    ref = uid()
    db.execute(
        "INSERT INTO invites VALUES(?,?,?,?,NULL,NULL)",
        (ref, digest(code), admin, now() + 86400 * days),
    )
    log(db, admin, "invite", ref)
    return code


def valid_invite(db, hashed):
    r = db.execute("SELECT * FROM invites WHERE hash=?", (hashed,)).fetchone()
    require(r, "invitation_required")
    require(not r["used"], "invitation_used", 409)
    require(not r["revoked"], "invitation_revoked", 409)
    require(r["expires"] > now(), "invitation_expired", 409)
    return r


def check_signed_out(db, previous):
    require(
        not db.execute(
            "SELECT 1 FROM browsers WHERE hash=? AND expires>?",
            (digest(previous), now()),
        ).fetchone(),
        "already_signed_in",
        409,
    )


def login(hub, issuer, subject, invitation_hash=None, previous=""):
    token = secret()
    with hub.db(True) as db:
        if previous:
            check_signed_out(db, previous)
        user = lookup(db, issuer, subject)
        if invitation_hash:
            require(not user or user["enabled"], "not_enrolled")
            inv = valid_invite(db, invitation_hash)
            require(not user, "already_registered", 409)
            owner = uid()
            db.execute(
                "INSERT INTO members(owner,issuer,subject,admin,enabled,created) VALUES(?,?,?,0,1,?)",
                (owner, issuer, subject, now()),
            )
            require(
                db.execute(
                    "UPDATE invites SET used=? WHERE id=? AND used IS NULL AND revoked IS NULL AND expires>?",
                    (owner, inv["id"], now()),
                ).rowcount,
                "invitation_unavailable",
                409,
            )
            account_policy.initialize(db, owner)
            log(db, owner, "registered", inv["id"])
        else:
            require(user and user["enabled"], "not_enrolled")
            owner = user["owner"]
        db.execute(
            "DELETE FROM browsers WHERE hash=? OR expires<=?", (digest(previous), now())
        )
        db.execute(
            "INSERT INTO browsers VALUES(?,?,?,?)",
            (digest(token), owner, now() + 43200, secret()),
        )
    return token


def session(db, token, csrf=None, admin=False):
    row = db.execute(
        """SELECT m.*,b.csrf FROM browsers b JOIN members m ON m.owner=b.owner
                   WHERE b.hash=? AND b.expires>? AND m.enabled=1""",
        (digest(token), now()),
    ).fetchone()
    require(row, "login_required", 401)
    require((csrf is None or csrf == row["csrf"]) and (not admin or row["admin"]))
    return row


def end_access(db, owner):
    from . import semantic
    from .daily_project import close

    close(db, owner)
    semantic.disable(db, owner)
    db.execute("UPDATE members SET generation=generation+1 WHERE owner=?", (owner,))
    db.execute("DELETE FROM browsers WHERE owner=?", (owner,))
    for r in db.execute(
        "SELECT id FROM hosts WHERE owner=? AND revoked IS NULL", (owner,)
    ).fetchall():
        revoke_host(db, owner, r[0])


def set_enabled(db, actor, owner, enabled, *, operation_id=None):
    member(db, actor, True)
    row = db.execute("SELECT * FROM members WHERE owner=?", (owner,)).fetchone()
    require(row and row["enabled"] != enabled, "stale_status", 409)
    if not enabled:
        if row["admin"]:
            require(
                db.execute(
                    "SELECT 1 FROM members WHERE admin=1 AND enabled AND owner<>?",
                    (owner,),
                ).fetchone(),
                "last_admin",
                409,
            )
        end_access(db, owner)
    db.execute(
        "UPDATE members SET enabled=?,generation=generation+1 WHERE owner=?",
        (enabled, owner),
    )
    db.execute(
        "INSERT INTO events VALUES(?,?,?,?,?,?)",
        (
            operation_id or uid(),
            actor,
            "enable" if enabled else "disable",
            owner,
            now(),
            "ok",
        ),
    )


def manage_access(hub, token, csrf, actor, target, enabled, confirmed):
    """Ticket issuance precedes the commit. Session and role are checked again inside."""
    from contextlib import nullcontext

    from . import operations

    with hub.db() as db:
        require(session(db, token, csrf, admin=True)["owner"] == actor and confirmed)
    if hub.managed:
        with hub.db() as read:
            try:
                operations.reconcile(hub.path.parent, read)
            except Exception:  # noqa: BLE001 -- reconciliation cannot delay an emergency stop.
                operations.alert("emergency_needs_review")
        boundary = operations.privileged(
            hub.path.parent,
            "account.enable" if enabled else "account.disable",
            target,
            emergency=not enabled,
            actor=actor,
        )
    else:
        # Direct library fixtures have no privileged executor or socket.
        boundary = nullcontext(operations.Receipt(uid()))
    with boundary as receipt:
        with hub.db(True) as db:
            require(
                session(db, token, csrf, admin=True)["owner"] == actor and confirmed
            )
            set_enabled(db, actor, target, enabled, operation_id=receipt.id)
            receipt.before = int(not enabled)
            receipt.after = int(enabled)
        receipt.count = 1


def new_key(db, owner, name, scopes, until, host=None, recover=False):
    member(db, owner)
    require("platform.use" in scopes)
    value = "oa_key_" + secret()
    proof = digest(value)
    if host:
        row = db.execute(
            JOIN + "WHERE h.owner=? AND h.id=? AND s.client=? AND revoked IS NULL",
            (owner, host, KEY),
        ).fetchone()
        require(row and (row["expires"] <= now()) == recover, "check_key_status", 409)
        db.execute(
            "UPDATE sessions SET proof=?,version=version+1,scopes=?,checked_until=? WHERE host=?",
            (proof, encode(sorted(scopes)), until, host),
        )
        if recover:
            db.execute("UPDATE hosts SET expires=? WHERE id=?", (now() + IDLE, host))
        db.execute("UPDATE checkpoint SET marker=?", (secret(),))
    else:
        host = uid()
        db.execute(
            "INSERT INTO hosts(id,owner,name,audience,created,expires) VALUES(?,?,?,'hub',?,?)",
            (host, owner, clean(name), now(), now() + IDLE),
        )
        db.execute(
            "INSERT INTO sessions VALUES(?,?,?, ?,1,0,?,?,NULL)",
            (host, KEY, KEY, proof, encode(sorted(scopes)), until),
        )
        db.execute(
            "INSERT INTO policies VALUES(?,?,?,?)",
            (host, encode(sorted(ALL)), "[]", "[]"),
        )
    account_policy.bind(db, owner, host, ALL)
    log(db, owner, "issue_key", host)
    return host, value


def authenticate_key(sessions, key):
    with sessions.hub.db() as db:
        row = db.execute(
            JOIN
            + "WHERE s.client=? AND s.proof=? AND h.revoked IS NULL AND h.expires>?",
            (KEY, digest(key), now()),
        ).fetchone()
        require(row, "invalid_token", 401)
    sessions.check_current(row)
    with sessions.hub.db() as db:
        host = sessions.for_approval(db, row["id"])
        require(host.version == row["version"], "invalid_token", 401)
        return host


def policy(db, hid):
    row = db.execute("SELECT * FROM policies WHERE host=?", (hid,)).fetchone()
    return (
        {k: set(json.loads(row[k])) for k in ("ceiling", "enabled", "preset")}
        if row
        else None
    )


def signature(db, hid):
    rows = db.execute(
        "SELECT * FROM grants WHERE host=? ORDER BY kind,target", (hid,)
    ).fetchall()
    return digest(
        encode(
            [
                list(
                    db.execute("SELECT * FROM policies WHERE host=?", (hid,)).fetchone()
                    or ()
                ),
                [list(r) for r in rows],
            ]
        )
    )


@dataclass(frozen=True)
class ConnectionOption:
    version: int
    signature: str
    idle_ceiling: frozenset[str] | None = None


def consent_options(hub, consent, sub):
    with hub.db() as db:
        u = lookup(db, hub.continuous.issuer, sub)
        require(u and u["enabled"], "not_enrolled")
        owner = u["owner"]
        possible = maximum(consent.scopes)
        unified = account_policy.settings(db, owner)
        if unified:
            options = {}
            if consent.binding:
                hid = consent.binding
                row = owned_host(db, owner, hid)
                require(
                    row["app"] == consent.client and row["version"] == consent.version,
                    "invalid_grant",
                    400,
                )
                options[hid] = ConnectionOption(row["version"], signature(db, hid))
            summary = account_policy.summary(db, owner)
            return (
                replace(
                    consent,
                    owner=owner,
                    generation=u["generation"],
                    options=options,
                    ceiling=frozenset(possible),
                    unified=True,
                ),
                f"<p>账号 {escape(owner[:8])} · {escape(summary)}</p><p>本连接与同一账号的其他 Agent 共用 Console 当前及今后开放的范围，仍受应用请求能力限制。可随时断开连接。</p>",
            )

        boxes = "".join(
            f'<label><input type="checkbox" name="cap_{k}" value="yes"> {v[0]}</label> '
            for k, v in GROUPS.items()
            if set(v[1]) <= possible
        )
        options = {}
        extra = ""
        for r in db.execute(
            JOIN + "WHERE h.owner=? AND s.client=? AND h.revoked IS NULL",
            (owner, consent.client),
        ):
            hid = r["id"]
            if consent.binding:
                if hid == consent.binding:
                    options[hid] = ConnectionOption(r["version"], signature(db, hid))
                continue
            p = policy(db, hid) or legacy(db, r)
            idle = r["expires"] <= now()
            if idle:
                if not consent.scopes <= set(json.loads(r["scopes"])):
                    continue
                ceiling = frozenset(p["ceiling"] & possible)
                title = "恢复闲置连接"
                details = "仅勾选需要保留的原范围。未勾选的范围不再生效，新增权限请恢复后另行申请。"
            else:
                pending = p["enabled"] - p["ceiling"]
                if not pending:
                    continue
                ceiling = None
                title = "替换"
                details = (
                    "申请 "
                    + "、".join(LABELS[t] for t in sorted(pending))
                    + "。请同时勾选原有范围。"
                )
            options[hid] = ConnectionOption(r["version"], signature(db, hid), ceiling)
            old = "、".join(LABELS[t] for t in sorted(p["ceiling"])) or "无"
            extra += f'<p><label><input type="radio" name="upgrade" value="{hid}">{title} {escape(r["name"])} · {hid[:8]} · 最近使用 {r["last_used"] or "尚未使用"}。已同意 {old}。{details}成功换票后旧票失效。</label></p>'

        if consent.binding:
            require(consent.binding in options)
        elif extra:
            extra = (
                '<p><label><input type="radio" name="upgrade" value="new" checked>新建独立连接</label></p>'
                + extra
            )
        return (
            replace(consent, owner=owner, generation=u["generation"], options=options),
            "<fieldset><legend>允许分配的范围（未选择则不开通）</legend>"
            + boxes
            + "</fieldset>"
            + extra,
        )


def pick(consent, fields):
    if consent.unified:
        require(
            "upgrade" not in fields and not any(k.startswith("cap_") for k in fields),
            "policy_changed",
            409,
        )
        return consent
    ceiling = frozenset(
        t
        for k, (_, tools) in GROUPS.items()
        if fields.get("cap_" + k) == "yes"
        for t in tools
    )
    require(ceiling <= maximum(consent.scopes), "invalid_scope", 400)
    hid = fields.get("upgrade", "new")
    if hid != "new":
        require(not consent.binding and hid in consent.options)
        option = consent.options[hid]
        recover = option.idle_ceiling is not None
        if recover:
            require(ceiling <= option.idle_ceiling, "invalid_scope", 400)
        return replace(
            consent,
            ceiling=ceiling,
            binding=hid,
            version=option.version,
            upgrade=not recover,
            recover=recover,
        )
    return replace(consent, ceiling=ceiling)


def after_issue(db, consent, hid, restore):
    user = member(db, consent.owner)
    require(user["generation"] == consent.generation, "invalid_grant", 400)
    unified = account_policy.settings(db, consent.owner)
    require(bool(unified) == consent.unified, "policy_changed", 409)
    if unified:
        require(not consent.binding or restore, "invalid_grant", 400)
        require(consent.ceiling == maximum(consent.scopes), "invalid_scope", 400)
        if restore:
            require(
                hid in consent.options
                and consent.options[hid].signature == signature(db, hid),
                "policy_changed",
                409,
            )
        account_policy.bind(db, consent.owner, hid, consent.ceiling)
        return
    if restore:
        require(
            consent.options[hid].signature == signature(db, hid), "policy_changed", 409
        )
        old = policy(db, hid)
        if consent.upgrade:
            require(
                old and old["ceiling"] <= consent.ceiling, "retain_existing_scope", 400
            )
        if old:
            db.execute(
                "UPDATE policies SET ceiling=? WHERE host=?",
                (encode(sorted(consent.ceiling)), hid),
            )
            return
    enabled = sorted(consent.ceiling - {"project.create"}) if restore else []
    db.execute(
        "INSERT INTO policies VALUES(?,?,?,?)",
        (hid, encode(sorted(consent.ceiling)), encode(enabled), "[]"),
    )


def effective(db, host):
    p = policy(db, host.id)
    if p is None:
        require(
            not account_policy.settings(db, host.owner), "connection_not_found", 403
        )
        return None
    member(db, host.owner)
    allowed = p["ceiling"] & p["enabled"] & maximum(host.scopes or ())
    unified = account_policy.settings(db, host.owner)
    if unified and not unified["may_create"]:
        allowed.discard("project.create")
    return allowed


def restrictions(db, host):
    if (
        host.audience != "hub"
        or host.version is None
        or not db.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='policies'"
        ).fetchone()
    ):
        return None
    return effective(db, host)


def portal(hub, host, endpoints, connection=None):
    from contextlib import nullcontext

    from .services import permitted
    from .store import active

    with nullcontext(connection) if connection is not None else hub.db() as db:
        active(db, host)
        enabled = effective(db, host)
        if enabled is None:
            return None
        grants = db.execute(
            f"""SELECT kind,rights FROM grants WHERE host=?
                AND (kind!='memory' OR target IN ({CURRENT_MEMORY_IDS}))""",
            (host.id, host.owner, now()),
        ).fetchall()

        def has(kinds, flag):
            return any(
                r["kind"] in kinds and flag in json.loads(r["rights"]) for r in grants
            )

        show = set()
        if account_policy.settings(db, host.owner):
            # An empty authorized catalog is distinct from no connection or tool.
            show.add("project.list")
        if has(("collection", "memory"), "read"):
            show.add("recall_memory")
        if has(("collection", "memory"), "update"):
            show.add("save_memory")
        if "project.create" in enabled:
            show.add("project.create")
        for tool in READ_PROJECT | {"project.append"}:
            if (
                has(("project",), tool)
                or (tool in READ_PROJECT and has(("project",), "read"))
                or (tool == "project.append" and has(("project",), "append"))
            ):
                show.add(tool)
        for _, ep, action in permitted(db, host, endpoints):
            show.add("search_services")
            if ep.is_read(action):
                show.add("execute_read_tool")
            else:
                show.update(("request_service_write", "service_task"))
        if "search_services" not in enabled:
            show -= {"execute_read_tool", "request_service_write"}
        return {k.replace(".", "_"): k for k in sorted(enabled & show)}


def owned_host(db, owner, hid):
    member(db, owner)
    r = db.execute(
        JOIN + "WHERE h.id=? AND h.owner=? AND h.audience='hub' AND h.revoked IS NULL",
        (hid, owner),
    ).fetchone()
    require(r, "connection_not_found", 404)
    return r


def legacy(db, r):
    allowed = maximum(json.loads(r["scopes"])) - {"project.create"}
    return {"ceiling": allowed, "enabled": allowed, "preset": set()}


def _save_policy(db, hid, ceiling, tools, preset):
    db.execute(
        "INSERT OR REPLACE INTO policies VALUES(?,?,?,?)",
        (
            hid,
            encode(sorted(ceiling)),
            encode(sorted(tools)),
            encode(sorted(preset)),
        ),
    )


def suspend_reviews(db, hid):
    # A pending KB task still belongs to the same platform pairing. Restoring
    # tool permissions alone must never restore the ability to approve it.
    db.execute(
        "UPDATE review_licenses SET enabled=0,relay=0 WHERE host=? AND enabled=1",
        (hid,),
    )


def configure(db, owner, hid, tools, preset):
    require(not account_policy.settings(db, owner), "policy_changed", 409)
    r = owned_host(db, owner, hid)
    p = policy(db, hid) or legacy(db, r)
    require(
        tools <= ALL
        and preset <= (READ_PROJECT | {"project.append"})
        and preset <= tools
    )
    require(r["expires"] > now() or tools <= p["enabled"], "idle_expired", 409)
    _save_policy(db, hid, p["ceiling"], tools, preset)
    if not {"request_service_write", "search_services"} <= tools:
        db.execute(
            "UPDATE requests SET state='cancelled',payload=NULL WHERE host=? AND state='pending'",
            (hid,),
        )
    if not {"request_service_write", "search_services", "service_task"} <= tools:
        suspend_reviews(db, hid)
    if "save_memory" not in tools:
        db.execute(
            "UPDATE confirmations SET status='cancelled',payload=NULL WHERE host=? AND status='pending'",
            (hid,),
        )
    log(db, owner, "configure", hid)


def assign(db, owner, hid, kind, target, rights):
    from .store import permissions

    require(not account_policy.settings(db, owner), "policy_changed", 409)
    host = owned_host(db, owner, hid)
    old = permissions(db, Host(hid, owner, "hub"), kind, target)
    require(host["expires"] > now() or rights <= old, "idle_expired", 409)
    if kind == "memory" or (kind == "collection" and old - rights):
        # A later regrant must never revive an older unsent save.
        db.execute(
            "UPDATE confirmations SET status='cancelled',payload=NULL WHERE host=? AND status='pending' AND (target=? OR collection=? AND ?='collection')",
            (hid, target, target, kind),
        )
    validate_grant(db, owner, kind, target, rights, old)
    if kind == "service":
        for a in old - rights:
            db.execute(
                "UPDATE requests SET state='cancelled',payload=NULL WHERE host=? AND service=? AND action=? AND state='pending'",
                (hid, target, a),
            )
    db.execute(
        "INSERT OR REPLACE INTO grants VALUES(?,?,?,?)",
        (hid, kind, target, encode(sorted(rights))),
    )
    log(db, owner, "grant:" + kind, hid)


def validate_grant(db, owner, kind, target, rights, old):
    if kind == "project":
        from .store import require_regular_project

        require_regular_project(db, target)
        require(
            rights <= READ_PROJECT | {"append"}
            and db.execute(
                "SELECT 1 FROM projects WHERE id=? AND owner=?", (target, owner)
            ).fetchone()
        )
    elif kind == "service":
        service = db.execute(
            "SELECT * FROM services WHERE id=? AND owner=? AND audience='hub'",
            (target, owner),
        ).fetchone()
        require(
            service
            and rights <= set(json.loads(service["actions"]))
            and (service["status"] == "active" or rights <= old)
        )
    else:
        require(
            rights <= {"read", "update", "auto"}
            and ("auto" not in rights or "update" in rights)
        )
        if kind == "memory":
            item = relations.owned(db, owner, target)
            require(
                rights <= old or relations.effective(db, item), "policy_changed", 409
            )
            require(not item["sensitive"] or rights <= {"read"})
        else:
            require(
                kind == "collection"
                and (
                    target == "个人"
                    or (old and rights <= old)
                    or db.execute(
                        f"SELECT 1 FROM memories WHERE collection=? AND id IN ({CURRENT_MEMORY_IDS})",
                        (target, owner, now()),
                    ).fetchone()
                )
            )


def create_project(hub, host, title, idempotency_key, goal="", **binding):
    from .project_index import register
    from .store import active

    with hub.db(True) as db:
        active(db, host)
        enabled = effective(db, host) or set()
        require("project.create" in enabled)
        return register(db, host, enabled, title, idempotency_key, goal, **binding)
