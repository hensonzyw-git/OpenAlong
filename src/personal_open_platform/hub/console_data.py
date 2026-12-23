"""Owner-scoped data for the public console. Never pass credential rows to templates."""

import json

from . import (
    account_policy,
    project_history,
    project_index,
    projects,
    review_access,
    services,
)
from . import accounts as a
from .continuous import JOIN, MUSE
from .store import Host, now, require

PAGES = {
    "home": "概览",
    "agents": "Agent 连接",
    "projects": "项目历史",
    "daily-project": "日常项目",
    "memory": "个人记忆",
    "services": "我的服务与任务",
    "protection": "版本与数据保护",
    "admin": "用户管理",
}
MEMORY = {"read": "读取", "update": "写入（新增和更正）", "auto": "自动保存"}
PROJECT = {k: v for k, v in a.LABELS.items() if k in a.READ_PROJECT}
PROJECT["append"] = "追加记录"


def hosts(hub, db, owner, endpoints):
    results = []
    cfg = account_policy.settings(db, owner)
    requested = account_policy.requested_tools(db, owner, cfg) if cfg else None
    for r in db.execute(
        JOIN
        + "WHERE h.owner=? AND h.revoked IS NULL ORDER BY s.last_used DESC,h.created DESC",
        (owner,),
    ):
        hid = r["id"]
        p = a.policy(db, hid) or a.legacy(db, r)
        h = Host(hid, owner, "hub", frozenset(json.loads(r["scopes"])))
        expired = r["expires"] <= now()
        visible = {} if expired else a.portal(hub, h, endpoints, db)
        active = p["enabled"] if visible is None else set(visible.values())
        grants = {}
        for g in db.execute("SELECT * FROM grants WHERE host=?", (hid,)):
            rights = set(json.loads(g["rights"]))
            if g["kind"] == "project" and "read" in rights:
                rights = (rights - {"read"}) | a.READ_PROJECT
            grants[g["kind"], g["target"]] = rights
        recent = db.execute(
            "SELECT action FROM last_business WHERE host=? AND created=?",
            (hid, r["last_used"]),
        ).fetchone()
        results.append(
            dict(
                id=hid,
                name=r["name"],
                kind={a.KEY: "MCP Key", MUSE: "Muse 专用密钥"}.get(r["app"], "OAuth"),
                last=r["last_used"],
                action=recent[0] if recent else "",
                expired=expired,
                expires=r["expires"],
                active=active,
                grants=grants,
                pending=(requested - (p["ceiling"] & a.maximum(h.scopes)))
                if cfg
                else p["enabled"] - p["ceiling"],
                signature=a.signature(db, hid),
                **review_access.settings(hub, db, owner, hid, endpoints),
                **p,
            )
        )
    return results


def connections(hub, db, owner):
    items = []
    for r in db.execute(
        """SELECT s.*,r.url,r.method,r.catalog,r.checks,r.version,r.reason,r.alias
        FROM services s LEFT JOIN remotes r ON s.id=r.service WHERE owner=? AND audience='hub' ORDER BY s.created DESC""",
        (owner,),
    ):
        s = {
            k: r[k]
            for k in (
                "id",
                "provider",
                "label",
                "resource",
                "status",
                "verified",
                "method",
                "reason",
                "version",
                "alias",
            )
        }
        s["actions"] = json.loads(r["actions"])
        if r["method"] and r["status"] != "removed":
            s.update(catalog=json.loads(r["catalog"]), checks=json.loads(r["checks"]))
            if r["method"] == "oauth" and r["credential"]:
                auth = json.loads(hub.open_secret(owner, r["id"], r["credential"]))
                s.update(
                    issuer=auth["issuer"],
                    scopes=auth["scopes"],
                    expires=auth["expires"],
                    renewable=bool(auth["refresh"]),
                )
        items.append(s)
    return items


def available(hub, endpoints, owner):
    return [
        ep
        for ep in endpoints.values()
        if ep.enabled
        and (
            ep.provider not in services.PERSONAL
            or owner == hub.continuous.owner
            and ep.delegation
        )
    ]


def snapshot(hub, endpoints, token, tab, q="", *, daily_query=None):
    require(tab in PAGES, "not_found", 404)
    with hub.db() as db:
        user = a.session(db, token, admin=tab == "admin")
        owner = user["owner"]
        data = {
            "user": user,
            "tab": tab,
            "q": q,
            "now": now(),
            "endpoint": hub.continuous.resource,
        }
        from . import daily_project, daily_schema

        data["daily_enabled"] = (
            daily_schema.installed(db)
            and hub.continuous.multi
            and daily_project.allowed_account(db, hub.continuous, owner)
        )
        if tab == "daily-project":
            from . import console_daily

            data.update(
                console_daily.snapshot(
                    db, hub, owner, daily_query or {"view": "list", "page": 1}
                )
            )
            return data
        if tab == "protection":
            from .release_info import release_info

            state = hub.storage.state()
            data.update(
                release=release_info(),
                protected=state["verified"],
                recovery_time=state["created"],
                backups=hub.storage.backup_status(state),
                local_recovery=not hub.managed,
            )
            return data
        if tab == "admin":
            data["members"] = db.execute(
                "SELECT owner,enabled,admin,created FROM members WHERE instr(owner,?) ORDER BY created DESC",
                (q,),
            ).fetchall()
            data["invites"] = db.execute(
                "SELECT id,used,revoked,expires FROM invites WHERE instr(id,?) OR instr(coalesce(used,''),?) ORDER BY rowid DESC",
                (q, q),
            ).fetchall()
            data["events"] = db.execute(
                "SELECT * FROM events WHERE action IN ('invite','cancel_invite','registered','disable','enable') ORDER BY rowid DESC LIMIT 30"
            ).fetchall()
            return data
        data["hosts"] = hosts(hub, db, owner, endpoints)
        cfg = account_policy.settings(db, owner)
        data["shared"] = None
        if cfg:
            data["shared"] = dict(
                dict(cfg),
                grants=account_policy.rules(db, owner),
                defaults=json.loads(cfg["preset"]),
                summary=account_policy.summary(db, owner),
            )
        elif tab == "agents":
            data["migration"] = account_policy.transition(db, owner)
        if tab in ("home", "services", "agents"):
            data["links"] = connections(hub, db, owner)
            data["providers"] = available(hub, endpoints, owner)
        if tab in ("projects", "agents"):
            data["projects"] = []
            for p in db.execute("SELECT * FROM projects WHERE owner=?", (owner,)):
                if projects.is_daily_project(db, p["id"]):
                    continue
                approvals, source = (
                    projects.reviews(hub, db, p["id"])
                    if tab == "projects"
                    else ([], {})
                )
                records = (
                    [
                        projects.serialize(r)
                        for r in db.execute(
                            f"SELECT * FROM records WHERE project=? ORDER BY {project_history.WHEN} DESC,rowid DESC",
                            (p["id"],),
                        )
                    ]
                    if tab == "projects"
                    else []
                )
                data["projects"].append(
                    dict(
                        projects.context(db, p, approvals, source),
                        records=records,
                        bindings=project_index.bindings(db, p["id"])
                        if tab == "projects"
                        else [],
                        topics=list(
                            dict.fromkeys(
                                record["topic"]
                                for record in records
                                if record.get("topic")
                            )
                        ),
                        decisions=approvals,
                    )
                )
        if tab in ("memory", "agents"):
            data["memories"] = db.execute(
                f"SELECT * FROM memories WHERE id IN ({a.CURRENT_MEMORY_IDS}) ORDER BY changed DESC",
                (owner, data["now"]),
            ).fetchall()
            # Keep an empty collection visible while its grant can still be revoked.
            data["collections"] = sorted(
                {"个人"}
                | {r["collection"] for r in data["memories"]}
                | {
                    target
                    for (kind, target), rights in (
                        data["shared"]["grants"].items() if cfg else []
                    )
                    if kind == "collection" and rights
                }
                | {
                    target
                    for h in data["hosts"]
                    for (kind, target), rights in h["grants"].items()
                    if kind == "collection" and rights
                }
            )
        if tab in ("home", "memory", "services"):
            pending = []
            for table, state in (("confirmations", "status"), ("requests", "state")):
                query = f"SELECT * FROM {table} WHERE owner=? AND {state}='pending'"
                args = [owner]
                if table == "confirmations":
                    query += (
                        f" AND (target IS NULL OR target IN ({a.CURRENT_MEMORY_IDS}))"
                    )
                    args.extend((owner, data["now"]))
                for r in db.execute(query, args):
                    detail = json.loads(hub.open_secret(owner, r["id"], r["payload"]))
                    ep = None
                    if table == "requests":
                        s = db.execute(
                            "SELECT provider,resource FROM services WHERE owner=? AND id=?",
                            (owner, r["service"]),
                        ).fetchone()
                        ep = endpoints.get(tuple(s)) if s else None
                    pending.append(
                        {
                            "id": r["id"],
                            "host": r["host"],
                            "created": r["created"],
                            "detail": detail,
                            "fees": ep.fees if ep else None,
                            "name": r["action"] if table == "requests" else "保存记忆",
                            "note": table == "confirmations",
                            "service": r["service"] if table == "requests" else None,
                        }
                    )
            data["pending"] = pending
        if tab == "services":
            data["calls"] = db.execute(
                "SELECT * FROM calls WHERE owner=? ORDER BY rowid DESC LIMIT 50",
                (owner,),
            ).fetchall()
            data["tasks"] = [
                dict(
                    dict(r),
                    receipt=hub.open_secret(owner, r["id"], r["receipt"])
                    if r["receipt"]
                    else None,
                )
                for r in db.execute(
                    "SELECT id,host,service,action,created,state,receipt FROM requests WHERE owner=? ORDER BY rowid DESC LIMIT 50",
                    (owner,),
                )
            ]
        return data
