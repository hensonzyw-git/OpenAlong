"""Console-owned resource choices, shared by all bindings of a platform member.

The account tables are authoritative. Projected rows in grants preserve existing
per-session checks, memory change revisions and task-revocation triggers.
"""

import json

from . import accounts as a
from .continuous import JOIN
from .store import clean, digest, encode, now, require, uid

SCHEMA = """
CREATE TABLE IF NOT EXISTS account_policy(
 owner TEXT PRIMARY KEY REFERENCES members, revision TEXT NOT NULL,
 may_create INTEGER NOT NULL, preset TEXT NOT NULL, proactive INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS account_grants(
 owner TEXT REFERENCES account_policy ON DELETE CASCADE, kind TEXT, target TEXT,
 rights TEXT NOT NULL, PRIMARY KEY(owner,kind,target));
CREATE TRIGGER IF NOT EXISTS account_rule_set AFTER INSERT ON account_grants BEGIN
 UPDATE account_policy SET revision=hex(randomblob(16)) WHERE owner=NEW.owner;
 INSERT OR REPLACE INTO grants(host,kind,target,rights)
 SELECT h.id,NEW.kind,NEW.target,NEW.rights FROM hosts h JOIN sessions s ON s.host=h.id
 WHERE h.owner=NEW.owner AND h.audience='hub' AND h.revoked IS NULL
 AND NOT EXISTS (SELECT 1 FROM grants g WHERE g.host=h.id AND g.kind=NEW.kind
                 AND g.target=NEW.target AND g.rights=NEW.rights);
END;
CREATE TRIGGER IF NOT EXISTS account_rule_drop AFTER DELETE ON account_grants BEGIN
 UPDATE account_policy SET revision=hex(randomblob(16)) WHERE owner=OLD.owner;
 DELETE FROM grants WHERE kind=OLD.kind AND target=OLD.target AND host IN
 (SELECT id FROM hosts WHERE owner=OLD.owner AND audience='hub');
END;
CREATE TRIGGER IF NOT EXISTS account_service_drop AFTER UPDATE OF status ON services
 WHEN NEW.status='removed' BEGIN
 DELETE FROM account_grants WHERE kind='service' AND target=NEW.id AND owner=NEW.owner;
END;
CREATE TRIGGER IF NOT EXISTS account_item_deleted AFTER DELETE ON memories BEGIN
 DELETE FROM account_grants WHERE kind='memory' AND target=OLD.id AND owner=OLD.owner;
END;
CREATE TRIGGER IF NOT EXISTS account_item_sensitive AFTER UPDATE OF sensitive ON memories
 WHEN NEW.sensitive AND NOT OLD.sensitive BEGIN
 DELETE FROM account_grants WHERE kind='memory' AND target=NEW.id AND owner=NEW.owner;
END;
"""


def settings(db, owner):
    if db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='account_policy'"
    ).fetchone():
        return db.execute(
            "SELECT * FROM account_policy WHERE owner=?", (owner,)
        ).fetchone()


def rules(db, owner):
    return {
        (r["kind"], r["target"]): set(json.loads(r["rights"]))
        for r in db.execute("SELECT * FROM account_grants WHERE owner=?", (owner,))
    }


def current(db, owner, kind, target):
    row = db.execute(
        "SELECT rights FROM account_grants WHERE owner=? AND kind=? AND target=?",
        (owner, kind, target),
    ).fetchone()
    return set(json.loads(row[0])) if row else set()


def put(db, owner, kind, target, rights):
    """Internal writer. Console input is validated separately, before projection."""
    db.execute(
        "INSERT OR REPLACE INTO account_grants VALUES(?,?,?,?)",
        (owner, kind, target, encode(sorted(rights))),
    )


def initialize(db, owner):
    db.execute(
        "INSERT INTO account_policy VALUES(?,?,1,?,0)",
        (owner, uid(), encode(sorted(a.READ_PROJECT | {"project.append"}))),
    )
    put(db, owner, "collection", "个人", {"read", "update"})


def proactive(db, host):
    cfg = settings(db, host.owner)
    return bool(
        cfg
        and cfg["proactive"]
        and "project.append" in (a.effective(db, host) or set())
    )


def grant_new_project(db, host, pid):
    cfg = settings(db, host.owner)
    if cfg is None:
        rights = a.policy(db, host.id)["preset"] & (a.effective(db, host) or set())
    else:
        require(cfg["may_create"])
        rights = set(json.loads(cfg["preset"]))
    if "project.append" in rights:
        rights.remove("project.append")
        rights.add("append")
    if cfg is None:
        a.assign(db, host.owner, host.id, "project", pid, rights)
    else:
        put(db, host.owner, "project", pid, rights)


def bind(db, owner, hid, ceiling):
    cfg = settings(db, owner)
    if cfg is None:
        return False
    a.owned_host(db, owner, hid)
    tools = a.ALL if cfg["may_create"] else a.ALL - {"project.create"}
    a._save_policy(db, hid, ceiling, tools, json.loads(cfg["preset"]))
    db.execute(
        """INSERT OR REPLACE INTO grants
        SELECT ?,kind,target,rights FROM account_grants a WHERE owner=?
        AND NOT EXISTS (SELECT 1 FROM grants g WHERE g.host=? AND g.kind=a.kind
                         AND g.target=a.target AND g.rights=a.rights)""",
        (hid, owner, hid),
    )
    return True


def configure(db, owner, form):
    cfg = settings(db, owner)
    require(cfg and cfg["revision"] == form.get("revision"), "policy_changed", 409)
    kind = form.get("kind")
    require(not form.get("host"), "policy_changed", 409)
    if kind == "defaults":
        preset = set(form.getlist("preset"))
        require(preset <= a.READ_PROJECT | {"project.append"})
        create = form.get("create") == "1"
        db.execute(
            "UPDATE account_policy SET revision=?,may_create=?,preset=?,proactive=? WHERE owner=?",
            (
                uid(),
                create,
                encode(sorted(preset)),
                form.get("proactive") == "1",
                owner,
            ),
        )
        tools = a.ALL if create else a.ALL - {"project.create"}
        db.execute(
            """UPDATE policies SET enabled=?,preset=? WHERE host IN
            (SELECT id FROM hosts WHERE owner=? AND audience='hub' AND revoked IS NULL)""",
            (encode(sorted(tools)), encode(sorted(preset)), owner),
        )
    else:
        target = clean(form.get("target"))
        old = current(db, owner, kind, target)
        rights = set(form.getlist("rights"))
        if kind == "service":
            service = db.execute(
                "SELECT provider FROM services WHERE owner=? AND id=?", (owner, target)
            ).fetchone()
            require(service)
            if service[0] == "custom":
                from .remote_mcp import get

                get(db, owner, target, str_version(form.get("version")))
        if "inherit" in form:
            require(kind == "memory")
            item = a.relations.owned(db, owner, target)
            require(
                not item["sensitive"] and a.relations.effective(db, item),
                "policy_changed",
                409,
            )
            db.execute(
                "DELETE FROM account_grants WHERE owner=? AND kind='memory' AND target=?",
                (owner, target),
            )
        else:
            a.validate_grant(db, owner, kind, target, rights, old)
            put(db, owner, kind, target, rights)
        if kind in ("service", "memory", "collection"):
            _cancel_lost(db, owner)
    a.log(db, owner, "account:" + kind, owner if kind == "defaults" else target)


def str_version(v):
    require(v and v.isascii() and v.isdigit() and len(v) < 12, "invalid_input", 400)
    return int(v)


def _available(kind, rights, allowed, service):
    if kind in ("memory", "collection"):
        if "recall_memory" not in allowed:
            rights.discard("read")
        if "save_memory" not in allowed:
            rights -= {"update", "auto"}
    if kind == "project":
        if "read" in rights:
            rights = (rights - {"read"}) | a.READ_PROJECT
        rights = {
            t for t in rights if ("project.append" if t == "append" else t) in allowed
        }
    if kind == "service":
        from .services import WRITE

        rights &= set(json.loads(service["actions"]))
        rights = {
            action
            for action in rights
            if (
                {"request_service_write", "service_task", "search_services"}
                if action in WRITE.get(service["provider"], ())
                else {"search_services", "execute_read_tool"}
            )
            <= allowed
        }
    return rights


def transition(db, owner):
    """Preview only; neither an absent assignment nor a disabled tool counts as a yes."""
    rows = db.execute(
        JOIN
        + """WHERE h.owner=? AND h.audience='hub'
         AND h.revoked IS NULL ORDER BY h.id""",
        (owner,),
    ).fetchall()
    configs = []
    snapshot = []
    names = {}
    resources = {}
    for row in rows:
        hid = row["id"]
        active = row["expires"] > now()
        snapshot.append(
            (hid, row["version"], active, a.signature(db, hid), row["scopes"])
        )
        if not active:
            continue
        names[hid] = row["name"] + " · " + hid[:8]
        policy = a.policy(db, hid) or a.legacy(db, row)
        allowed = (
            policy["enabled"] & policy["ceiling"] & a.maximum(json.loads(row["scopes"]))
        )
        data = {
            ("defaults", ""): ({"project.create"} | policy["preset"]) & allowed
            if "project.create" in allowed
            else set()
        }
        for grant in db.execute("SELECT * FROM grants WHERE host=?", (hid,)):
            kind, target = grant["kind"], grant["target"]
            label = target
            service = None
            if kind == "project":
                from .store import is_daily_project

                if is_daily_project(db, target):
                    continue
                rowp = db.execute(
                    "SELECT title FROM projects WHERE owner=? AND id=?", (owner, target)
                ).fetchone()
                if not rowp:
                    continue
                label = rowp[0]
            elif kind == "memory":
                m = a.relations.owned(db, owner, target)
                if not a.relations.effective(db, m):
                    resources[(kind, target)] = "非当前记忆，保留单条限制"
                    data[(kind, target)] = set()
                    continue
                label = m["collection"] + " / " + m["topic"]
            elif kind == "service":
                service = db.execute(
                    "SELECT * FROM services WHERE owner=? AND id=? AND audience='hub' AND status='active'",
                    (owner, target),
                ).fetchone()
                if not service:
                    continue
                label = service["label"]
                snapshot.append((target, service["contract"], service["actions"]))
            elif kind != "collection":
                continue
            resources[(kind, target)] = label
            data[(kind, target)] = _available(
                kind, set(json.loads(grant["rights"])), allowed, service
            )
        configs.append((hid, data))
    resources[("defaults", "")] = "建项及新项目默认权限"
    groups = []
    for key, label in sorted(resources.items()):
        sources = {hid: sorted(data.get(key, set())) for hid, data in configs}
        possible = {r for vals in sources.values() for r in vals}
        if key[0] == "collection" and not possible:
            continue
        options = [
            {"name": r, "common": all(r in v for v in sources.values())}
            for r in sorted(possible)
        ]
        groups.append(
            {
                "kind": key[0],
                "target": key[1],
                "label": label,
                "sources": sources,
                "options": options,
            }
        )
    return {
        "signature": digest(encode([snapshot, groups])),
        "groups": groups,
        "names": names,
        "idle": [
            r["name"] + " · " + r["id"][:8] for r in rows if r["expires"] <= now()
        ],
    }


def migrate(db, owner, form):
    require(
        not settings(db, owner) and form.get("confirm") == "yes", "policy_changed", 409
    )
    view = transition(db, owner)
    require(form.get("snapshot") == view["signature"], "policy_changed", 409)
    grants = {}
    for index, group in enumerate(view["groups"]):
        rights = set(form.getlist("rule_" + str(index)))
        require(
            rights <= {opt["name"] for opt in group["options"]}, "policy_changed", 409
        )
        kind, target = group["kind"], group["target"]
        if kind == "defaults":
            create = "project.create" in rights
            preset = rights - {"project.create"}
        else:
            a.validate_grant(
                db,
                owner,
                kind,
                target,
                rights,
                rights if kind == "collection" else set(),
            )
            grants[kind, target] = rights
    db.execute(
        "INSERT INTO account_policy VALUES(?,?,?,?,0)",
        (owner, uid(), create, encode(sorted(preset))),
    )
    db.execute("UPDATE members SET generation=generation+1 WHERE owner=?", (owner,))
    for (kind, target), rights in grants.items():
        put(db, owner, kind, target, rights)
    for r in db.execute(
        JOIN + "WHERE h.owner=? AND h.audience='hub' AND h.revoked IS NULL", (owner,)
    ).fetchall():
        hid = r["id"]
        old = a.policy(db, hid) or a.legacy(db, r)
        # Preserve existing approval licenses when the same service operation
        # remains authorized. Dropping a grant invalidates those licenses.
        db.execute(
            """DELETE FROM grants WHERE host=? AND NOT EXISTS
            (SELECT 1 FROM account_grants a WHERE a.owner=?
             AND a.kind=grants.kind AND a.target=grants.target)""",
            (hid, owner),
        )
        bind(db, owner, hid, old["ceiling"])
    _cancel_lost(db, owner)
    a.log(db, owner, "account:unified", owner)


def _cancel_lost(db, owner):
    """A regrant must never revive a pending action that lost its permission."""
    db.execute(
        """UPDATE requests SET state='cancelled',payload=NULL
                  WHERE owner=? AND state='pending' AND NOT EXISTS (
                    SELECT 1 FROM account_grants a, json_each(a.rights) r
                    WHERE a.owner=requests.owner AND a.kind='service' AND a.target=requests.service
                    AND r.value=requests.action)""",
        (owner,),
    )
    for row in db.execute(
        """SELECT id,target,collection FROM confirmations
        WHERE owner=? AND status='pending'""",
        (owner,),
    ).fetchall():
        specific = (
            row["target"]
            and db.execute(
                "SELECT rights FROM account_grants WHERE owner=? AND kind='memory' AND target=?",
                (owner, row["target"]),
            ).fetchone()
        )
        allowed = (
            set(json.loads(specific[0]))
            if specific
            else current(db, owner, "collection", row["collection"])
        )
        if "update" not in allowed or (row["target"] and "read" not in allowed):
            db.execute(
                "UPDATE confirmations SET status='cancelled',payload=NULL WHERE id=?",
                (row["id"],),
            )


def requested_tools(db, owner, cfg):
    """Status only. A missing provider or a disabled service never prompts a reconnect."""
    from .services import WRITE

    requested = {"project.list"}
    if cfg["may_create"]:
        requested.add("project.create")
    for (kind, target), rights in rules(db, owner).items():
        if kind in {"collection", "memory"}:
            if "read" in rights:
                requested.add("recall_memory")
            if "update" in rights:
                requested.add("save_memory")
        elif kind == "project":
            requested.update(
                "project.append" if right == "append" else right for right in rights
            )
        elif kind == "service" and rights:
            row = db.execute(
                "SELECT provider FROM services WHERE id=? AND owner=? AND status='active'",
                (target, owner),
            ).fetchone()
            if row:
                requested.add("search_services")
                writes = set(WRITE.get(row["provider"], ()))
                if rights & writes:
                    requested.update(("request_service_write", "service_task"))
                if rights - writes:
                    requested.add("execute_read_tool")
    return requested


def summary(db, owner):
    counts = {k: 0 for k in ("project", "collection", "memory", "service")}
    for (kind, _), rights in rules(db, owner).items():
        if rights:
            counts[kind] += 1
    return f"项目 {counts['project']} 个 · 记忆集合 {counts['collection']} 个、单独开放 {counts['memory']} 条 · 服务 {counts['service']} 项"
