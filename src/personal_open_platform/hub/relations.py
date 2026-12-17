"""Owner-managed names, active records, sharing snapshots and reversible changes."""

import json
import re
import unicodedata

from .store import clean, digest, encode, now, permissions, require, uid

SECRET = re.compile(
    r"密码|密钥|私钥|口令|验证码|password|passphrase|api[ _-]?key|bearer\s|secret|token\s*[:=]|github_pat_|gh[pousr]_|sk-[a-zA-Z0-9_-]{10,}|pop_host_|BEGIN .*PRIVATE KEY",
    re.IGNORECASE,
)
SENSITIVE = re.compile(
    r"住址|地址|病历|健康|身份证|护照|卡号|手机号|电话|邮箱|政治|宗教|银行卡|address|diagnos|passport|medical|@|\d{7,}",
    re.IGNORECASE,
)

SCHEMA = """
CREATE TABLE IF NOT EXISTS memory_epoch(id INTEGER PRIMARY KEY CHECK(id=1), rev TEXT NOT NULL);
INSERT OR IGNORE INTO memory_epoch(id,rev) VALUES(1,hex(randomblob(16)));
CREATE TABLE IF NOT EXISTS memory_details(
 memory TEXT PRIMARY KEY REFERENCES memories ON DELETE CASCADE,
 revision INTEGER NOT NULL, scene TEXT NOT NULL, base TEXT NOT NULL, expires INTEGER);
CREATE TABLE IF NOT EXISTS memory_names(
 memory TEXT REFERENCES memories ON DELETE CASCADE, owner TEXT NOT NULL, collection TEXT NOT NULL,
 scene TEXT NOT NULL, subject TEXT NOT NULL, alias TEXT,
 UNIQUE(owner,collection,scene,subject));
CREATE INDEX IF NOT EXISTS memory_aliases ON memory_names(memory);
CREATE TABLE IF NOT EXISTS memory_stops(
 memory TEXT PRIMARY KEY REFERENCES memories ON DELETE CASCADE, reason TEXT NOT NULL,
 target TEXT REFERENCES memories ON DELETE SET NULL, subject TEXT NOT NULL, revision INTEGER NOT NULL,
 caps TEXT NOT NULL, moved TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS memory_changes(
 id TEXT PRIMARY KEY, owner TEXT NOT NULL, label TEXT NOT NULL, created INTEGER NOT NULL,
 original TEXT NOT NULL, result TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS memory_change_refs(
 change_id TEXT REFERENCES memory_changes ON DELETE CASCADE,
 memory TEXT REFERENCES memories ON DELETE CASCADE, PRIMARY KEY(memory,change_id));
CREATE TABLE IF NOT EXISTS memory_grant_revisions(
 host TEXT NOT NULL, kind TEXT NOT NULL, target TEXT NOT NULL, rev TEXT NOT NULL,
 PRIMARY KEY(host,kind,target));
""" + "".join(
    f"""
    CREATE TRIGGER IF NOT EXISTS memory_grant_{event} AFTER {event} ON grants
     WHEN {r}.kind IN ('memory','collection') BEGIN
     INSERT OR REPLACE INTO memory_grant_revisions(host,kind,target,rev)
     VALUES({r}.host,{r}.kind,{r}.target,hex(randomblob(16))); END;
    """
    for event, r in (("INSERT", "NEW"), ("UPDATE", "NEW"), ("DELETE", "OLD"))
)


def epoch(db):
    return db.execute("SELECT rev FROM memory_epoch").fetchone()[0]


def invalidate_snapshot(db):
    if db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='memory_epoch'"
    ).fetchone():
        db.execute("UPDATE memory_epoch SET rev=hex(randomblob(16))")


def check_integrity(db):
    require(
        not db.execute("""SELECT 1 FROM memories m LEFT JOIN memory_stops s ON m.id=s.memory
                         WHERE (m.subject IS NULL) != (s.memory IS NOT NULL) OR m.subject='' LIMIT 1""").fetchone(),
        "invalid_memory_state",
        503,
    )


def normal(value):
    return " ".join(unicodedata.normalize("NFKC", value).casefold().split())


def owned(db, owner, mid):
    row = db.execute(
        "SELECT * FROM memories WHERE owner=? AND id=?", (owner, mid)
    ).fetchone()
    require(row)
    return row


def effective(db, row):
    if not row or not row["subject"]:
        return False
    exp = db.execute(
        "SELECT expires FROM memory_details WHERE memory=?", (row["id"],)
    ).fetchone()
    return not exp or exp[0] is None or exp[0] > now()


def rights(db, host, row):
    if host.owner != row["owner"] or not effective(db, row):
        return set()
    exact = db.execute(
        "SELECT rights FROM grants WHERE host=? AND kind='memory' AND target=?",
        (host.id, row["id"]),
    ).fetchone()
    if exact:
        return permissions(db, host, "memory", row["id"])
    from . import account_policy

    if (
        account_policy.settings(db, host.owner)
        and db.execute(
            "SELECT 1 FROM account_grants WHERE owner=? AND kind='memory' AND target=?",
            (host.owner, row["id"]),
        ).fetchone()
    ):
        return set()
    return (
        set()
        if row["sensitive"]
        else permissions(db, host, "collection", row["collection"])
    )


def sharing(db, owner, collection, mid=None):
    """Per-connection grant basis; renewal alone does not change the revision."""
    sensitive = bool(mid and owned(db, owner, mid)["sensitive"])
    result = {}
    for row in db.execute(
        """SELECT h.id,h.name, g.rights inherited, x.rights exact,
           c.rev collection_rev, m.rev memory_rev FROM hosts h
           LEFT JOIN grants g ON g.host=h.id AND g.kind='collection' AND g.target=?
           LEFT JOIN grants x ON x.host=h.id AND x.kind='memory' AND x.target=?
           LEFT JOIN memory_grant_revisions c ON c.host=h.id AND c.kind='collection' AND c.target=?
           LEFT JOIN memory_grant_revisions m ON m.host=h.id AND m.kind='memory' AND m.target=?
           WHERE h.owner=? AND h.audience='hub' AND h.expires>? AND h.revoked IS NULL""",
        (collection, mid, collection, mid, owner, now()),
    ):
        exact = row["exact"] is not None
        raw = row["exact"] if exact else None if sensitive else row["inherited"]
        result[row["id"]] = {
            "name": row["name"],
            "rights": sorted(json.loads(raw or "[]")),
            "exact": exact,
            "rev": digest(
                encode(
                    [
                        row["memory_rev"],
                        None if exact or sensitive else row["collection_rev"],
                    ]
                )
            ),
        }
    return result


def details(db, mid):
    r = db.execute(
        """SELECT coalesce(d.revision,0) revision, coalesce(d.scene,'') scene,
           coalesce(d.base,m.topic) base,d.expires
           FROM memories m LEFT JOIN memory_details d ON m.id=d.memory WHERE m.id=?""",
        (mid,),
    ).fetchone()
    require(r)
    aliases = [
        x[0]
        for x in db.execute(
            "SELECT alias FROM memory_names WHERE memory=? AND alias IS NOT NULL ORDER BY rowid",
            (mid,),
        )
    ]
    return {**dict(r), "aliases": aliases}


def occupying(db, owner, collection, topic, scene=""):
    """All reserved names, including expired records, to protect the unique index."""
    return db.execute(
        """SELECT m.* FROM memories m WHERE owner=? AND collection=?
           AND subject IS NOT NULL AND
           ((?='' AND subject=?) OR id IN
            (SELECT memory FROM memory_names WHERE owner=? AND collection=? AND scene=? AND subject=?))""",
        (
            owner,
            collection,
            normal(scene),
            normal(topic),
            owner,
            collection,
            normal(scene),
            normal(topic),
        ),
    ).fetchone()


def find(db, owner, collection, topic, *, scene=""):
    row = occupying(db, owner, collection, topic, scene)
    if not row and scene:
        # A confirmed alternate name of the base can also identify its exception.
        base = occupying(db, owner, collection, topic)
        if base and effective(db, base):
            row = occupying(db, owner, collection, base["topic"], scene)
    return row if effective(db, row) else None


def clear_proposals(db, owner, collection, subjects):
    """A resolved alternate name cannot be revived by later deletion or unbinding."""
    db.executemany(
        """DELETE FROM memory_candidates WHERE reason='similar' AND subject=?
           AND memory IN (SELECT id FROM memories WHERE owner=? AND collection=?)""",
        [(subject, owner, collection) for subject in subjects],
    )


def set_details(
    db, owner, mid, *, aliases, scene="", base="", expires=None, force=False
):
    row = owned(db, owner, mid)
    require(row["subject"], "version_conflict", 409)
    require(isinstance(aliases, list) and len(aliases) <= 64, "invalid_aliases", 400)
    require(
        expires is None or (type(expires) is int and 0 < expires < 253402300800),
        "invalid_time",
        400,
    )
    scene = clean(scene) if scene else ""
    base = clean(base) if base else row["topic"]
    require(scene or normal(base) == row["subject"], "invalid_scene", 400)
    names = {}
    for alias in aliases:
        alias = clean(alias)
        key = normal(alias)
        require(key != row["subject"] and key not in names, "invalid_aliases", 400)
        names[key] = alias
    if scene:
        require(normal(base) not in names, "invalid_aliases", 400)
        names[normal(base)] = None
    raw = normal(" ".join([scene, base, *names]))
    require(not SECRET.search(raw), "secret_rejected", 400)
    require(
        row["sensitive"] or not SENSITIVE.search(raw),
        "owner_confirmation_required",
        409,
    )
    for subject in names:
        clash = occupying(db, owner, row["collection"], subject, scene)
        require(not clash or clash["id"] == mid, "name_conflict", 409)
    current = details(db, mid)
    revised = {"aliases": aliases, "scene": scene, "base": base, "expires": expires}
    if not force and all(current[k] == v for k, v in revised.items()):
        return current
    if not scene:
        clear_proposals(db, owner, row["collection"], names)
    db.execute("DELETE FROM memory_names WHERE memory=?", (mid,))
    db.executemany(
        "INSERT INTO memory_names(memory,owner,collection,scene,subject,alias) VALUES(?,?,?,?,?,?)",
        [
            (mid, owner, row["collection"], normal(scene), key, val)
            for key, val in names.items()
        ],
    )
    db.execute(
        """INSERT OR REPLACE INTO memory_details(memory,revision,scene,base,expires) VALUES(?,?,?,?,?)""",
        (mid, current["revision"] + 1, scene, base, expires),
    )
    return details(db, mid)


def start_change(db, owner, ids):
    """References only. Bodies live in versioned history and disappear on deletion."""
    state = {}
    for mid in sorted(set(ids)):
        row = owned(db, owner, mid)
        state[mid] = {
            "version": row["version"],
            "subject": row["subject"],
            "details": details(db, mid),
            "active": effective(db, row),
            "sharing": sharing(db, owner, row["collection"], mid),
        }
    return state


def finish_change(db, owner, snapshot, ids, label):
    current = start_change(db, owner, set(snapshot) | set(ids))
    change = uid()
    db.execute(
        "INSERT INTO memory_changes(id,owner,label,created,original,result) VALUES(?,?,?,?,?,?)",
        (change, owner, clean(label, 500), now(), encode(snapshot), encode(current)),
    )
    db.executemany(
        "INSERT INTO memory_change_refs(change_id,memory) VALUES(?,?)",
        [(change, mid) for mid in current],
    )
    return change


def configure(
    hub, owner, mid, version, revision, *, aliases, scene="", base="", expires=None
):
    with hub.db(True) as db:
        snapshot = start_change(db, owner, [mid])
        entry = snapshot[mid]
        require(
            entry["active"]
            and entry["version"] == version
            and entry["details"]["revision"] == revision,
            "version_conflict",
            409,
        )
        updated = set_details(
            db, owner, mid, aliases=aliases, scene=scene, base=base, expires=expires
        )
        if updated == entry["details"]:
            return {"status": "unchanged"}
        return {
            "status": "saved",
            "change": finish_change(db, owner, snapshot, [mid], "修改别名或场景"),
        }


def stop(db, row, reason, state, target=None, moved=()):
    mid = row["id"]
    db.execute(
        """INSERT INTO memory_stops(memory,reason,target,subject,revision,caps,moved)
           VALUES(?,?,?,?,?,?,?)""",
        (
            mid,
            reason,
            target,
            row["subject"],
            state["details"]["revision"],
            encode(state["sharing"]),
            encode([normal(name) for name in moved]),
        ),
    )
    db.execute("DELETE FROM memory_names WHERE memory=?", (mid,))
    db.execute("DELETE FROM memory_candidates WHERE memory=?", (mid,))
    db.execute("UPDATE memories SET subject=NULL WHERE id=?", (mid,))


def merge_revision(db, owner, mid, other):
    return digest(
        encode([epoch(db), mid, other, start_change(db, owner, [mid, other])])
    )


def merge_preview(db, owner, mid, other):
    first, second = owned(db, owner, mid), owned(db, owner, other)
    snapshot = start_change(db, owner, [mid, other])
    a, b = snapshot[mid], snapshot[other]
    require(
        mid != other
        and a["active"]
        and b["active"]
        and first["collection"] == second["collection"]
        and normal(a["details"]["scene"]) == normal(b["details"]["scene"])
        and a["details"]["expires"] == b["details"]["expires"],
        "incompatible_memories",
        409,
    )
    require(
        not first["sensitive"]
        and not second["sensitive"]
        and all(
            (g["rights"], g["exact"])
            == (b["sharing"][k]["rights"], b["sharing"][k]["exact"])
            for k, g in a["sharing"].items()
        ),
        "incompatible_sharing",
        409,
    )
    return {
        "mid": mid,
        "other": other,
        "revision": merge_revision(db, owner, mid, other),
        "first": dict(first),
        "second": dict(second),
        "sharing": a["sharing"],
        "aliases": a["details"]["aliases"],
        "retired": b["details"]["aliases"],
    }


def merge(hub, owner, mid, other, revision, *, keep_alias=True):
    with hub.db(True) as db:
        preview = merge_preview(db, owner, mid, other)
        require(revision == preview["revision"], "stale_preview", 409)
        snapshot = start_change(db, owner, [mid, other])
        moved = [preview["second"]["topic"], *preview["retired"]] if keep_alias else []
        stop(db, preview["second"], "merged", snapshot[other], mid, moved)
        if moved:
            rel = dict(snapshot[mid]["details"])
            rel.pop("revision")
            rel["aliases"] = [*rel["aliases"], *moved]
            set_details(db, owner, mid, **rel)
        return {
            "status": "merged",
            "id": mid,
            "change": finish_change(db, owner, snapshot, [mid, other], "合并两条记忆"),
        }


def _limited(before, current):
    """A lost grant chain cannot be established from matching permissions alone."""
    return {
        key: {
            **val,
            "rights": sorted(set(val["rights"]) & set(before[key]["rights"]))
            if key in before
            and before[key]["rev"] == val["rev"]
            and before[key]["exact"] == val["exact"]
            else [],
        }
        for key, val in current.items()
    }


def restrict(db, mid, permitted, current):
    from . import account_policy

    owner = db.execute("SELECT owner FROM memories WHERE id=?", (mid,)).fetchone()[0]
    if account_policy.settings(db, owner):
        # An undo cannot re-share to a new or reconnected audience.
        if not permitted or any(
            e["rights"] != current[k]["rights"]
            or (e["exact"] and not current[k]["exact"])
            for k, e in permitted.items()
        ):
            rights = (
                set.intersection(*(set(x["rights"]) for x in permitted.values()))
                if permitted
                else set()
            )
            account_policy.put(db, owner, "memory", mid, rights)
        return
    for host, entry in permitted.items():
        if current[host]["rights"] != entry["rights"] or (
            entry["exact"] and not current[host]["exact"]
        ):
            db.execute(
                "INSERT OR REPLACE INTO grants(host,kind,target,rights) VALUES(?,'memory',?,?)",
                (host, mid, encode(entry["rights"])),
            )


def undo_preview(db, owner, change):
    event = db.execute(
        "SELECT * FROM memory_changes WHERE owner=? AND id=?", (owner, change)
    ).fetchone()
    require(event, "stale_preview", 409)
    old, expected = json.loads(event["original"]), json.loads(event["result"])
    current = start_change(db, owner, expected)
    entries = []
    reason = ""
    for mid, item in current.items():
        row = owned(db, owner, mid)
        prior = old.get(mid)
        if any(
            item[k] != expected[mid][k]
            for k in ("subject", "details", "active", "version")
        ):
            reason = "提交后已有更正、失效或关系变更"
        restored = None
        allowed = item["sharing"]
        if prior:
            if not item["subject"]:
                allowed = _limited(prior["sharing"], item["sharing"])
            rec = db.execute(
                "SELECT value,source FROM history WHERE memory=? AND version=?",
                (mid, prior["version"]),
            ).fetchone()
            rel = prior["details"]
            restored = {**dict(rec), **rel}
            if rel["expires"] is not None and rel["expires"] <= now():
                reason = "原有场景已到期"
            names = [
                (prior["subject"], ""),
                *((alias, rel["scene"]) for alias in rel["aliases"]),
            ]
            if rel["scene"]:
                names.append((rel["base"], rel["scene"]))
            for subject, scene in names:
                conflict = occupying(db, owner, row["collection"], subject, scene)
                if conflict and conflict["id"] not in expected:
                    reason = "原主题、别名或场景已被占用"
        entries.append(
            {
                "id": mid,
                "topic": row["topic"],
                "value": row["value"],
                "restored": restored,
                "sharing": allowed,
            }
        )
    return {
        "id": change,
        "label": event["label"],
        "created": event["created"],
        "entries": entries,
        "revision": digest(encode([epoch(db), change, current, reason])),
        "available": not reason,
        "reason": reason,
    }


def undo(hub, owner, change, revision):
    from . import consolidation, memory

    with hub.db(True) as db:
        preview = undo_preview(db, owner, change)
        require(
            preview["available"] and revision == preview["revision"],
            "stale_preview",
            409,
        )
        event = db.execute(
            "SELECT original,result FROM memory_changes WHERE id=?", (change,)
        ).fetchone()
        original, result = map(json.loads, event)
        # Release every affected name first, allowing the retired topic to be restored.
        for mid in result:
            if mid not in original:
                row = owned(db, owner, mid)
                stop(db, row, "undone", start_change(db, owner, [mid])[mid])
            elif original[mid]["details"] != result[mid]["details"]:
                db.execute("DELETE FROM memory_names WHERE memory=?", (mid,))
        for entry in preview["entries"]:
            mid = entry["id"]
            if mid not in original:
                continue
            prior = original[mid]
            row = owned(db, owner, mid)
            restored = entry["restored"]
            if not row["subject"]:
                restrict(
                    db,
                    mid,
                    entry["sharing"],
                    sharing(db, owner, row["collection"], mid),
                )
                db.execute("DELETE FROM memory_stops WHERE memory=?", (mid,))
                db.execute(
                    "UPDATE memories SET subject=? WHERE id=?", (prior["subject"], mid)
                )
                row = owned(db, owner, mid)
            if prior["version"] != row["version"] or not result[mid]["subject"]:
                memory.persist(
                    db,
                    owner,
                    row["collection"],
                    row["topic"],
                    restored["value"],
                    row["sensitive"],
                    "owner",
                    row,
                )
            rel = dict(prior["details"])
            rel.pop("revision")
            # stop() removes the scene index even when there were no aliases
            # and the stored details otherwise compare equal.
            if prior["details"] != result[mid]["details"] or (
                not result[mid]["subject"] and rel["scene"]
            ):
                set_details(db, owner, mid, force=True, **rel)
        consolidation.undo(db, owner, change)
        db.execute("DELETE FROM memory_changes WHERE id=?", (change,))
        return {"status": "undone"}


def _purge_transferred_names(db, owner, mid):
    """Remove only names transferred by this merge, even after a later merge."""
    stop = db.execute(
        "SELECT target,moved FROM memory_stops WHERE memory=?", (mid,)
    ).fetchone()
    removed = set(json.loads(stop["moved"])) if stop else set()
    while stop and stop["target"] and removed:
        target = stop["target"]
        # Undo snapshots may reference the deleted aliases directly.
        events = db.execute(
            """SELECT c.* FROM memory_changes c JOIN memory_change_refs r
                              ON c.id=r.change_id WHERE c.owner=? AND r.memory=?""",
            (owner, target),
        ).fetchall()
        for event in events:
            if any(
                removed.intersection(map(normal, item["details"]["aliases"]))
                for column in ("original", "result")
                for item in json.loads(event[column]).values()
            ):
                db.execute("DELETE FROM memory_changes WHERE id=?", (event["id"],))
        changed = db.executemany(
            """DELETE FROM memory_names WHERE memory=? AND owner=?
                                  AND subject=? AND alias IS NOT NULL""",
            [(target, owner, name) for name in removed],
        )
        if changed.rowcount:
            db.execute(
                "UPDATE memory_details SET revision=revision+1 WHERE memory=?",
                (target,),
            )
        stop = db.execute(
            "SELECT target,moved FROM memory_stops WHERE memory=?", (target,)
        ).fetchone()
        if stop:
            moved = set(json.loads(stop["moved"]))
            removed &= moved
            db.execute(
                "UPDATE memory_stops SET moved=? WHERE memory=?",
                (encode(sorted(moved - removed)), target),
            )


def purge_relations(db, owner, mid):
    _purge_transferred_names(db, owner, mid)
    db.execute(
        """DELETE FROM memory_changes WHERE owner=? AND id IN
               (SELECT change_id FROM memory_change_refs WHERE memory=?)""",
        (owner, mid),
    )
    db.execute("DELETE FROM grants WHERE kind='memory' AND target=?", (mid,))
    db.execute(
        "DELETE FROM memory_grant_revisions WHERE kind='memory' AND target=?", (mid,)
    )
    db.execute("DELETE FROM memories WHERE owner=? AND id=?", (owner, mid))
