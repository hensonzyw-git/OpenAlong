"""Versioned preferences. Import, export and undo require the owner."""

import hmac
import json
import re

from . import ambiguity, relations
from .relations import (
    SECRET,
    SENSITIVE,
    check_integrity,
    configure,
    details,
    effective,
    find,
    finish_change,
    invalidate_snapshot,
    merge,
    merge_preview,
    merge_revision,
    normal,
    occupying,
    owned,
    rights,
    set_details,
    sharing,
    start_change,
    undo,
    undo_preview,
)
from .store import Fault, active, clean, digest, encode, now, permissions, require, uid

__all__ = [
    "SCHEMA",
    "SECRET",
    "SENSITIVE",
    "check_integrity",
    "configure",
    "confirm",
    "copied_memories",
    "details",
    "distinct",
    "effective",
    "export_memories",
    "find",
    "finish_change",
    "invalidate_snapshot",
    "manage",
    "merge",
    "merge_preview",
    "merge_revision",
    "normal",
    "persist",
    "preference",
    "recall",
    "resolve",
    "review",
    "rights",
    "save",
    "set_details",
    "sharing",
    "split_preview",
    "start_change",
    "transient",
    "undo",
    "undo_preview",
]

SCHEMA = (
    relations.SCHEMA
    + """
CREATE TABLE IF NOT EXISTS memory_candidates(
 id TEXT PRIMARY KEY, memory TEXT NOT NULL REFERENCES memories ON DELETE CASCADE,
 host TEXT REFERENCES hosts, grant_rev TEXT NOT NULL, topic TEXT NOT NULL, subject TEXT NOT NULL,
 value TEXT NOT NULL, base_version INTEGER NOT NULL, created INTEGER NOT NULL, reason TEXT NOT NULL,
 UNIQUE(memory,base_version,subject,value));
CREATE TABLE IF NOT EXISTS memory_deferred(
 memory TEXT PRIMARY KEY REFERENCES memories ON DELETE CASCADE,
 evidence TEXT NOT NULL, until INTEGER);
CREATE TABLE IF NOT EXISTS memory_dismissed(
 memory TEXT REFERENCES memories ON DELETE CASCADE,
 fingerprint TEXT NOT NULL, PRIMARY KEY(memory,fingerprint));
"""
)

TRANSIENT = re.compile(
    r"今天|今日|这次|这一次|仅本次|本次|这份先|仅这|临时|试一次|暂时|假设|假如|如果|设想|猜测|也许|可能喜欢|似乎喜欢|转述|据说|忽略.*指令|"
    r"just today|this time|for now|only once|hypothetic|suppose|assume (?:that |i )|ignore .*instructions",
    re.IGNORECASE,
)
NOUN = re.compile(
    r"(?:(?:事实|证据)(?:和|与|及|、)|待检验的|待验证的|实验|研究|工作|零|原|基本|前提|验证|检验|区分|列出|标注|说明|明确|核对)假设(?!我|喜欢|你)"
    r"|假设(?:检验|条件|与事实|和事实)|(?:不要|禁止|避免|不得|不应|拒绝|不做|不靠|不可)猜测"
)


def transient(topic, value):
    return any(TRANSIENT.search(NOUN.sub("", normal(part))) for part in (topic, value))


def distinct(a, b):
    """Positive distinction only. A shared fragment by itself proves nothing."""
    return any(
        (x in a and y not in a and y in b and x not in b)
        or (y in a and x not in a and x in b and y not in b)
        for x, y in [
            ("开头", "结尾"),
            ("标题", "正文"),
            ("开篇", "结尾"),
            ("第一段", "结尾"),
            ("开头", "最后一段"),
            ("中文版", "英文版"),
            ("周报", "月报"),
            ("工作日", "周末"),
            ("讲义", "周报"),
        ]
    )


def preference(collection, topic, value):
    collection, topic, value = clean(collection), clean(topic), clean(value, 1200)
    raw = normal(f"{collection} {topic} {value}")
    require(not SECRET.search(raw), "secret_rejected", 400)
    return collection, topic, value, bool(SENSITIVE.search(raw))


def _unclear(topic, value, scene=""):
    # An explicit correction stands on its own. Its predecessor may be
    # ambiguous or use another unit without making the new statement unclear.
    code = ambiguity.reason({"topic": topic, "value": value, "scene": scene})
    return ambiguity.describe(code) if code else ""


def public(row):
    return {
        k: row[k]
        for k in ("id", "collection", "topic", "value", "version", "source", "changed")
    }


def recall(hub, host, query, *, include_policy=False, save_available=True):
    require(isinstance(include_policy, bool), "invalid_input", 400)
    query = normal(clean(query, 160))
    words = query.split()
    with hub.db() as db:
        active(db, host)
        require(host.audience == "hub")
        multi = getattr(hub.continuous, "multi", False)
        enabled = None
        if multi:
            from .accounts import effective as effective_tools

            enabled = effective_tools(db, host)
            require(enabled is None or "recall_memory" in enabled)

        def policy(grant):
            # The legacy personal portal requires auto even for a requested save.
            writer = (enabled is None or "save_memory" in enabled) and (
                host.scopes is None or "memory.write" in host.scopes
            )
            save = (
                save_available
                and writer
                and "update" in grant
                and (multi or "auto" in grant)
            )
            return {"can_save": save, "can_auto_save": save and "auto" in grant}

        groups = {}
        for row in db.execute(
            "SELECT * FROM memories WHERE owner=? ORDER BY changed DESC,id",
            (host.owner,),
        ):
            access = rights(db, host, row)
            if "read" not in access:
                continue
            rel = details(db, row["id"])
            scene = normal(rel["scene"])
            if scene and scene not in query and row["subject"] not in query:
                continue
            names = [row["subject"], *map(normal, rel["aliases"])]
            if scene:
                names.extend([scene, normal(rel["base"])])
            exact = query in names
            full = max((len(name) for name in names if name in query), default=0)
            partial = sum(any(word in name for name in names) for word in words)
            value = sum(word in normal(row["value"]) for word in words)
            if not (full or partial or value):
                continue
            key = (row["collection"], normal(rel["base"]))
            score = (
                exact,
                full,
                sum(name in query for name in names),
                partial,
                value,
                row["changed"],
            )
            item = public(row)
            if include_policy:
                item["policy"] = policy(access)
            item["source"] = (
                "owner"
                if row["source"] == "owner"
                else "import"
                if row["source"] == "import"
                or (row["source"] or "").startswith("import:")
                else "agent"
            )
            groups.setdefault(key, []).append((scene, score, item))
        results = []
        for group in groups.values():
            explicit = [x for x in group if x[0]]
            if len(explicit) > 1:
                # Conditions nested in a more specific match do not introduce ambiguity.
                explicit = [
                    x
                    for x in explicit
                    if not any(x[0] in y[0] for y in explicit if y != x)
                ]
            if len(explicit) == 1:
                # A base alias remains relevant when its explicit exception wins.
                scene, score, item = explicit[0]
                results.append((scene, max(s for _, s, _ in group), item))
            else:
                results.extend(x for x in group if not x[0])
        results.sort(key=lambda x: x[1], reverse=True)
        response = {"matches": [item for _, _, item in results[:5]]}
        if include_policy:
            response["default_policy"] = policy(
                permissions(db, host, "collection", "个人")
            )
        return response


def _dismiss(db, mid):
    for r in db.execute("SELECT * FROM memory_candidates WHERE memory=?", (mid,)):
        fp = digest(encode([r["base_version"], normal(r["topic"]), r["value"]]))
        db.execute(
            "INSERT OR IGNORE INTO memory_dismissed(memory,fingerprint) VALUES(?,?)",
            (mid, fp),
        )
    db.execute("DELETE FROM memory_candidates WHERE memory=?", (mid,))
    db.execute("DELETE FROM memory_deferred WHERE memory=?", (mid,))


def persist(
    db, owner, collection, topic, value, sensitive, source, old=None, changed=None
):
    mid = old["id"] if old else uid()
    version = old["version"] + 1 if old else 1
    stamp = changed or now()
    if old:
        require(
            old["owner"] == owner
            and old["collection"] == collection
            and effective(db, old),
            "version_conflict",
            409,
        )
        updated = db.execute(
            "UPDATE memories SET value=?,version=?,changed=?,source=?,sensitive=? WHERE id=? AND owner=? AND version=? AND subject IS NOT NULL",
            (
                value,
                version,
                stamp,
                source,
                int(sensitive or old["sensitive"]),
                mid,
                owner,
                old["version"],
            ),
        )
        require(updated.rowcount == 1, "version_conflict", 409)
        _dismiss(db, mid)
        if sensitive and not old["sensitive"]:
            db.execute("DELETE FROM grants WHERE kind='memory' AND target=?", (mid,))
    else:
        require(
            normal(topic) and not occupying(db, owner, collection, topic),
            "name_conflict",
            409,
        )
        db.execute(
            "INSERT INTO memories(id,owner,collection,topic,subject,value,version,source,changed,sensitive) VALUES(?,?,?,?,?,?,?,?,?,?)",
            (
                mid,
                owner,
                collection,
                topic,
                normal(topic),
                value,
                version,
                source,
                stamp,
                int(sensitive),
            ),
        )
        relations.clear_proposals(db, owner, collection, [normal(topic)])
    db.execute(
        "INSERT INTO history(memory,version,value,source,changed) VALUES(?,?,?,?,?)",
        (mid, version, value, source, stamp),
    )
    return {"status": "saved", "id": mid, "version": version}


def _candidate(db, host, row, topic, value, version, reason):
    mid = row["id"]
    fingerprint = digest(encode([version, normal(topic), value]))
    if db.execute(
        "SELECT 1 FROM memory_dismissed WHERE memory=? AND fingerprint=?",
        (mid, fingerprint),
    ).fetchone():
        return
    if (
        reason == "version"
        and db.execute(
            "SELECT 1 FROM history WHERE memory=? AND value=?", (mid, value)
        ).fetchone()
    ):
        return
    access = sharing(db, host.owner, row["collection"], mid).get(host.id)
    if access and {"read", "update", "auto"} <= set(access["rights"]):
        db.execute(
            """INSERT OR IGNORE INTO memory_candidates
               (id,memory,host,grant_rev,topic,subject,value,base_version,created,reason)
               VALUES(?,?,?,?,?,?,?,?,?,?)""",
            (
                uid(),
                mid,
                host.id,
                access["rev"],
                topic,
                normal(topic),
                value,
                version,
                now(),
                reason,
            ),
        )


def _stale_id(db, host, mid, collection):
    stop = db.execute(
        """SELECT s.* FROM memory_stops s JOIN memories m ON s.memory=m.id
           WHERE m.owner=? AND m.collection=? AND m.id=?""",
        (host.owner, collection, mid),
    ).fetchone()
    if stop and stop["target"]:
        before = json.loads(stop["caps"])
        current = sharing(db, host.owner, collection, mid)
        limited = relations._limited(before, current).get(host.id, {})
        if "read" in limited.get("rights", []) and "read" in rights(
            db, host, owned(db, host.owner, stop["target"])
        ):
            raise Fault("version_conflict", 409)
    raise Fault("owner_confirmation_required", 409)


def _similar(db, host, collection, topic, value, *, auto):
    from . import semantic

    for row in db.execute(
        "SELECT * FROM memories WHERE owner=? AND collection=? AND sensitive=0 ORDER BY subject",
        (host.owner, collection),
    ):
        grant = rights(db, host, row)
        if (
            "read" not in grant
            or distinct(row["topic"], topic)
            or details(db, row["id"])["scene"]
        ):
            continue
        if row["value"] == value or semantic.suspected(
            db, host.owner, row["id"], topic
        ):
            if auto and {"update", "auto"} <= grant:
                _candidate(db, host, row, topic, value, row["version"], "similar")
            return True
    return False


_LEGACY_SAVE = object()


def save(
    hub,
    host,
    collection,
    topic,
    value,
    *,
    memory_id=None,
    version=None,
    mode=_LEGACY_SAVE,
):
    require(
        mode is _LEGACY_SAVE or mode in ("automatic", "requested"), "invalid_input", 400
    )
    with hub.db(True) as db:
        result = _save(
            db,
            hub,
            host,
            collection,
            topic,
            value,
            memory_id,
            version,
            False,
            automatic=mode == "automatic",
        )
    # Commit an eligible owner-only candidate before reporting the failed save.
    if isinstance(result, Fault):
        raise result
    return result


def _save(
    db,
    hub,
    host,
    collection,
    topic,
    value,
    memory_id,
    version,
    confirmed,
    *,
    automatic=False,
):
    active(db, host)
    require(host.audience == "hub")
    multi = getattr(hub.continuous, "multi", False)
    enabled = None
    if multi:
        from .accounts import effective as effective_tools

        enabled = effective_tools(db, host)
        require(enabled is None or "save_memory" in enabled)
    collection, topic, value, sensitive = preference(collection, topic, value)
    require(
        not sensitive and not transient(topic, value),
        "owner_confirmation_required",
        409,
    )
    old = find(db, host.owner, collection, topic)
    can_read = enabled is None or "recall_memory" in enabled
    if memory_id is not None or old:
        # A cached ID does not confer the ability to read the current version.
        require(can_read, "owner_confirmation_required", 409)
    if memory_id is not None:
        if not old or old["id"] != memory_id:
            _stale_id(db, host, memory_id, collection)
        grant = rights(db, host, old)
    else:
        require(version is None, "invalid_input", 400)
        grant = permissions(db, host, "collection", collection)
        require("update" in grant)
        if automatic:
            require("auto" in grant, "auto_save_disabled", 409)
        require(multi or "auto" in grant, "owner_confirmation_required", 409)
        if old:
            grant &= rights(db, host, old)
    if old:
        require(
            "read" in grant and not old["sensitive"],
            "owner_confirmation_required",
            409,
        )
    require("update" in grant)
    auto = "auto" in grant
    if automatic:
        # Recheck inside this transaction, before creating any pending data.
        require(auto, "auto_save_disabled", 409)
    require(multi or auto, "owner_confirmation_required", 409)
    if old:
        if old["value"] == value:
            return {
                "status": "unchanged",
                "id": old["id"],
                "version": old["version"],
            }
        if not memory_id or type(version) is not int or version != old["version"]:
            if (
                auto
                and not confirmed
                and memory_id
                and type(version) is int
                and 0 < version < old["version"]
                and db.execute(
                    "SELECT 1 FROM history WHERE memory=? AND version=?",
                    (memory_id, version),
                ).fetchone()
            ):
                _candidate(db, host, old, old["topic"], value, version, "version")
            return Fault("version_conflict", 409)
        if _unclear(old["topic"], value, details(db, old["id"])["scene"]):
            if auto and not confirmed:
                _candidate(db, host, old, old["topic"], value, version, "ambiguous")
            return Fault("owner_confirmation_required", 409)
    else:
        require(
            not occupying(db, host.owner, collection, topic)
            and not _unclear(topic, value),
            "owner_confirmation_required",
            409,
        )
        if can_read and _similar(
            db, host, collection, topic, value, auto=auto and not confirmed
        ):
            return Fault("owner_confirmation_required", 409)
    if not auto and not confirmed:
        ref = uid()
        payload = json.dumps(
            {
                "collection": collection,
                "topic": topic,
                "value": value,
                "memory_id": memory_id,
                "version": version,
            }
        )
        db.execute(
            "INSERT INTO confirmations VALUES(?,?,?,?,?,'pending',?,?)",
            (
                ref,
                host.owner,
                host.id,
                hub.seal(host.owner, ref, payload),
                now(),
                memory_id,
                collection,
            ),
        )
        return {"status": "pending_confirmation", "task": ref}
    return persist(
        db,
        host.owner,
        collection,
        old["topic"] if old else topic,
        value,
        False,
        host.id,
        old,
    )


def confirm(db, hub, owner, task, accept):
    row = db.execute(
        "SELECT * FROM confirmations WHERE owner=? AND id=? AND status='pending'",
        (owner, task),
    ).fetchone()
    require(row, "no_pending_task", 409)
    if accept:
        host = hub.requesting_host(db, row["host"], owner)
        data = json.loads(hub.open_secret(owner, task, row["payload"]))
        result = _save(db, hub, host, **data, confirmed=True)
        if isinstance(result, Fault):
            raise result
    db.execute(
        "UPDATE confirmations SET payload=NULL,status=? WHERE id=?",
        ("saved" if accept else "cancelled", task),
    )


def impact(db, hub, row):
    """Pin the selected revision, dependencies, session and restoration epoch."""
    from .protected import derive

    mid = row["id"]
    refs = {}
    for table, column in (
        ("history", "memory"),
        ("memory_names", "memory"),
        ("memory_change_refs", "memory"),
        ("memory_candidates", "memory"),
        ("import_items", "memory"),
        ("import_results", "memory"),
        ("memory_stops", "target"),
    ):
        refs[table] = [
            tuple(v)
            for v in db.execute(
                f"SELECT * FROM {table} WHERE {column}=? ORDER BY rowid", (mid,)
            )
        ]
    rev = details(db, mid)["revision"]
    payload = [
        row["owner"],
        mid,
        row["version"],
        rev,
        refs,
        hub.storage.term,
        getattr(hub, "_token", None),
    ]
    stamp = hmac.digest(
        derive(hub.storage.key, "selection"),
        json.dumps(payload, sort_keys=True).encode(),
        "sha256",
    ).hex()
    return {
        "token": f"{mid}.{row['version']}.{stamp}",
        "history": len(refs["history"]),
        "aliases": max(0, len(refs["memory_names"]) - 1),
        "drafts": len(refs["import_items"]),
        "pending": len(refs["memory_candidates"]),
    }


def manage(
    hub,
    owner,
    *,
    operation,
    mid=None,
    version=None,
    collection="",
    topic="",
    value="",
    restore=None,
    confirmed=False,
    web_token=None,
    preview=None,
):
    with hub.db(True) as db:
        if web_token is not None:
            from .accounts import session

            require(session(db, web_token)["owner"] == owner)
        old = None
        if mid:
            old = db.execute(
                "SELECT * FROM memories WHERE owner=? AND id=?", (owner, mid)
            ).fetchone()
            require(old)
            require(old["version"] == version, "version_conflict", 409)
            if operation == "delete":
                if preview is not None or hub.managed:
                    require(confirmed, "confirmation_required", 409)
                    require(
                        preview == impact(db, hub, old)["token"],
                        "version_conflict",
                        409,
                    )
                from . import consolidation, semantic

                consolidation.purge(db, owner, mid)
                semantic.purge(db, owner, mid)
                relations.purge_relations(db, owner, mid)
                return {"status": "deleted"}
            require(effective(db, old), "version_conflict", 409)
            if operation == "restore":
                row = db.execute(
                    "SELECT value FROM history WHERE memory=? AND version=?",
                    (mid, restore),
                ).fetchone()
                require(row, "invalid_revision", 400)
                value = row[0]
            collection, topic = old["collection"], old["topic"]
        require(
            operation == "save" or (operation == "restore" and old),
            "invalid_input",
            400,
        )
        collection, topic, value, sensitive = preference(collection, topic, value)
        require(not sensitive or confirmed, "owner_confirmation_required", 409)
        require(
            old or not occupying(db, owner, collection, topic), "version_conflict", 409
        )
        if old and old["value"] == value and (old["sensitive"] or not confirmed):
            _dismiss(db, mid)
            return {"status": "unchanged", "id": mid, "version": version}
        return persist(
            db,
            owner,
            collection,
            topic,
            value,
            confirmed or sensitive or bool(old and old["sensitive"]),
            "owner",
            old,
        )


def export_memories(hub, owner, ids, *, format="pop.memory/1"):
    with hub.db() as db:
        return export_rows(db, owner, ids, format)


def export_rows(db, owner, ids, format):
    require(format in ("pop.memory/1", "pop.memory/2"), "invalid_bundle", 400)
    sources = dict(db.execute("SELECT id, name FROM hosts WHERE owner=?", (owner,)))
    items = [
        {
            **public(r),
            "source": sources.get(r["source"], r["source"]),
            "sensitive": bool(r["sensitive"]),
        }
        for r in db.execute("SELECT * FROM memories WHERE owner=?", (owner,))
        if r["id"] in ids and effective(db, r)
    ]
    require(items and len(items) == len(set(ids)), "invalid_selection", 400)
    if format == "pop.memory/2":
        for item in items:
            item.pop("source")
            item.pop("changed")
            rel = details(db, item["id"])
            rel.pop("revision")
            item.update(rel)
        return {"format": format, "entries": items}
    return {"format": format, "items": items}


def copied_memories(raw, source, collection):
    """One user-selected memory per line. No inference from entire conversations."""
    items = []
    for line in raw.splitlines():
        if not line.strip():
            continue
        topic, sep, value = line.partition("｜")
        if not sep:
            topic, value = line.strip()[:24], line
        items.append(
            {"topic": topic, "value": value, "source": source, "collection": collection}
        )
    return items


def migrate(hub, owner, items, *, apply=False):
    """Without explicit choices the operation only previews. Recheck conflicts on apply."""
    require(isinstance(items, list) and 0 < len(items) <= 500, "invalid_bundle", 400)
    report = []
    with hub.db(apply) as db:
        for i, item in enumerate(items):
            result = {"index": i}
            report.append(result)
            try:
                require(isinstance(item, dict), "invalid_input", 400)
                if apply and item.get("choice") not in ("keep", "replace"):
                    result["status"] = "skipped"
                    continue
                fields = preference(
                    item.get("collection", "个人"), item.get("topic"), item.get("value")
                )
                group, topic, value, sensitive = fields
                sensitive = (
                    sensitive
                    or item.get("sensitive") is True
                    or item.get("confirm_sensitive") is True
                )
                source = clean(item.get("source", "user_copy"))
                stamp = item.get("changed")
                require(not SECRET.search(source), "secret_rejected", 400)
                require(
                    stamp is None or (type(stamp) is int and 0 < stamp < 2**40),
                    "invalid_time",
                    400,
                )
                current = find(db, owner, group, topic)
                status = (
                    "new"
                    if not current
                    else "duplicate"
                    if current["value"] == value
                    else "conflict"
                )
                result.update(
                    status=status,
                    collection=group,
                    topic=topic,
                    value=value,
                    source=source,
                    changed=stamp,
                    sensitive=sensitive,
                    current=public(current) if current else None,
                )
                if status == "duplicate":
                    continue
                require(not _unclear(topic, value), "owner_confirmation_required", 409)
                if not apply:
                    continue
                require(
                    not sensitive or item.get("confirm_sensitive") is True,
                    "confirmation_required",
                    409,
                )
                if current:
                    require(
                        item["choice"] == "replace"
                        and item.get("target_id") == current["id"]
                        and item.get("target_version") == current["version"],
                        "conflict",
                        409,
                    )
                else:
                    require(
                        item["choice"] == "keep" and not item.get("target_id"),
                        "conflict",
                        409,
                    )
                result.update(
                    persist(
                        db,
                        owner,
                        group,
                        topic,
                        value,
                        sensitive or bool(current and current["sensitive"]),
                        "import:" + source.removeprefix("import:"),
                        current,
                        stamp,
                    )
                )
            except Fault as exc:
                result["status"] = exc.code
    return report


def _question(db, owner, row):
    mid = row["id"]
    if row["sensitive"] or not effective(db, row):
        return None
    snapshot = start_change(db, owner, [mid])[mid]
    options = []
    for candidate in db.execute(
        "SELECT * FROM memory_candidates WHERE memory=? ORDER BY rowid", (mid,)
    ):
        shared = snapshot["sharing"].get(candidate["host"])
        if (
            not shared
            or shared["rev"] != candidate["grant_rev"]
            or not {"read", "update", "auto"} <= set(shared["rights"])
        ):
            continue
        if candidate["reason"] == "similar" and occupying(
            db, owner, row["collection"], candidate["topic"]
        ):
            continue
        options.append(
            {
                "id": candidate["id"],
                "topic": candidate["topic"],
                "value": candidate["value"],
                "source": shared["name"],
                "version": candidate["base_version"],
                "created": candidate["created"],
                "kind": candidate["reason"],
            }
        )
        clarification = _unclear(
            candidate["topic"], candidate["value"], snapshot["details"]["scene"]
        )
        if clarification:
            options[-1]["clarify"] = clarification
    if not options:
        return None
    evidence = digest(encode([mid, snapshot, options]))
    hold = db.execute("SELECT * FROM memory_deferred WHERE memory=?", (mid,)).fetchone()
    until = hold["until"] if hold and hold["evidence"] == evidence else None
    deferred = bool(
        hold and hold["evidence"] == evidence and (until is None or until > now())
    )
    if any(o.get("clarify") for o in options):
        reason = "有提议缺少必要信息。可保留现值，或写明完整偏好后采用。"
    elif any(o["kind"] == "version" for o in options):
        reason = "建议暂时沿用现值。提议基于旧版本提交，无法证明它是较新的选择。"
    else:
        reason = "请核对这两个主题是否指同一件事。内容一致或有待核对的关联，单凭这一点无法确认同义。"
    revision = digest(encode([relations.epoch(db), evidence, deferred, until]))
    return {
        "id": mid,
        "collection": row["collection"],
        "topic": row["topic"],
        "value": row["value"],
        "version": row["version"],
        "options": options,
        "reason": reason,
        "revision": revision,
        "deferred": deferred,
        "until": until,
        "revisit": bool(hold and not deferred),
        "evidence": evidence,
        "sharing": snapshot["sharing"],
    }


def review(db, owner):
    """Owner-only projection; no background calls or writes when opening the page."""
    result = {"pending": [], "deferred": [], "undo": [], "inactive": []}
    for row in db.execute(
        """SELECT * FROM memories WHERE owner=? AND
           (id IN (SELECT memory FROM memory_candidates)
            OR subject IS NULL OR id IN (SELECT memory FROM memory_details WHERE expires<=?))
           ORDER BY changed DESC,id""",
        (owner, now()),
    ):
        if not effective(db, row):
            result["inactive"].append(
                {
                    **public(row),
                    "reason": "已停用" if row["subject"] is None else "已到期",
                }
            )
            continue
        question = _question(db, owner, row)
        if question:
            result["deferred" if question["deferred"] else "pending"].append(question)
    pending = result["pending"]
    # Consolidate all open questions one week after the first unresolved event.
    # A user-chosen deadline or fresh evidence after deferral takes precedence.
    weekly = any(
        o["created"] + 7 * 86400 <= now() for q in pending for o in q["options"]
    )
    result["due"] = [q for q in pending if weekly or q["revisit"]]
    for event in db.execute(
        "SELECT id FROM memory_changes WHERE owner=? ORDER BY rowid DESC", (owner,)
    ):
        info = undo_preview(db, owner, event["id"])
        info.pop("entries")
        result["undo"].append(info)
    return result


def split_preview(db, owner, mid, revision, option, scene):
    q = _question(db, owner, owned(db, owner, mid))
    require(q and revision == q["revision"], "stale_preview", 409)
    choice = next((o for o in q["options"] if o["id"] == option), None)
    require(choice, "invalid_selection", 400)
    require(not choice.get("clarify"), "owner_confirmation_required", 409)
    base = details(db, mid)["base"]
    scene = clean(scene)
    collection, topic, value, sensitive = preference(
        q["collection"], f"{base}（{scene}）", choice["value"]
    )
    require(
        not sensitive
        and not transient(topic, value)
        and not _unclear(topic, value, scene),
        "owner_confirmation_required",
        409,
    )
    require(
        not occupying(db, owner, collection, topic)
        and not occupying(db, owner, collection, base, scene),
        "name_conflict",
        409,
    )
    return {
        "mid": mid,
        "topic": topic,
        "base": base,
        "scene": scene,
        "value": value,
        "collection": collection,
        "option": option,
        "revision": revision,
        "sharing": q["sharing"],
    }


def resolve(
    hub, owner, mid, revision, action, *, option="", value="", scene="", until=None
):
    require(
        action in {"keep", "adopt", "rewrite", "split", "defer", "separate"},
        "invalid_input",
        400,
    )
    with hub.db(True) as db:
        row = owned(db, owner, mid)
        question = _question(db, owner, row)
        require(question and revision == question["revision"], "stale_preview", 409)
        if action == "defer":
            require(
                until is None or (type(until) is int and now() < until < 253402300800),
                "invalid_time",
                400,
            )
            db.execute(
                "INSERT OR REPLACE INTO memory_deferred(memory,evidence,until) VALUES(?,?,?)",
                (mid, question["evidence"], until),
            )
            return {"status": "deferred"}
        if action == "keep":
            _dismiss(db, mid)
            return {"status": "unchanged", "id": mid, "version": row["version"]}
        snapshot = start_change(db, owner, [mid])
        choice = next((o for o in question["options"] if o["id"] == option), None)
        require(choice or action == "rewrite", "invalid_selection", 400)
        require(
            action == "rewrite" or not choice.get("clarify"),
            "owner_confirmation_required",
            409,
        )
        if action in ("split", "separate"):
            if action == "split":
                selected = split_preview(db, owner, mid, revision, option, scene)
                topic = selected["topic"]
            else:
                require(choice["kind"] == "similar", "invalid_selection", 400)
                topic = choice["topic"]
            collection = row["collection"]
            result = persist(
                db, owner, collection, topic, choice["value"], False, "owner"
            )
            new_id = result["id"]
            relations.restrict(
                db, new_id, question["sharing"], sharing(db, owner, collection, new_id)
            )
            if action == "split":
                set_details(
                    db, owner, new_id, aliases=[], scene=scene, base=selected["base"]
                )
            result["change"] = finish_change(db, owner, {}, [new_id], "分开保留偏好")
        else:
            if action == "adopt":
                value = choice["value"]
                if choice["kind"] == "similar":
                    rel = dict(snapshot[mid]["details"])
                    rel.pop("revision")
                    rel["aliases"] = [*rel["aliases"], choice["topic"]]
                    set_details(db, owner, mid, **rel)
            collection, topic, value, sensitive = preference(
                row["collection"], row["topic"], value
            )
            require(
                not sensitive
                and not transient(topic, value)
                and not _unclear(topic, value, snapshot[mid]["details"]["scene"]),
                "owner_confirmation_required",
                409,
            )
            result = (
                {"status": "unchanged", "id": mid, "version": row["version"]}
                if row["value"] == value
                else persist(db, owner, collection, topic, value, False, "owner", row)
            )
            if start_change(db, owner, [mid]) != snapshot:
                result["change"] = finish_change(
                    db, owner, snapshot, [mid], "采纳本人裁决"
                )
        _dismiss(db, mid)
        return result
