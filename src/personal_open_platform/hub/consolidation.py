"""Owner-only import drafts. A reviewed group is the unit of commit and undo."""

import json
import sqlite3
from collections import Counter, defaultdict
from itertools import combinations

from . import ambiguity, memory
from . import consolidation_input as inputs
from .store import Fault, clean, digest, encode, now, require, uid

SCHEMA = """
CREATE TABLE IF NOT EXISTS import_batches(
 id TEXT PRIMARY KEY, owner TEXT NOT NULL, created INTEGER, revision INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS import_items(
 id TEXT PRIMARY KEY, batch TEXT NOT NULL REFERENCES import_batches ON DELETE CASCADE,
 original TEXT, line INTEGER, part INTEGER, recorded INTEGER, source TEXT, source_key TEXT,
 fingerprint TEXT, legacy INTEGER, payload TEXT, revision INTEGER, state TEXT NOT NULL,
 memory TEXT REFERENCES memories ON DELETE CASCADE, gid TEXT, deferred TEXT, error TEXT,
 UNIQUE(batch,original,part)
);
CREATE INDEX IF NOT EXISTS import_identity ON import_items(source_key,fingerprint);
CREATE INDEX IF NOT EXISTS import_pending ON import_items(batch,state);
CREATE TABLE IF NOT EXISTS import_previews(
 batch TEXT REFERENCES import_batches ON DELETE CASCADE, gid TEXT, revision TEXT,
 signature TEXT, members TEXT, PRIMARY KEY(batch,gid)
);
CREATE TABLE IF NOT EXISTS import_results(
 batch TEXT REFERENCES import_batches ON DELETE CASCADE, gid TEXT, revision TEXT,
 memory TEXT REFERENCES memories ON DELETE CASCADE, version INTEGER,
 change_id TEXT, status TEXT, PRIMARY KEY(batch,gid)
);
"""


def invalidate_snapshot(db):
    if db.execute(
        "SELECT 1 FROM sqlite_master WHERE name='import_previews'"
    ).fetchone():
        db.execute("DELETE FROM import_previews")
        db.execute("UPDATE import_batches SET revision=revision+1")
        db.execute(
            "UPDATE import_items SET revision=revision+1 WHERE state IN ('pending','sensitive')"
        )


def _batch(db, owner, batch):
    row = db.execute(
        "SELECT * FROM import_batches WHERE owner=? AND id=?", (owner, batch)
    ).fetchone()
    require(row, "unknown_batch", 404)
    return row


def _bump(db, batch):
    db.execute("UPDATE import_batches SET revision=revision+1 WHERE id=?", (batch,))
    db.execute("DELETE FROM import_previews WHERE batch=?", (batch,))


def batches(hub, owner):
    with hub.db() as db:
        return [
            dict(r)
            for r in db.execute(
                """SELECT b.*,
             (SELECT source FROM import_items WHERE batch=b.id ORDER BY rowid LIMIT 1) first_source,
             (SELECT COUNT(*) FROM import_items WHERE batch=b.id AND state IN ('pending','sensitive')) pending
             FROM import_batches b WHERE owner=? ORDER BY rowid DESC""",
                (owner,),
            )
        ]


def _expand(row):
    return {**dict(row), **json.loads(row["payload"] or "{}")}


def _pending(db, batch, only):
    query = "SELECT * FROM import_items WHERE batch=? AND state='pending'"
    args = [batch]
    if only is not None:
        query += " AND id IN (SELECT value FROM json_each(?))"
        args.append(encode(only))
    return [_expand(r) for r in db.execute(query + " ORDER BY rowid", args)]


def materials(db, owner, batch, *, only=None):
    if not db.execute(
        "SELECT 1 FROM import_batches WHERE id=? AND owner=?", (batch, owner)
    ).fetchone():
        return []
    result = []
    for item in _pending(db, batch, only):
        if item["expires"] and item["expires"] <= now():
            continue
        target = _target(db, owner, item)
        if target and target["sensitive"]:
            continue
        if item["memory"] and (not target or item["memory"] != target["id"]):
            # A split or retargeted row can still carry a different item's restrictions.
            continue
        result.append(
            {
                "id": item["id"],
                "owner": owner,
                "batch": batch,
                "target_id": target["id"] if target else None,
                "base": item["base"],
                "topic": item["topic"],
                "value": item["value"],
                "scene": item["scene"],
                "collection": item["collection"],
                "revision": item["revision"],
            }
        )
    return result


def _target(db, owner, item):
    return memory.find(db, owner, item["collection"], item["base"], scene=item["scene"])


def _stage_row(db, owner, batch, line, item, source, collection, fmt, missing):
    state = "pending"
    ref = key = fingerprint = payload = None
    legacy = False
    label = "未知来源"
    try:
        require(isinstance(item, dict), "invalid_input", 400)
        origin = source or item.get("source", "")
        if origin:
            label = inputs.ordinary(clean(origin))
        if missing:
            state = "unknown"
        else:
            data = inputs.validate(item, collection=collection, fmt=fmt)
            legacy = bool(
                fmt or "id" in item or "version" in item or label == "未知来源"
            )
            current = _target(db, owner, data)
            require(not current or not current["sensitive"], "sensitive", 400)
            key, fingerprint = inputs.identity(label, data)
            data["observed"] = current["version"] if current else 0
            if current:
                ref = current["id"]
            elif (
                data["ref"]
                and db.execute(
                    "SELECT 1 FROM memories WHERE owner=? AND id=?",
                    (owner, data["ref"]),
                ).fetchone()
            ):
                ref = data["ref"]
            if not legacy:
                # A replay must not propose restoring a value superseded by a
                # later daily correction or one the owner already declined.
                previous = db.execute(
                    """SELECT m.*,i.state FROM import_items i
                  JOIN memories m ON m.id=i.memory WHERE m.owner=? AND i.source_key=?
                  AND i.fingerprint=? AND i.state IN ('added','updated','merged','retained','undone')
                  ORDER BY i.rowid DESC LIMIT 1""",
                    (owner, key, fingerprint),
                ).fetchone()
                if previous:
                    if not memory.effective(db, previous):
                        legacy = True
                    elif previous["state"] != "undone":
                        ref, state = previous["id"], "reused"
            payload = encode(data) if state == "pending" else None
    except Fault as exc:
        state = exc.code
        if not source:
            label = "未知来源"
    db.execute(
        """INSERT INTO import_items
        (id,batch,original,line,part,recorded,source,source_key,fingerprint,legacy,payload,revision,state,memory)
        VALUES(?,?,?,?,1,?,?,?,?,?,?,1,?,?)""",
        (
            uid(),
            batch,
            uid(),
            line,
            now(),
            label,
            key,
            fingerprint,
            int(legacy),
            payload,
            state,
            ref,
        ),
    )


def portable_ref(owner, mid):
    """Resolve a Console copy only against memories owned by the signed-in user."""
    return digest(encode(["pop.memory/2", owner, mid]))[:32]


def stage(
    hub, owner, raw, *, source="", collection="", batch="", lines=False, missing=False
):
    if missing:
        inputs.ordinary(clean(source))
        fmt, rows = "", [(0, {})]
    else:
        fmt, rows = inputs.unpack(raw, lines)
    with hub.db(True) as db:
        if batch:
            _batch(db, owner, batch)
            require(
                not db.execute(
                    "SELECT 1 FROM import_results WHERE batch=?", (batch,)
                ).fetchone(),
                "batch_already_submitted",
                409,
            )
            _bump(db, batch)
        else:
            batch = uid()
            db.execute(
                "INSERT INTO import_batches(id,owner,created,revision) VALUES(?,?,?,1)",
                (batch, owner, now()),
            )
        refs = {}
        if fmt == "pop.memory/2":
            refs = {
                portable_ref(owner, mid): mid
                for (mid,) in db.execute(
                    "SELECT id FROM memories WHERE owner=?", (owner,)
                )
            }
        for line, item in rows:
            if (
                isinstance(item, dict)
                and isinstance(item.get("id"), str)
                and item["id"] in refs
            ):
                item = dict(item, id=refs[item["id"]])
            _stage_row(db, owner, batch, line, item, source, collection, fmt, missing)
    return batch


def edit(hub, owner, batch, item, revision, *, action="edit", **fields):
    from . import semantic

    with hub.db(True) as db:
        _batch(db, owner, batch)
        row = db.execute(
            """SELECT * FROM import_items WHERE batch=? AND id=?
            AND (state='pending' OR (state='unknown' AND ?='exclude'))""",
            (batch, item, action),
        ).fetchone()
        require(row and row["revision"] == revision, "stale_preview", 409)
        _bump(db, batch)
        if action in ("project", "service", "exclude"):
            semantic.purge_batch(db, owner, batch, item)
            db.execute(
                """UPDATE import_items SET payload=NULL,source_key=NULL,fingerprint=NULL,
                 memory=NULL,error=NULL,deferred=NULL,state=?,revision=revision+1 WHERE id=?""",
                (action, item),
            )
            return
        require(action in ("split", "edit"), "invalid_action", 400)
        old = json.loads(row["payload"])
        source = inputs.ordinary(clean(fields.get("source", row["source"])))
        changes = {
            k: v
            for k, v in fields.items()
            if k
            in (
                "topic",
                "base",
                "scene",
                "value",
                "aliases",
                "collection",
                "expressed_at",
                "timezone",
                "time_basis",
                "expires",
            )
        }
        updated = {**old, **changes, "id": old["ref"]}
        if not updated["scene"] and "topic" in changes:
            updated["base"] = updated["topic"]
        data = inputs.validate(updated)
        target = _target(db, owner, data)
        require(not target or not target["sensitive"], "sensitive", 400)
        key, fingerprint = inputs.identity(source, data)
        data["observed"] = target["version"] if target else 0
        ref = row["memory"] or (target["id"] if target else None)
        semantic.purge_batch(
            db,
            owner,
            batch,
            item,
            edited=action == "split"
            or all(
                data[k] == old[k] for k in ("topic", "value", "scene", "collection")
            ),
        )
        if action == "split":
            db.execute(
                """UPDATE import_items SET deferred=NULL,error=NULL,revision=revision+1
                       WHERE id=?""",
                (item,),
            )
            part = db.execute(
                "SELECT MAX(part)+1 FROM import_items WHERE original=?",
                (row["original"],),
            ).fetchone()[0]
            db.execute(
                """INSERT INTO import_items
                (id,batch,original,line,part,recorded,source,source_key,fingerprint,legacy,payload,revision,state,memory)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,1,'pending',?)""",
                (
                    uid(),
                    batch,
                    row["original"],
                    row["line"],
                    part,
                    now(),
                    source,
                    key,
                    fingerprint,
                    row["legacy"],
                    encode(data),
                    ref,
                ),
            )
        else:
            db.execute(
                """UPDATE import_items SET payload=?,source=?,source_key=?,fingerprint=?,
                 memory=?,deferred=NULL,error=NULL,revision=revision+1 WHERE id=?""",
                (encode(data), source, key, fingerprint, ref, item),
            )


def discard(hub, owner, batch, revision):
    from . import semantic

    with hub.db(True) as db:
        require(_batch(db, owner, batch)["revision"] == revision, "stale_preview", 409)
        semantic.purge_batch(db, owner, batch)
        if db.execute(
            "SELECT 1 FROM import_results WHERE batch=?", (batch,)
        ).fetchone():
            # The durable provenance of successful groups belongs to the memory.
            db.execute(
                "DELETE FROM import_items WHERE batch=? AND state IN ('pending','sensitive')",
                (batch,),
            )
            _bump(db, batch)
        else:
            db.execute("DELETE FROM import_batches WHERE id=?", (batch,))


def undo(db, owner, change_id):
    for batch, gid in db.execute(
        """SELECT r.batch,r.gid FROM import_results r
           JOIN import_batches b ON r.batch=b.id WHERE b.owner=? AND r.change_id=?""",
        (owner, change_id),
    ):
        db.execute(
            "UPDATE import_results SET status='undone' WHERE batch=? AND gid=?",
            (batch, gid),
        )
        db.execute(
            "UPDATE import_items SET state='undone' WHERE batch=? AND gid=?",
            (batch, gid),
        )


def purge(db, owner, mid):
    from . import semantic

    affected = set()
    for row in db.execute(
        """SELECT i.* FROM import_items i JOIN import_batches b ON b.id=i.batch
             WHERE b.owner=? AND (i.memory=? OR i.state='pending')""",
        (owner, mid),
    ).fetchall():
        if row["memory"] != mid:
            data = _expand(row)
            target = _target(db, owner, data)
            if data["ref"] != mid and not (target and target["id"] == mid):
                continue
        affected.add(row["batch"])
        semantic.purge_batch(db, owner, row["batch"], row["id"])
        db.execute("DELETE FROM import_items WHERE id=?", (row["id"],))
    for batch in affected:
        _bump(db, batch)
    db.execute(
        "DELETE FROM import_results WHERE memory=? AND batch IN (SELECT id FROM import_batches WHERE owner=?)",
        (mid, owner),
    )


def _bucket(db, owner, row):
    current = _target(db, owner, row)
    return (
        row["collection"],
        memory.normal(row["scene"]),
        ("existing", current["id"]) if current else ("new", memory.normal(row["base"])),
    )


def _names(row):
    scope = row["collection"], memory.normal(row["scene"])
    return {
        (row["collection"], "", memory.normal(row["topic"])),
        *((*scope, memory.normal(name)) for name in [row["base"], *row["aliases"]]),
    }


def _advice_versions(db, owner, batch, only=None):
    from . import semantic

    # Keep dismissed records in the proof. Advice can arrive and be dismissed
    # between the old preview and submit, which still requires a fresh review.
    sql = """SELECT substr(j.key,3),a.id,a.state,a.until FROM model_advice a
        JOIN model_scopes s ON s.id=a.scope JOIN json_each(a.refs) j
        WHERE s.owner=? AND s.batch=? AND substr(j.key,1,2)='d:'"""
    args = [owner, batch]
    if only is not None:
        sql += " AND substr(j.key,3) IN (SELECT value FROM json_each(?))"
        args.append(encode(only))
    versions = defaultdict(list)
    for item, ident, state, until in db.execute(sql + " ORDER BY a.id", args):
        versions[item].append((ident, state, until))
    # A discarded request can include unrelated, still-valid drafts. Don't
    # promote these to bulk adoption just because the run has stopped.
    sql = """SELECT DISTINCT substr(k.value,3),s.id FROM model_scopes s
      JOIN json_each(s.selection,'$.unreviewed') u JOIN json_each(u.value) k
      WHERE s.owner=? AND s.batch=? AND s.state IN ('active','done')
      AND substr(k.value,1,2)='d:' AND NOT EXISTS (
        SELECT 1 FROM model_checks c JOIN model_tasks t ON t.id=c.task
        JOIN model_runs r ON r.id=t.run JOIN model_scopes checked ON checked.id=r.scope
        LEFT JOIN model_advice a ON a.id=c.advice
        WHERE c.owner=s.owner AND c.unit=u.key AND c.proof IS NOT NULL
        AND checked.rowid>s.rowid
        AND (c.advice IS NULL OR a.id IS NOT NULL))"""
    if only is not None:
        sql += " AND substr(k.value,3) IN (SELECT value FROM json_each(?))"
    for item, ident in db.execute(sql + " ORDER BY s.id", args):
        versions[item].append((ident, "unreviewed", None))
    ids = set(only) if only is not None else None
    for item, ident in semantic.invalidated_drafts(db, owner, batch):
        if ids is None or item in ids:
            versions[item].append((ident, "unreviewed", None))
    # A bulk form opened before the owner ordered analysis must not silently
    # cancel that analysis. Explicit, individual local decisions remain usable.
    active = db.execute(
        """SELECT id,selection,due FROM model_scopes
           WHERE owner=? AND batch=? AND state='active'""",
        (owner, batch),
    ).fetchone()
    if active:
        for key in semantic.awaiting(db, active):
            if key.startswith("d:") and (ids is None or key[2:] in ids):
                versions[key[2:]].append((active["id"], "analyzing", None))
    return versions


def _ambiguity(rows, current):
    """An unclear line needs a rewrite. Two clear alternatives may be chosen individually."""
    samples = {}
    # This bucket has already resolved confirmed aliases and the exact scene.
    topic = (current or rows[0])["topic"]
    unresolved = ""
    for row in rows:
        code = ambiguity.reason(row)
        row["clarify"] = ambiguity.describe(code) if code else ""
        unresolved = unresolved or code
        samples[row["value"]] = {
            "topic": topic,
            "value": row["value"],
            "scene": row["scene"],
        }
    if unresolved:
        return unresolved
    if current:
        samples[current["value"]] = current
    for left, right in combinations(samples.values(), 2):
        if code := ambiguity.reason(left, right):
            return code
    return ""


def _group(db, owner, rows, advice_versions):
    first = rows[0]
    collection = first["collection"]
    target = _target(db, owner, first)
    mid = target["id"] if target else None
    current = {**dict(target), **memory.details(db, mid)} if target else None
    proposed = inputs.winner(rows)
    if (
        current
        and current["source"] != "import"
        and all(
            r["observed"] < current["version"]
            and (not r["memory"] or r["memory"] == mid)
            for r in rows
        )
    ):
        # A later verified correction can settle a pending disagreement.
        proposed = next((r for r in rows if r["value"] == current["value"]), proposed)
    occupied = set()
    sources = {}
    sharing = memory.sharing(db, owner, collection, mid)
    origins = {r["memory"] for r in rows if r["memory"] and r["memory"] != mid}
    limits = memory.start_change(db, owner, origins)
    private_only = False
    incompatible = False
    for entry in limits.values():
        for host, grants in sharing.items():
            cap = entry["sharing"].get(host, {})
            if (
                not entry["active"]
                or not set(grants["rights"]) <= set(cap.get("rights", []))
                or (cap.get("exact") and not grants["exact"])
            ):
                if current:
                    incompatible = True
                else:
                    private_only = True
    legacy = False
    for row in rows:
        for group, scene, name in _names(row):
            found = memory.occupying(db, owner, group, name, scene)
            if found:
                occupied.add(found["id"])
        if row["legacy"] and (not mid or row["ref"] != mid):
            legacy = True
        if row["source_id"]:
            sources[row["source_key"]] = [
                r[0]
                for r in db.execute(
                    """SELECT DISTINCT i.fingerprint FROM import_items i JOIN import_batches b ON b.id=i.batch
                   WHERE b.owner=? AND i.source_key=? ORDER BY i.fingerprint""",
                    (owner, row["source_key"]),
                )
            ]
    if incompatible:
        status, reason = "blocked", "原条目的权限限制与目标不兼容，请分开保留。"
    elif len({_bucket(db, owner, row) for row in rows}) != 1 or occupied - {mid}:
        status, reason = "blocked", "主题、别名或场景已被占用，先核对并修改名称。"
    elif current and (
        current["sensitive"]
        or memory.normal(current["scene"]) != memory.normal(first["scene"])
    ):
        status, reason = "blocked", "涉及敏感条目或不同场景，请在个人记忆中单独核对。"
    elif any(r["expires"] and r["expires"] <= now() for r in rows):
        status, reason = "blocked", "包含已到期的条目，请先排除或核对有效期。"
    elif legacy:
        status, reason = "rebuild", "可能已删或来自其他库。单独核对后以新标识建立。"
        if current:
            status, reason = (
                "blocked",
                "副本无法对应现值，不能覆盖同名条目。请另选名称或排除。",
            )
    elif (
        not proposed
        or len({r["expires"] for r in rows}) > 1
        or len({tuple(sorted(r["aliases"])) for r in rows}) > 1
    ):
        status, reason = (
            "conflict",
            "内容、别名或期限有分歧，现有依据无法确定，请选择或暂缓。",
        )
    elif current:
        known = {memory.normal(a) for a in current["aliases"]}
        additions = any(memory.normal(a) not in known for a in proposed["aliases"])
        if (
            proposed["value"] != current["value"]
            or additions
            or (proposed["expires"] and proposed["expires"] != current["expires"])
        ):
            status, reason = (
                "overwrite",
                "建议保留已核实的现值。采用历史材料或补充别名需单独确认。",
            )
        else:
            status, reason = "duplicate", "与现值一致，补充来源并保留原版本。"
    else:
        reason = (
            "本人原始表达时间可比，建议采用较晚的一次。"
            if len({r["value"] for r in rows}) > 1
            else "同主题和场景的材料一致。"
        )
        status = "ready"
    doubt = _ambiguity(rows, current) if status != "blocked" else ""
    if doubt:
        if status != "rebuild":
            status = "conflict"
        reason = ambiguity.describe(doubt)
        proposed = None
    checks = {state for r in rows for _, state, _ in advice_versions.get(r["id"], ())}
    if status in ("ready", "duplicate") and "analyzing" in checks:
        status, reason = (
            "analyzing",
            "本批分析尚未结束，暂不整批采用。可查看语义整理进度，或单独选择材料直接处理，放弃本组后续分析。",
        )
    elif status in ("ready", "duplicate") and "unreviewed" in checks:
        status, reason = (
            "unreviewed",
            "本组有比较未得到有效结果。请在语义整理中核对分析记录，或单独确认本组。系统不会自动重发。",
        )
    members = sorted(
        (r["id"], r["revision"], advice_versions.get(r["id"])) for r in rows
    )
    evidence = [members, sources, current, sharing, limits, status]
    if doubt:
        evidence.append(doubt)
    signature = digest(encode(evidence))
    if private_only:
        reason += " 继承集合会放宽原有限制，本项仅本人可见。"
        sharing = {k: {**v, "rights": []} for k, v in sharing.items()}
    until = None
    if first["deferred"] and all(r["deferred"] == first["deferred"] for r in rows):
        deferred, deadline = json.loads(first["deferred"])
        if deferred == signature and (not deadline or deadline > now()):
            status, reason = "deferred", "已暂缓，材料或现值变化后重新核对。"
            until = deadline
    return {
        "id": digest(encode([m[0] for m in members])),
        "signature": signature,
        "status": status,
        "ambiguity": doubt,
        "collection": collection,
        "topic": (current or proposed or first)["topic"],
        "scene": first["scene"],
        "reason": reason,
        "current": current,
        "proposed": proposed,
        "candidates": rows,
        "hosts": list(sharing.values()),
        "private_only": private_only,
        "until": until,
    }


def _related(db, owner, groups):
    # Only compare direct hits. Related hints never participate in grouping.
    index = defaultdict(list)
    shown = []

    def evidence(group):
        topic = memory.normal(group["topic"])
        for value in sorted({memory.normal(r["value"]) for r in group["candidates"]}):
            yield group["collection"], "value", value
        for phrase in sorted({topic[i : i + 2] for i in range(len(topic) - 1)}):
            yield group["collection"], "phrase", phrase

    if groups:
        for row in db.execute(
            "SELECT * FROM memories WHERE owner=? AND sensitive=0 AND subject IS NOT NULL",
            (owner,),
        ):
            if memory.effective(db, row):
                for key in evidence({**dict(row), "candidates": [row]}):
                    index[key].append(row["topic"])
    for group in groups:
        topic = group["topic"]
        seen = {topic}
        for key in evidence(group):
            for other in index[key]:
                if other in seen or memory.distinct(topic, other):
                    continue
                seen.add(other)
                reason = "正文相同" if key[1] == "value" else f"都含「{key[2]}」"
                shown.append(f"「{topic}」和「{other}」{reason}")
                if len(shown) == 50:
                    return shown
            index[key].append(topic)
    return shown


def _result(db, row):
    entry = db.execute("SELECT * FROM memories WHERE id=?", (row["memory"],)).fetchone()
    active = memory.effective(db, entry)
    return {
        "group": row["gid"],
        "status": row["status"],
        "id": row["memory"],
        "version": row["version"],
        "topic": entry["topic"],
        "value": entry["value"] if active else None,
        "current_version": entry["version"],
        "effective": active,
        "change": row["change_id"],
    }


def _summary(rows):
    sources = defaultdict(list)
    for item in rows:
        sources[item["source"]].append(item)
    return [
        {
            "source": name,
            "originals": len({r["original"] for r in items if r["line"]}),
            "parts": sum(1 for r in items if r["line"]),
            "counts": dict(
                Counter("failed" if r["error"] else r["state"] for r in items)
            ),
        }
        for name, items in sources.items()
    ]


def groups(db, owner, batch, rows):
    """Classify an owned batch without minting or invalidating commit proofs."""
    from . import semantic

    versions = _advice_versions(db, owner, batch)
    suggestions = defaultdict(set)
    if versions:
        for advice in semantic._advice(db, owner):
            if advice["batch"] == batch:
                for item in advice["items"]:
                    if item["key"].startswith("d:"):
                        suggestions[item["key"][2:]].add(advice["relation"])
    buckets = defaultdict(list)
    claims = defaultdict(set)
    for r in rows:
        if r["state"] == "reused":
            previous = memory.owned(db, owner, r["memory"])
            if memory.effective(db, previous):
                r["existing"] = dict(previous)
        if r["state"] == "pending":
            bucket = _bucket(db, owner, r)
            buckets[bucket].append(r)
            for name in _names(r):
                claims[name].add(bucket)
    blocked = set().union(*(ids for ids in claims.values() if len(ids) > 1))
    groups = []
    for key, candidates in buckets.items():
        group = _group(db, owner, candidates, versions)
        groups.append(group)
        if key in blocked:
            group.update(
                status="blocked",
                reason="其他组也使用此名称，请先核对主题、别名和场景。",
            )
        links = set().union(*(suggestions.get(r["id"], set()) for r in candidates))
        if links:
            group.update(
                status="blocked",
                suggestions=sorted(links),
                reason="语义整理有待核对的建议，本组暂不提交。",
            )
    return groups


def preview(hub, owner, batch):
    with hub.db(True) as db:
        meta = _batch(db, owner, batch)
        rows = [
            _expand(r)
            for r in db.execute(
                "SELECT * FROM import_items WHERE batch=? ORDER BY rowid", (batch,)
            )
        ]
        classified = groups(db, owner, batch, rows)
        previous = {
            r["gid"]: r
            for r in db.execute("SELECT * FROM import_previews WHERE batch=?", (batch,))
        }
        db.execute("DELETE FROM import_previews WHERE batch=?", (batch,))
        for group in classified:
            if group["status"] == "blocked":
                continue
            old = previous.get(group["id"])
            revision = (
                old["revision"]
                if old and old["signature"] == group["signature"]
                else uid()
            )
            group["revision"] = revision
            db.execute(
                """INSERT INTO import_previews(batch,gid,revision,signature,members)
                     VALUES(?,?,?,?,?)""",
                (
                    batch,
                    group["id"],
                    revision,
                    group["signature"],
                    encode([r["id"] for r in group["candidates"]]),
                ),
            )
        results = [
            _result(db, r)
            for r in db.execute(
                "SELECT * FROM import_results WHERE batch=? ORDER BY rowid", (batch,)
            )
        ]
        return {
            **dict(meta),
            "rows": rows,
            "groups": classified,
            "results": results,
            "sources": _summary(rows),
            "related": _related(db, owner, classified),
        }


def _write(db, owner, group, chosen, share):
    current = group["current"]
    if chosen is None:
        return current["id"], current["version"], None
    before = memory.start_change(db, owner, [current["id"]] if current else [])
    if not current or current["value"] != chosen["value"]:
        saved = memory.persist(
            db,
            owner,
            chosen["collection"],
            chosen["topic"],
            chosen["value"],
            False,
            "import",
            current,
        )
    else:
        saved = current
    mid = saved["id"]
    from . import account_policy

    if not current and account_policy.settings(db, owner):
        if not share or group["private_only"]:
            account_policy.put(db, owner, "memory", mid, set())
    elif not current:
        db.execute(
            """INSERT INTO grants(host,kind,target,rights)
            SELECT id,'memory',?,'[]' FROM hosts
            WHERE owner=? AND audience='hub' AND revoked IS NULL AND (? OR expires<=?)""",
            (mid, owner, not share or group["private_only"], now()),
        )
    aliases = (current or {}).get("aliases", [])
    known = {memory.normal(a) for a in aliases}
    aliases = aliases + [a for a in chosen["aliases"] if memory.normal(a) not in known]
    details = memory.set_details(
        db,
        owner,
        mid,
        aliases=aliases,
        scene=(current or chosen)["scene"],
        base=(current or chosen)["base"],
        expires=chosen["expires"] or (current or {}).get("expires"),
    )
    change = None
    if (
        not current
        or current["version"] != saved["version"]
        or current["revision"] != details["revision"]
    ):
        change = memory.finish_change(db, owner, before, [mid], "迁入记忆")
    return mid, saved["version"], change


def _apply(db, owner, batch, selection):
    from . import semantic

    gid, revision = selection["group"], selection["revision"]
    args = (batch, gid, revision)
    _batch(db, owner, batch)
    existing = db.execute(
        "SELECT * FROM import_results WHERE batch=? AND gid=? AND revision=?", args
    ).fetchone()
    if existing:
        return _result(db, existing)
    plan = db.execute(
        "SELECT * FROM import_previews WHERE batch=? AND gid=? AND revision=?", args
    ).fetchone()
    require(plan, "stale_preview", 409)
    members = json.loads(plan["members"])
    rows = [
        _expand(r)
        for r in db.execute(
            """SELECT * FROM import_items WHERE batch=? AND state='pending'
         AND id IN (SELECT value FROM json_each(?)) ORDER BY rowid""",
            (batch, plan["members"]),
        )
    ]
    require(rows and len(rows) == len(members), "stale_preview", 409)
    group = _group(db, owner, rows, _advice_versions(db, owner, batch, members))
    require(
        group["signature"] == plan["signature"] and group["status"] != "blocked",
        "stale_preview",
        409,
    )
    choice = selection["choice"]
    db.execute("DELETE FROM import_previews WHERE batch=? AND gid=?", (batch, gid))
    db.execute("UPDATE import_batches SET revision=revision+1 WHERE id=?", (batch,))
    if choice == "defer":
        until = selection.get("until")
        require(
            until is None or (type(until) is int and now() < until < 2**35),
            "invalid_time",
            400,
        )
        db.executemany(
            "UPDATE import_items SET deferred=?,error=NULL WHERE id=?",
            [(encode([plan["signature"], until]), item) for item in members],
        )
        return {"group": gid, "status": "deferred"}
    if choice == "current":
        require(group["current"], "invalid_selection", 400)
        chosen = None
    elif choice == "adopt":
        require(
            group["status"] in ("ready", "duplicate"),
            "owner_confirmation_required",
            409,
        )
        chosen = group["proposed"]
    else:
        chosen = next((r for r in rows if r["id"] == choice), None)
        require(chosen, "invalid_selection", 400)
        require(not chosen["clarify"], "owner_confirmation_required", 409)
        if any(r["legacy"] for r in rows) and not group["current"]:
            require(
                selection.get("rebuild") is True, "owner_confirmation_required", 409
            )
    mid, version, change = _write(
        db, owner, group, chosen, selection.get("share") is True
    )
    status = "saved" if change else "unchanged"
    if not change:
        # Provenance can be withdrawn without inventing a new content version.
        prior = memory.start_change(db, owner, [mid])
        change = memory.finish_change(db, owner, prior, [mid], "补充迁入来源")
    for row in rows:
        state = "retained"
        if chosen:
            if row["id"] == chosen["id"] and status == "saved":
                state = "updated" if group["current"] else "added"
            elif row["value"] == chosen["value"]:
                state = "merged"
        semantic.purge_batch(
            db,
            owner,
            batch,
            row["id"],
            adopted=mid if state in ("added", "updated", "merged") else None,
        )
        # The applied body already lives in history. Keep original evidence
        # for the other values without using it for recall or model input.
        evidence = json.loads(row["payload"])
        if state in ("added", "updated", "merged"):
            evidence.pop("value")
        db.execute(
            """UPDATE import_items SET state=?,memory=?,gid=?,error=NULL,payload=?,
            deferred=NULL,revision=revision+1 WHERE id=?""",
            (state, mid, gid, encode(evidence), row["id"]),
        )
    db.execute(
        """INSERT INTO import_results(batch,gid,revision,memory,version,change_id,status)
         VALUES(?,?,?,?,?,?,?)""",
        (*args, mid, version, change, status),
    )
    return _result(
        db,
        db.execute(
            "SELECT * FROM import_results WHERE batch=? AND gid=?", (batch, gid)
        ).fetchone(),
    )


def commit(hub, owner, batch, selections):
    require(selections, "invalid_selection", 400)
    results = []
    for selection in selections:
        try:
            with hub.db(True) as db:
                result = _apply(db, owner, batch, selection)
        except (Fault, sqlite3.IntegrityError) as exc:
            code = exc.code if isinstance(exc, Fault) else "group_failed"
            result = {"group": selection["group"], "status": code}
            if code in ("group_failed", "stale_preview", "name_conflict"):
                with hub.db(True) as db:
                    db.execute(
                        """UPDATE import_items SET error=? WHERE id IN (
                       SELECT j.value FROM import_previews p JOIN import_batches b ON p.batch=b.id,
                       json_each(p.members) j WHERE b.owner=? AND p.batch=? AND p.gid=? AND p.revision=?)""",
                        (code, owner, batch, selection["group"], selection["revision"]),
                    )
        results.append(result)
    return results


def confirm_sensitive(
    hub, owner, batch, item, revision, *, topic, value, collection, confirmed=False
):
    """Only a fresh single-line submission can leave the withheld count."""
    require(confirmed is True, "owner_confirmation_required", 409)
    collection, topic, value, _ = memory.preference(collection, topic, value)
    with hub.db(True) as db:
        _batch(db, owner, batch)
        row = db.execute(
            """SELECT 1 FROM import_items WHERE batch=? AND id=? AND revision=?
                        AND state='sensitive'""",
            (batch, item, revision),
        ).fetchone()
        require(row, "stale_preview", 409)
        require(
            not memory.occupying(db, owner, collection, topic), "version_conflict", 409
        )
        result = memory.persist(db, owner, collection, topic, value, True, "owner")
        change = memory.finish_change(db, owner, {}, [result["id"]], "单独迁入敏感记忆")
        db.execute(
            """INSERT INTO import_results(batch,gid,revision,memory,version,change_id,status)
                 VALUES(?,?,?,?,?,?,?)""",
            (batch, item, uid(), result["id"], result["version"], change, "saved"),
        )
        db.execute(
            """UPDATE import_items SET state='added',memory=?,gid=?,revision=revision+1
                     WHERE id=?""",
            (result["id"], item, item),
        )
        _bump(db, batch)
        return result
