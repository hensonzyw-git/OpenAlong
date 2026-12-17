"""Owner-authorized semantic comparisons. No prompt or model output is queued."""

import asyncio
import contextlib
import hmac
import itertools
import json
import logging
import secrets
import sqlite3
import time
from datetime import datetime, timedelta, timezone

from . import ambiguity, consolidation, memory, weekly
from .store import Fault, clean, digest, encode, require, uid

WEEK = 7 * 86400
BILLING_ZONE = timezone(timedelta(hours=8))
SCHEMA = """
CREATE TABLE IF NOT EXISTS model_accounts(
 owner TEXT PRIMARY KEY, account TEXT NOT NULL, monthly INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS model_scopes(
 id TEXT PRIMARY KEY, owner TEXT NOT NULL, account TEXT NOT NULL, model TEXT NOT NULL,
 batch TEXT NOT NULL, selection TEXT NOT NULL, cap INTEGER NOT NULL,
 state TEXT NOT NULL, due INTEGER, created INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS active_scope ON model_scopes(owner,batch) WHERE state='active';
CREATE TABLE IF NOT EXISTS model_runs(
 id TEXT PRIMARY KEY, scope TEXT REFERENCES model_scopes, state TEXT NOT NULL, created INTEGER NOT NULL,
 skipped INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS model_tasks(
 id TEXT PRIMARY KEY, run TEXT REFERENCES model_runs, state TEXT NOT NULL,
 refs TEXT, pairs TEXT, month TEXT, reserved INTEGER NOT NULL DEFAULT 0,
 worker TEXT, started INTEGER, deadline INTEGER, cost INTEGER, usage TEXT, problem TEXT
);
CREATE INDEX IF NOT EXISTS task_run ON model_tasks(run,state);
CREATE TABLE IF NOT EXISTS model_coverage(
 owner TEXT, unit TEXT, task TEXT REFERENCES model_tasks ON DELETE CASCADE,
 PRIMARY KEY(owner,unit)
);
CREATE INDEX IF NOT EXISTS task_units ON model_coverage(task);
-- Coverage reserves a comparison. Only a checked receipt proves its outcome.
-- Keep the last sent attempt even while an explicit retry is queued.
CREATE TABLE IF NOT EXISTS model_checks(
 owner TEXT, unit TEXT, task TEXT REFERENCES model_tasks ON DELETE CASCADE,
 proof TEXT, advice TEXT, PRIMARY KEY(owner,unit)
);
CREATE INDEX IF NOT EXISTS checked_task ON model_checks(task);
CREATE TRIGGER IF NOT EXISTS restore_attempt AFTER DELETE ON model_coverage
 WHEN EXISTS (SELECT 1 FROM model_tasks WHERE id=OLD.task AND state='pending')
 BEGIN INSERT OR IGNORE INTO model_coverage
 SELECT owner,unit,task FROM model_checks WHERE owner=OLD.owner AND unit=OLD.unit; END;
CREATE TABLE IF NOT EXISTS model_failures(
 task TEXT REFERENCES model_tasks ON DELETE CASCADE, unit TEXT NOT NULL,
 lhs TEXT NOT NULL, rhs TEXT NOT NULL, code TEXT NOT NULL, PRIMARY KEY(task,unit)
);
CREATE TABLE IF NOT EXISTS model_advice(
 id TEXT PRIMARY KEY, task TEXT REFERENCES model_tasks ON DELETE CASCADE, scope TEXT REFERENCES model_scopes,
 refs TEXT NOT NULL, suggestion TEXT NOT NULL, state TEXT NOT NULL, until INTEGER
);
"""
# Persisted scope changes and sends must also participate in rollback detection.
CHECKPOINTS = """
CREATE TRIGGER IF NOT EXISTS model_consent AFTER INSERT ON model_scopes
 BEGIN UPDATE checkpoint SET marker=hex(randomblob(32)); END;
CREATE TRIGGER IF NOT EXISTS model_stop AFTER UPDATE OF state ON model_scopes
 BEGIN UPDATE checkpoint SET marker=hex(randomblob(32)); END;
CREATE TRIGGER IF NOT EXISTS model_budget AFTER INSERT ON model_accounts
 BEGIN UPDATE checkpoint SET marker=hex(randomblob(32)); END;
CREATE TRIGGER IF NOT EXISTS rule_start AFTER INSERT ON rule_reviews
 BEGIN UPDATE checkpoint SET marker=hex(randomblob(32)); END;
CREATE TRIGGER IF NOT EXISTS rule_stop AFTER DELETE ON rule_reviews
 BEGIN UPDATE checkpoint SET marker=hex(randomblob(32)); END;
CREATE TRIGGER IF NOT EXISTS model_send AFTER UPDATE OF state ON model_tasks
 WHEN NEW.state='sending' OR OLD.state IN ('sending','unknown')
 BEGIN UPDATE checkpoint SET marker=hex(randomblob(32)); END;
"""

TASKS = """SELECT t.*,r.scope,s.owner,s.batch FROM model_tasks t
 JOIN model_runs r ON r.id=t.run JOIN model_scopes s ON s.id=r.scope """
ADVICE = """SELECT a.*,s.batch,s.selection,s.state AS authorization FROM model_advice a
 JOIN model_scopes s ON s.id=a.scope """


def invalidate_snapshot(db):
    if db.execute("SELECT 1 FROM sqlite_master WHERE name='model_checks'").fetchone():
        db.execute("UPDATE model_checks SET proof=NULL,advice=NULL")
    db.execute("UPDATE model_scopes SET state='restored',selection='{}',due=NULL")
    db.execute("UPDATE model_runs SET state='cancelled'")
    db.execute("DELETE FROM model_advice")
    db.execute("DELETE FROM model_failures")
    db.execute(
        "DELETE FROM model_coverage WHERE task IN (SELECT id FROM model_tasks WHERE state='pending')"
    )
    db.execute(
        "UPDATE model_tasks SET refs=NULL,pairs=NULL,state=CASE state WHEN 'sending' THEN 'unknown' WHEN 'pending' THEN 'cancelled' ELSE state END"
    )


def _drop(db, task):
    # Even if one input vanished, the charge may still be outstanding.
    # Advice has narrower references than a request. Deletion and withdrawal
    # filter those references independently in _remove and _stop.
    db.execute("DELETE FROM model_failures WHERE task=?", (task,))
    db.execute(
        "DELETE FROM model_coverage WHERE task=? AND EXISTS(SELECT 1 FROM model_tasks WHERE id=? AND state='pending')",
        (task, task),
    )
    db.execute(
        "UPDATE model_tasks SET refs=NULL,pairs=NULL,state=CASE WHEN state='pending' THEN 'cancelled' ELSE state END WHERE id=?",
        (task,),
    )


def _forget_member(db, task, key):
    """Forget one deleted input without losing an independent retry."""
    tid = task["id"]
    refs = json.loads(task["refs"])
    removed = list(refs).index(key)
    del refs[key]
    pairs = [
        [i - (i > removed), j - (j > removed)]
        for i, j in json.loads(task["pairs"])
        if removed not in (i, j)
    ]
    dropped = db.execute(
        "DELETE FROM model_failures WHERE task=? AND (lhs=? OR rhs=?)",
        (tid, key, key),
    ).rowcount
    db.execute(
        "UPDATE model_tasks SET refs=?,pairs=?,problem=? WHERE id=?",
        (
            json.dumps(refs) if refs else None,
            encode(pairs) if refs else None,
            "some_stale" if dropped else task["problem"],
            tid,
        ),
    )


def _invalidate_request(db, task, removed=None):
    """Narrow an unsent request, or record the independent comparisons lost.

    An already sent request keeps its charge and coverage. Its result cannot
    be applied after a member changes and must not be automatically replayed.
    """
    tid = task["id"]
    scope = db.execute(
        "SELECT * FROM model_scopes WHERE id=?", (task["scope"],)
    ).fetchone()
    spec = json.loads(scope["selection"])
    refs = json.loads(task["refs"])
    keys = list(refs)
    items = _selected(_catalog(db, scope["owner"], scope["batch"], only=refs), spec)
    live = {
        k for k in keys if k != removed and k in items and items[k]["stamp"] == refs[k]
    }
    original = json.loads(task["pairs"])
    units = [
        (keys[i], keys[j], _unit(scope["batch"], items, keys[i], keys[j]))
        for i, j in original
        if keys[i] in live and keys[j] in live
    ]
    # Removing the only counterpart of a one-off comparison must not
    # silently convert it into a paid standalone analysis.
    standalone = (
        scope["batch"]
        and len(units) == 1
        and units[0][0] == units[0][1]
        and len(keys) > 1
    )
    if task["state"] == "pending" and units and not standalone:
        db.execute(
            "UPDATE model_runs SET skipped=skipped+? WHERE id=?",
            (len(original) - len(units), task["run"]),
        )
        narrowed = list(dict.fromkeys(k for a, b, _ in units for k in (a, b)))
        pairs = [(narrowed.index(a), narrowed.index(b)) for a, b, _ in units]
        db.execute(
            "DELETE FROM model_coverage WHERE task=? AND unit NOT IN (SELECT value FROM json_each(?))",
            (tid, encode([unit for _, _, unit in units])),
        )
        db.execute(
            "UPDATE model_tasks SET refs=?,pairs=? WHERE id=?",
            (json.dumps({k: refs[k] for k in narrowed}), encode(pairs), tid),
        )
        return
    if units and scope["batch"] and scope["state"] == "active":
        gaps = spec.setdefault("unreviewed", {})
        for a, b, unit in units:
            gaps[unit] = sorted({a, b})
        db.execute(
            "UPDATE model_scopes SET selection=? WHERE id=?",
            (encode(spec), scope["id"]),
        )
    _drop(db, tid)


def _moved_refs(refs, key, dest, stamp):
    # Group and quote indices refer to insertion order, not sorted keys.
    return json.dumps(
        dict((dest, stamp) if k == key else (k, v) for k, v in refs.items())
    )


def _replace_copy(db, owner, batch, key):
    """Retain an approved, identical copy in its original wire position."""
    for s in db.execute(
        "SELECT * FROM model_scopes WHERE owner=? AND batch=? AND state IN ('active','done')",
        (owner, batch),
    ).fetchall():
        spec = json.loads(s["selection"])
        copies = spec.get("copies", {}).get(key, [])
        if not copies:
            continue
        eligible = _selected(_catalog(db, owner, batch, only=copies), spec)
        other = next((k for k in copies if k in eligible), None)
        if not other:
            continue
        for sql, table in ((TASKS, "model_tasks"), (ADVICE, "model_advice")):
            for row in db.execute(sql + " WHERE s.id=?", (s["id"],)).fetchall():
                refs = json.loads(row["refs"] or "{}")
                if key in refs:
                    moved = _moved_refs(refs, key, other, eligible[other]["stamp"])
                    db.execute(
                        f"UPDATE {table} SET refs=? WHERE id=?",
                        (moved, row["id"]),
                    )
        db.execute(
            """UPDATE model_failures SET lhs=replace(lhs,?,?), rhs=replace(rhs,?,?)
          WHERE task IN (SELECT t.id FROM model_tasks t JOIN model_runs r ON t.run=r.id WHERE r.scope=?)""",
            (key, other, key, other, s["id"]),
        )
        for pair in spec.get("unreviewed", {}).values():
            if key in pair:
                pair[pair.index(key)] = other
        spec["copies"][other] = [k for k in copies if k != other]
        db.execute(
            "UPDATE model_scopes SET selection=? WHERE id=?", (encode(spec), s["id"])
        )


def _remove(db, owner, key, batch=None, *, edited=False, adopted=None):
    dest = "m:" + adopted if adopted else None
    if dest:
        pair = _catalog(db, owner, batch, only=(key, dest))
        if not (
            key in pair
            and dest in pair
            and pair[dest]["allowed"]
            and pair[key]["semantic"] == pair[dest]["semantic"]
            and pair[key]["base"] == pair[dest]["base"]
        ):
            dest = None
    if key and batch:
        _replace_copy(db, owner, batch, key)
    affected = set()
    for a in db.execute(ADVICE + " WHERE s.owner=?", (owner,)).fetchall():
        if (batch is None or batch == a["batch"]) and (
            not key or key in json.loads(a["refs"])
        ):
            if dest and a["state"] == "keep":
                refs = json.loads(a["refs"])
                if any(k != key and k.startswith("d:") for k in refs):
                    # The other group's preview still depends on this
                    # dismissal, even when adopted in the same bulk action.
                    moved = _moved_refs(refs, key, dest, pair[dest]["stamp"])
                    db.execute(
                        "UPDATE model_advice SET refs=? WHERE id=?",
                        (moved, a["id"]),
                    )
                    continue
                # Preserve the owner's resolution when the draft disappears.
                db.execute(
                    "UPDATE model_checks SET advice=NULL WHERE owner=? AND advice=?",
                    (owner, a["id"]),
                )
            db.execute("DELETE FROM model_advice WHERE id=?", (a["id"],))
    for task in db.execute(
        TASKS + " WHERE s.owner=? AND t.refs IS NOT NULL", (owner,)
    ).fetchall():
        if (batch is None or batch == task["batch"]) and (
            not key or key in json.loads(task["refs"])
        ):
            if key and task["state"] == "partial":
                _forget_member(db, task, key)
            elif key and task["state"] != "ok":
                _invalidate_request(db, task, key)
            else:
                _drop(db, task["id"])
            if task["state"] in ("pending", "partial"):
                affected.add(task["run"])
    for rid in affected:
        Organizer._close(db, rid)
    for s in db.execute(
        "SELECT * FROM model_scopes WHERE owner=?", (owner,)
    ).fetchall():
        if batch is not None and batch != s["batch"]:
            continue
        scope = json.loads(s["selection"])
        if not scope:
            continue
        if not key:
            _stop(db, s["id"])
            scope = {}
        else:
            if edited:
                if key in scope["ids"]:
                    scope.setdefault("edited", []).append(key)
            elif key in scope.get("edited", ()):
                scope["edited"].remove(key)
            for field in ("ids", "exclude", "known"):
                if key in scope[field]:
                    scope[field].remove(key)
            stamp = scope["pinned"].pop(key, None)
            scope.get("copies", {}).pop(key, None)
            for copies in scope.get("copies", {}).values():
                if key in copies:
                    copies.remove(key)
            basis = scope.get("basis", {}).pop(key, None)
            if dest and stamp and basis and basis[0] == pair[dest]["semantic"]:
                # Link a single final item in the transaction adopting it.
                # Other groups from this batch may be adopted much later.
                scope.setdefault("adopted", {})[dest] = [
                    *basis,
                    pair[dest]["base"],
                    stamp,
                ]
            scope.get("adopted", {}).pop(key, None)
            if "unreviewed" in scope:
                scope["unreviewed"] = {
                    u: pair
                    for u, pair in scope["unreviewed"].items()
                    if key not in pair
                }
        db.execute(
            "UPDATE model_scopes SET selection=? WHERE id=?", (encode(scope), s["id"])
        )


def purge(db, owner, mid):
    _remove(db, owner, "m:" + mid)


def purge_batch(db, owner, batch, item=None, *, edited=False, adopted=None):
    _remove(
        db, owner, "d:" + item if item else None, batch, edited=edited, adopted=adopted
    )


def _stop(db, sid, retain=None):
    saved = []
    if retain:
        for row in db.execute("SELECT * FROM model_advice WHERE scope=?", (sid,)):
            if all(
                key in retain and retain[key]["stamp"] == stamp
                for key, stamp in json.loads(row["refs"]).items()
            ):
                saved.append(row)
    db.execute("DELETE FROM model_advice WHERE scope=?", (sid,))
    db.execute("UPDATE model_scopes SET state='revoked',due=NULL WHERE id=?", (sid,))
    db.execute(
        "UPDATE model_runs SET state='cancelled' WHERE scope=? AND state <> 'done'",
        (sid,),
    )
    for row in db.execute(
        TASKS + " WHERE s.id=? AND t.refs IS NOT NULL", (sid,)
    ).fetchall():
        _drop(db, row["id"])
    return saved


def disable(db, owner):
    """Called inside the same transaction as account/authority revocation."""
    weekly.disable(db, owner)
    for row in db.execute(
        "SELECT id FROM model_scopes WHERE owner=? AND state='active'", (owner,)
    ).fetchall():
        _stop(db, row["id"])


def _membership(db, owner):
    if db.execute("SELECT 1 FROM sqlite_master WHERE name='members'").fetchone():
        member = db.execute(
            "SELECT generation FROM members WHERE owner=? AND enabled=1", (owner,)
        ).fetchone()
        return member[0] if member else None
    if db.execute("SELECT 1 FROM sqlite_master WHERE name='domain'").fetchone():
        return db.execute("SELECT epoch FROM domain").fetchone()[0]
    return 0  # Standalone Hub with no connected identity service.


def _attempted(db, tid):
    db.execute(
        """INSERT OR REPLACE INTO model_checks(owner,unit,task)
           SELECT owner,unit,task FROM model_coverage WHERE task=?""",
        (tid,),
    )


def set_monthly(hub, owner, old, monthly):
    require(
        type(old) is type(monthly) is int and 0 < monthly <= 10**12,
        "invalid_budget",
        400,
    )
    o = hub.organizer
    require(o and owner == o.owner, "model_unavailable", 409)
    with hub.db(True) as db:
        require(_membership(db, owner) is not None, "account_unavailable")
        # Replace just as approve() does. The fresh rowid invalidates open
        # quotes even when the owner later restores the original amount.
        require(
            db.execute(
                """INSERT OR REPLACE INTO model_accounts
                   SELECT owner,account,? FROM model_accounts
                   WHERE owner=? AND account=? AND monthly=?""",
                (monthly, owner, o.account, old),
            ).rowcount,
            "stale_budget",
            409,
        )


def _catalog(db, owner, batch="", *, only=None):
    """Build local references from current ordinary, effective material only."""
    from . import deepseek

    rows = []
    sql = "SELECT * FROM memories WHERE owner=? AND sensitive=0"
    params = [owner]
    draft_ids = None
    if only is not None:
        # At the send and receipt boundaries only resolve this small request.
        ids = [k[2:] for k in only if k.startswith("m:")]
        draft_ids = [k[2:] for k in only if k.startswith("d:")]
        sql += " AND id IN (" + ",".join("?" for _ in ids) + ")" if ids else " AND 0"
        params.extend(ids)
    for m in db.execute(sql + " ORDER BY rowid", params):
        if memory.effective(db, m):
            info = memory.details(db, m["id"])
            rows.append(
                (
                    "m:" + m["id"],
                    dict(m, base=info["base"]),
                    info["scene"],
                    [m["version"], info["revision"]],
                )
            )
    if batch:
        for d in consolidation.materials(db, owner, batch, only=draft_ids):
            rows.append(("d:" + d["id"], d, d["scene"] or "", d["revision"]))
    out = {}
    for key, row, scene, rev in rows:
        content = {"topic": row["topic"], "value": row["value"], "scene": scene or ""}
        shared = memory.sharing(
            db,
            owner,
            row["collection"],
            row["id"] if key.startswith("m:") else row.get("target_id"),
        )
        audience = sorted((k, v["rights"]) for k, v in shared.items() if v["rights"])
        grants = [(k, rights, shared[k]["rev"]) for k, rights in audience]
        semantic = digest(encode(content))
        out[key] = {
            "content": content,
            "collection": row["collection"],
            "allowed": deepseek.safe(**content),
            "audience": digest(encode([row["collection"], audience])),
            "semantic": semantic,
            "base": digest(encode([row["collection"], memory.normal(row["base"])])),
            "stamp": digest(encode([rev, semantic, row["collection"], grants])),
        }
    return out


def _selected(catalog, scope):
    result = {}
    for k, m in catalog.items():
        future = (
            k.startswith("m:")
            and scope["future"]
            and k not in scope["known"]
            and m["collection"] in scope["collections"]
        )
        if (k in scope["ids"] or future) and k not in scope["exclude"] and m["allowed"]:
            if scope["pinned"] and scope["pinned"].get(k) != m["stamp"]:
                continue
            result[k] = m
    return result


def _current(db, owner, s, refs):
    if not refs:
        return None
    catalog = _catalog(db, owner, s["batch"], only=refs)
    selected = _selected(catalog, json.loads(s["selection"]))
    if any(
        k not in selected or selected[k]["stamp"] != stamp for k, stamp in refs.items()
    ):
        return None
    return {k: selected[k] for k in refs}


def suspected(db, owner, mid, topic):
    for a in db.execute(
        ADVICE
        + " WHERE s.owner=? AND a.state IN ('open','defer') AND s.state IN ('active','done')",
        (owner,),
    ):
        refs = json.loads(a["refs"])
        if "m:" + mid not in refs:
            continue
        current = _current(db, owner, a, refs)
        if current and any(
            memory.normal(v["content"]["topic"]) == memory.normal(topic)
            for k, v in current.items()
            if k != "m:" + mid
        ):
            return True
    return False


def _prepare(current, pairs):
    from .deepseek import prepare

    return prepare(
        [m["content"] for m in current.values()],
        [tuple(p) for p in pairs],
        structured=True,
    )


def _chunk(selected, units):
    ids = list(dict.fromkeys(k for left, right, _ in units for k in (left, right)))
    refs = {k: selected[k]["stamp"] for k in ids}
    pairs = [(ids.index(a), ids.index(b)) for a, b, _ in units]
    try:
        prepared = _prepare({k: selected[k] for k in ids}, pairs)
    except ValueError as exc:
        if str(exc) != "input_too_large":
            raise
        if len(units) == 1:
            yield refs, pairs, [units[0][2]], None
        else:
            n = len(units) // 2
            yield from _chunk(selected, units[:n])
            yield from _chunk(selected, units[n:])
    else:
        yield refs, pairs, [unit for _, _, unit in units], prepared.reserve


def _copy_key(item):
    # Different rules may use identical text and scene labels. Keep the
    # import bucket's underlying topic in the local key, never in the wire.
    return item["audience"], item["semantic"], item["base"]


def _representatives(batch, selected):
    if not batch:
        return selected
    # The same ordinary preference may arrive from multiple devices. Keep
    # provenance locally. Prefer a draft so findings route to its import group.
    representatives = {}
    for k, item in selected.items():
        key = _copy_key(item)
        if key not in representatives or (
            k.startswith("d:") and representatives[key].startswith("m:")
        ):
            representatives[key] = k
    return {k: selected[k] for k in representatives.values()}


def _unit(batch, selected, left, right):
    # An identical draft may take the place of an excluded representative.
    # Its source device is not new evidence or a reason to pay twice.
    def identity(k):
        item = selected[k]
        return ("d:" + item["base"] if k.startswith("d:") else k, item["semantic"])

    return digest(encode([batch, sorted(identity(k) for k in (left, right))]))


def _proof(selected, left, right):
    return digest(encode(sorted([selected[left]["stamp"], selected[right]["stamp"]])))


def _import_receipts(db, owner, selected, covered):
    """Project one-off comparisons onto their adopted operands, never consent.

    The original charge stays on the import task. Only look up pairs which
    the current weekly scope itself permits. The two drafts can be adopted
    separately and either side may already have been a live item.
    """
    for s in db.execute(
        """SELECT batch,selection,state FROM model_scopes
           WHERE owner=? AND batch<>'' AND json_type(selection,'$.adopted')='object'
           ORDER BY rowid DESC""",
        (owner,),
    ):
        spec = json.loads(s["selection"])
        operands = {}
        valid = set()
        for key, (content, audience, base, stamp) in spec["adopted"].items():
            item = selected.get(key)
            if item and item["semantic"] == content and item["base"] == base:
                operands["d:" + key] = {**item, "stamp": stamp}
                if item["audience"] == audience:
                    valid.add(key)
        drafts = list(operands)
        if not drafts:
            continue
        old = []
        for key, (content, audience) in spec.get("basis", {}).items():
            if key.startswith("m:") and key in selected and key not in spec["adopted"]:
                item = selected[key]
                if item["semantic"] == content:
                    old.append(key)
                    operands[key] = item
                    if (
                        item["audience"] == audience
                        and item["stamp"] == spec["pinned"][key]
                    ):
                        valid.add(key)
        for a, b in itertools.chain(
            itertools.combinations_with_replacement(drafts, 2),
            itertools.product(drafts, old),
        ):
            left, right = a[2:], b.removeprefix("d:")
            dest = _unit("", selected, left, right)
            if dest in covered:
                continue
            receipt = covered.get(_unit(s["batch"], operands, a, b))
            if not receipt:
                continue
            tid, proof, resolved, settled = receipt
            # A separately approved retry can finish just one failed pair.
            # Verify the exact original operands, allowing successful groups
            # from the preceding request to retain their checked receipts.
            accepted = (
                resolved
                and settled
                and s["state"] in ("active", "done")
                and proof == _proof(operands, a, b)
                and left in valid
                and right in valid
            )
            # Invalid/partial attempts still need an explicit paid retry.
            covered[dest] = (tid, None, accepted, settled)


def plan(db, owner, batch, selected, *, unreviewed=None, preview=False, retry=None):
    """Separate already attempted units from comparisons with a usable result."""
    from .deepseek import MAX_GROUPS, MAX_ITEMS

    # A replacement quote cancels pending requests, but must not forget a
    # previous paid attempt behind a pending retry.
    sql = """SELECT c.unit,t.id,
           CASE WHEN x.task=t.id AND (x.advice IS NULL OR a.id IS NOT NULL) THEN x.proof END,
           x.task=t.id AND x.proof IS NOT NULL AND (x.advice IS NULL OR a.state='keep'),
           t.cost IS NOT NULL AND t.state NOT IN ('unknown','usage_mismatch')
               AND coalesce(t.problem,'')!='billing_mismatch'
           FROM model_coverage c JOIN model_tasks current ON current.id=c.task
           LEFT JOIN model_checks x ON x.owner=c.owner AND x.unit=c.unit
           JOIN model_tasks t ON t.id=CASE WHEN ? AND current.state='pending' THEN x.task ELSE c.task END
           LEFT JOIN model_advice a ON a.id=x.advice WHERE c.owner=?"""
    covered = {r[0]: r[1:] for r in db.execute(sql, (preview, owner))}
    if not batch and covered:
        _import_receipts(db, owner, selected, covered)
    groups = {}
    for key, m in _representatives(batch, selected).items():
        groups.setdefault(m["audience"], []).append(key)
    if batch and unreviewed is not None and covered:
        # A grant change can separate a previously compared pair. Carry an
        # outstanding finding forward locally without ever regrouping or
        # retrying materials that no longer have compatible visibility.
        for lhs, rhs in itertools.combinations(groups.values(), 2):
            for left, right in itertools.product(lhs, rhs):
                if not (left.startswith("d:") or right.startswith("d:")):
                    continue
                unit = _unit(batch, selected, left, right)
                attempt = covered.get(unit)
                if attempt and not attempt[2]:
                    unreviewed[unit] = sorted((left, right))
    for keys in groups.values():
        blocks = (
            [keys]
            if len(keys) <= MAX_ITEMS
            else list(itertools.batched(keys, MAX_ITEMS // 2))
        )
        for i, block in enumerate(blocks):
            for j in range(i, len(blocks)):
                pairs = (
                    itertools.combinations_with_replacement(block, 2)
                    if i == j
                    else itertools.product(block, blocks[j])
                )
                units = []
                for left, right in pairs:
                    if batch and not (left.startswith("d:") or right.startswith("d:")):
                        continue
                    unit = _unit(batch, selected, left, right)
                    attempt = covered.get(unit)
                    if batch and not attempt and covered:
                        # Older releases keyed drafts by row ID. Never let
                        # upgrading alone replay an already billed request.
                        previous = sorted(
                            (k, selected[k]["semantic"]) for k in (left, right)
                        )
                        attempt = covered.get(digest(encode([batch, previous])))
                    if not attempt:
                        units.append((left, right, unit))
                        continue
                    task, proof, resolved, settled = attempt
                    # A change to metadata is not new evidence for a verified
                    # comparison that returned no advice or was dismissed.
                    if resolved or proof == _proof(selected, left, right):
                        continue
                    if (
                        retry is not None
                        and settled
                        and (preview or retry.get(unit) == task)
                    ):
                        retry[unit] = task
                        units.append((left, right, unit))
                    elif unreviewed is not None:
                        # A previous failed or in-flight attempt is not a
                        # clean comparison. Only the explicit retry may send.
                        unreviewed[unit] = sorted({left, right})
                for chunk in itertools.batched(units, MAX_GROUPS):
                    yield from _chunk(selected, chunk)


def _month(t):
    return datetime.fromtimestamp(t, BILLING_ZONE).strftime("%Y-%m")


def _spent(db, owner, month, run=None):
    sql = """SELECT coalesce(sum(coalesce(t.cost,t.reserved)),0) FROM model_tasks t
     JOIN model_runs r ON t.run=r.id JOIN model_scopes s ON s.id=r.scope
     WHERE s.owner=? AND """
    return db.execute(
        sql + ("r.id=?" if run else "t.month=?"), (owner, run or month)
    ).fetchone()[0]


def _advice(db, owner, ident=None):
    cache = {}
    rows = db.execute(
        ADVICE
        + """ WHERE s.owner=? AND s.state IN ('active','done')
      AND a.state IN ('open','defer') AND (? IS NULL OR a.id=?)""",
        (owner, ident, ident),
    )
    for row in rows:
        refs = json.loads(row["refs"])
        key = row["batch"], row["selection"]
        if key not in cache:
            cache[key] = _selected(
                _catalog(db, owner, row["batch"]), json.loads(row["selection"])
            )
        items = cache[key]
        if any(
            k not in items or items[k]["stamp"] != stamp for k, stamp in refs.items()
        ):
            continue
        suggestion = json.loads(row["suggestion"])
        values = [dict(items[k]["content"], key=k) for k in refs]

        def quote(q, values=values):
            return values[q["item"]][q["field"]][q["start"] : q["end"]]

        yield {
            "id": row["id"],
            "batch": row["batch"],
            "relation": suggestion["relation"],
            "rule_reason": ambiguity.describe(suggestion.get("rule")),
            "items": values,
            "quotes": [quote(q) for q in suggestion["evidence"]],
            "condition": quote(suggestion["condition"])
            if suggestion.get("condition")
            else "",
            "state": row["state"],
            "until": row["until"],
        }


def _record(db, task, scope, refs, suggestion):
    # Store only the referenced members and offsets; no response prose.
    indices = suggestion["items"]
    keys = list(refs)
    mapping = {keys[i]: refs[keys[i]] for i in indices}

    def local(q):
        return {**q, "item": indices.index(q["item"])}

    item = {
        "relation": suggestion["relation"],
        "evidence": [local(q) for q in suggestion["evidence"]],
    }
    if "condition" in suggestion:
        item["condition"] = local(suggestion["condition"])
    if "rule" in suggestion:
        item["rule"] = suggestion["rule"]
    ident = uid()
    db.execute(
        "INSERT INTO model_advice VALUES(?,?,?,?,?,'open',NULL)",
        (ident, task, scope, json.dumps(mapping), encode(item)),
    )
    return ident


def _partition(db, task, materials, pairs, failed):
    # A single bill covers all comparisons. Only validated groups count as
    # reviewed. The remaining units stay claimed, even across weekly runs.
    keys = list(materials)
    valid = []
    for i, j in pairs:
        code = failed.get(tuple(sorted((i, j))))
        if code:
            unit = _unit(task["batch"], materials, keys[i], keys[j])
            db.execute(
                "INSERT INTO model_failures VALUES(?,?,?,?,?)",
                (task["id"], unit, keys[i], keys[j], code),
            )
        else:
            valid.append((i, j))
    db.execute("UPDATE model_tasks SET pairs=? WHERE id=?", (encode(valid), task["id"]))


def _failures(db, task, selected):
    refs = json.loads(task["refs"])
    live, stale = [], 0
    for unit, left, right in db.execute(
        "SELECT unit,lhs,rhs FROM model_failures WHERE task=? ORDER BY rowid",
        (task["id"],),
    ):
        if any(
            k not in selected or selected[k]["stamp"] != refs[k] for k in (left, right)
        ):
            stale += 1
        else:
            live.append((unit, left, right))
    return live, stale


def invalidated_drafts(db, owner, batch):
    """A changed permission or revision invalidates evidence, not the need to review.

    Only the latest selection for each draft counts. A genuine correction of
    an old memory retires that comparison; a changed alias alone does not.
    """
    catalog = None
    seen = set()
    for s in db.execute(
        """SELECT id,selection FROM model_scopes WHERE owner=? AND batch=?
        AND state IN ('active','done') ORDER BY rowid DESC""",
        (owner, batch),
    ):
        spec = json.loads(s["selection"])
        if catalog is None:
            catalog = _catalog(db, owner, batch)
        stale = set(spec.get("edited", []))
        basis = spec.get("basis", {})
        changed = set()
        for k, (content, audience) in basis.items():
            item = catalog.get(k)
            if not item or (
                item["stamp"] != spec["pinned"][k] and item["semantic"] == content
            ):
                if k.startswith("d:"):
                    stale.add(k)
                else:
                    changed.add(audience)
        stale.update(
            k for k, (_, a) in basis.items() if k.startswith("d:") and a in changed
        )
        for k in sorted(stale - seen):
            yield k[2:], s["id"]
        seen.update(spec["ids"])
        seen.update(stale)


def awaiting(db, scope):
    """Block bulk adoption only for drafts still awaiting a result."""
    selection = json.loads(scope["selection"])
    if scope["due"] is not None:
        return set(selection["ids"])
    waiting = set()
    selected = None
    for task in db.execute(
        TASKS + " WHERE r.scope=? AND t.refs IS NOT NULL AND t.state!='ok'",
        (scope["id"],),
    ):
        if task["state"] == "partial":
            if selected is None:
                selected = _selected(
                    _catalog(db, task["owner"], task["batch"]), selection
                )
            live, _ = _failures(db, task, selected)
            waiting.update(k for _, a, b in live for k in (a, b))
        else:
            waiting.update(json.loads(task["refs"]))
    return waiting


def _retry_selection(db, task, scope):
    refs = json.loads(task["refs"])
    if task["state"] != "partial":
        return refs, task["pairs"], [], 0
    selected = _selected(
        _catalog(db, scope["owner"], scope["batch"], only=refs),
        json.loads(scope["selection"]),
    )
    live, stale = _failures(db, task, selected)
    require(live, "changed_material" if stale else "already_retried", 409)
    keys = list(dict.fromkeys(k for _, a, b in live for k in (a, b)))
    pairs = [(keys.index(a), keys.index(b)) for _, a, b in live]
    return {k: refs[k] for k in keys}, encode(pairs), [u for u, _, _ in live], stale


def review_advice(hub, owner, ident, action, until=None):
    require(action in ("keep", "defer", "open"), "invalid_action", 400)
    with hub.db(True) as db:
        require(next(_advice(db, owner, ident), None), "stale_review", 409)
        db.execute(
            "UPDATE model_advice SET state=?,until=? WHERE id=?", (action, until, ident)
        )


def revoke(hub, owner, sid):
    with hub.db(True) as db:
        require(
            db.execute(
                "SELECT 1 FROM model_scopes WHERE owner=? AND id=?", (owner, sid)
            ).fetchone()
        )
        _stop(db, sid)


def settle(hub, owner, tid, cost):
    require(type(cost) is int and 0 <= cost <= 10**12, "invalid_cost", 400)
    with hub.db(True) as db:
        t = db.execute(TASKS + " WHERE s.owner=? AND t.id=?", (owner, tid)).fetchone()
        require(
            t and t["state"] in ("unknown", "settled", "usage_mismatch"),
            "not_unsettled",
            409,
        )
        if t["state"] == "settled" and t["problem"] != "billing_mismatch":
            require(t["cost"] == cost, "already_settled", 409)
            return
        db.execute(
            "UPDATE model_tasks SET state='settled',cost=?,problem=NULL WHERE id=?",
            (cost, tid),
        )
        db.execute(
            "UPDATE model_runs SET state='partial' WHERE id=? AND state IN ('unknown','usage_mismatch')",
            (t["run"],),
        )


def paused(db, owner):
    return bool(
        db.execute(
            TASKS
            + """ WHERE s.owner=? AND
        (t.state IN ('unknown','usage_mismatch') OR t.problem='billing_mismatch') LIMIT 1""",
            (owner,),
        ).fetchone()
    )


class Organizer:
    def __init__(self, hub, owner, account, client, clock=time.time):
        from .deepseek import MODEL

        self.hub, self.owner, self.account, self.model = (
            hub,
            clean(owner),
            clean(account, 64),
            MODEL,
        )
        self.client, self.clock = client, clock
        self.worker = uid()
        self._key = secrets.token_bytes(32)
        self._wake = None
        self._loop = None
        self.error = ""

    def _sign(self, value):
        return hmac.digest(self._key, encode(value).encode(), "sha256").hex()

    def preview_console(self, *, monthly=None, **selection):
        """Only the first quote sets a monthly ceiling. Later changes are explicit."""
        return self.preview(monthly=monthly, cap=None, _console=True, **selection)

    def preview(
        self,
        *,
        batch="",
        ids=(),
        collections=(),
        future=False,
        exclude=(),
        retry_unreviewed=False,
        cap,
        monthly,
        _console=False,
    ):
        require(not batch or not (future or collections), "invalid_scope", 400)
        require(not future or collections, "select_collection", 400)
        with self.hub.db() as db:
            owner = self.owner
            require(_membership(db, owner) is not None, "account_unavailable")
            if _console:
                account = db.execute(
                    "SELECT * FROM model_accounts WHERE owner=?", (owner,)
                ).fetchone()
                if account:
                    require(account["account"] == self.account, "account_changed", 409)
                    require(
                        monthly is None or monthly == account["monthly"],
                        "monthly_change_required",
                        409,
                    )
                    monthly = account["monthly"]
                previous = db.execute(
                    """SELECT cap FROM model_scopes WHERE owner=? AND batch=?
                       AND state IN ('active','done') ORDER BY rowid DESC LIMIT 1""",
                    (owner, batch),
                ).fetchone()
                cap = (
                    min(monthly, previous[0])
                    if previous and type(monthly) is int
                    else monthly
                )
            require(
                type(cap) is type(monthly) is int and 0 < cap <= monthly <= 10**12,
                "invalid_budget",
                400,
            )
            catalog = _catalog(db, owner, batch)
            groups = sorted(set(collections))
            available = {m["collection"] for m in catalog.values()}
            if _console and future:
                available.add("个人")
            require(
                set(groups) <= available,
                "invalid_collection",
                400,
            )
            chosen = set(ids) | {
                k for k, m in catalog.items() if m["collection"] in groups
            }
            require((chosen | set(exclude)) <= catalog.keys(), "unknown_material", 409)
            chosen -= set(exclude)
            pinned = {k: catalog[k]["stamp"] for k in chosen} if batch else {}
            scope = {
                "ids": sorted(chosen),
                "collections": groups,
                "exclude": sorted(set(exclude)),
                "future": bool(future),
                "known": [
                    "m:" + r[0]
                    for r in db.execute(
                        "SELECT id FROM memories WHERE owner=?", (owner,)
                    )
                ]
                if future
                else [],
                "pinned": pinned,
            }
            eligible = _selected(catalog, scope)
            scope["ids"] = sorted(eligible)
            if batch:
                scope["basis"] = {
                    k: [v["semantic"], v["audience"]] for k, v in eligible.items()
                }
                paired = {}
                for v in eligible.values():
                    paired.setdefault(v["audience"], set()).add(_copy_key(v))
                scope["paired"] = sorted(k for k, v in paired.items() if len(v) > 1)
                first = {}
                for key, item in eligible.items():
                    if key.startswith("d:"):
                        rep = first.setdefault(_copy_key(item), key)
                        if rep != key:
                            scope.setdefault("copies", {}).setdefault(rep, []).append(
                                key
                            )
            require(
                (_console and future)
                or (
                    eligible
                    and (not batch or any(k.startswith("d:") for k in eligible))
                ),
                "no_eligible_items",
                400,
            )
            history = self._generation(db)
            unreviewed = {}
            retry = {} if retry_unreviewed else None
            scheduled = set()
            costs = []
            for refs, _, _, cost in plan(
                db,
                owner,
                batch,
                eligible,
                unreviewed=unreviewed,
                preview=True,
                retry=retry,
            ):
                costs.append(cost)
                if cost is not None:
                    scheduled.update(refs)
            if retry:
                scope["retry"] = retry
            remaining = max(0, monthly - _spent(db, owner, _month(self.clock())))
            left = min(cap, remaining)
            covered = 0
            for cost in costs:
                if cost is not None:
                    if left < cost:
                        break
                    left -= cost
                    covered += 1
            payload = {
                "batch": batch,
                "selection": scope,
                "cap": cap,
                "monthly": monthly,
                "stamps": {k: v["stamp"] for k, v in eligible.items()},
                "generation": history,
            }
            distinct = _representatives(batch, eligible)
            return {
                "proof": self._sign(payload),
                "payload": payload,
                "items": [r["content"] for r in distinct.values()],
                "scheduled": [k in scheduled for k in distinct],
                "duplicates": len(eligible) - len(distinct),
                "local": len(chosen) - len(eligible),
                "requests": len(costs) - costs.count(None),
                "oversize": costs.count(None),
                "unreviewed": len(unreviewed),
                "retry_count": len(retry or ()),
                "covered": covered,
                "reserve": sum(c or 0 for c in costs),
                "remaining": remaining,
                "cap": cap,
            }

    def _generation(self, db):
        # Another authorization can use the same monthly budget while this
        # preview is open. Claims and settlements need not change scope state.
        # Bind the quote to that owner's work and comparison receipts only.
        inputs = (
            "SELECT rowid,account,monthly FROM model_accounts WHERE owner=?",
            "SELECT id,state,selection,cap,due FROM model_scopes WHERE owner=? ORDER BY id",
            """SELECT t.id,t.state,t.month,t.reserved,t.cost,t.problem
               FROM model_tasks t JOIN model_runs r ON r.id=t.run
               JOIN model_scopes s ON s.id=r.scope WHERE s.owner=? ORDER BY t.id""",
            """SELECT c.unit,c.task,x.task,x.proof,a.id,a.state FROM model_coverage c
               LEFT JOIN model_checks x ON x.owner=c.owner AND x.unit=c.unit
               LEFT JOIN model_advice a ON a.id=x.advice
               WHERE c.owner=? ORDER BY c.unit""",
        )
        return digest(
            encode(
                [
                    _month(self.clock()),
                    _membership(db, self.owner),
                    weekly.generation(db, self.owner),
                    self.account,
                    self.model,
                    *(
                        [tuple(row) for row in db.execute(sql, (self.owner,))]
                        for sql in inputs
                    ),
                ]
            )
        )

    def approve(self, payload, proof):
        require(
            hmac.compare_digest(self._sign(payload), proof), "preview_required", 409
        )
        require(self.client.ready(), "model_unavailable", 409)
        sid = uid()
        with self.hub.db(True) as db:
            owner, batch = self.owner, payload["batch"]
            require(_membership(db, owner) is not None, "account_unavailable")
            require(
                self._generation(db) == payload["generation"], "preview_required", 409
            )
            selected = _selected(_catalog(db, owner, batch), payload["selection"])
            require(
                {k: v["stamp"] for k, v in selected.items()} == payload["stamps"],
                "changed_material",
                409,
            )
            now = int(self.clock())
            due = now if batch else weekly.next_due(db, owner, now)
            if not batch:
                weekly.disable(db, owner)
            keep = []
            for old in db.execute(
                "SELECT id FROM model_scopes WHERE owner=? AND batch=? AND state='active'",
                (owner, batch),
            ).fetchall():
                keep.extend(_stop(db, old["id"], selected))
            acct = db.execute(
                "SELECT account FROM model_accounts WHERE owner=?", (owner,)
            ).fetchone()
            require(not acct or acct[0] == self.account, "account_changed", 409)
            db.execute(
                "INSERT OR REPLACE INTO model_accounts VALUES(?,?,?)",
                (owner, self.account, payload["monthly"]),
            )
            db.execute(
                "INSERT INTO model_scopes VALUES(?,?,?,?,?,?,?,'active',?,?)",
                (
                    sid,
                    owner,
                    self.account,
                    self.model,
                    batch,
                    encode(payload["selection"]),
                    payload["cap"],
                    due,
                    now,
                ),
            )
            db.executemany(
                "INSERT INTO model_advice VALUES(?,?,?,?,?,?,?)",
                [
                    (
                        r["id"],
                        r["task"],
                        sid,
                        r["refs"],
                        r["suggestion"],
                        r["state"],
                        r["until"],
                    )
                    for r in keep
                ],
            )
        self.wake()
        return sid

    def _enqueue(self, now):
        # Release only the unsent remainder of an older, paused weekly run.
        with self.hub.db() as db:
            due = db.execute(
                "SELECT id FROM model_scopes WHERE owner=? AND account=? AND model=? AND state='active' AND due<=? ORDER BY due LIMIT 1",
                (self.owner, self.account, self.model, now),
            ).fetchone()
            if not due or paused(db, self.owner) or _membership(db, self.owner) is None:
                return False
        with self.hub.db(True) as db:
            for held in db.execute(
                TASKS
                + " WHERE r.scope=? AND r.state<>'open' AND t.state='pending' AND s.due<=?",
                (due[0], now),
            ).fetchall():
                _drop(db, held["id"])
        # Build blocks outside the write transaction. Check the due cursor again
        # under the writer lock. References are rechecked individually at send.
        with self.hub.db() as db:
            s = db.execute(
                """SELECT * FROM model_scopes WHERE id=? AND state='active' AND due<=?""",
                (due[0], now),
            ).fetchone()
            if not s:
                return False
            scope = json.loads(s["selection"])
            catalog = _catalog(db, self.owner, s["batch"])
            selected = _selected(catalog, scope)
            stamps = {k: v["stamp"] for k, v in selected.items()}
            generation = self._generation(db)
            skipped = len(set(scope["ids"]) - selected.keys())
            unreviewed = {}
            # If every approved counterpart vanished before enqueue, do not
            # turn a comparison into a new paid singleton request.
            if s["batch"] and scope.get("paired"):
                remaining = {}
                for v in selected.values():
                    remaining.setdefault(v["audience"], set()).add(_copy_key(v))
                for k, v in list(selected.items()):
                    if (
                        v["audience"] in scope["paired"]
                        and len(remaining[v["audience"]]) == 1
                    ):
                        if k.startswith("d:"):
                            unreviewed[_unit(s["batch"], selected, k, k)] = [k]
                        del selected[k]
            retry = scope.pop("retry", {})
            tasks = list(
                plan(
                    db,
                    self.owner,
                    s["batch"],
                    selected,
                    unreviewed=unreviewed,
                    retry=retry,
                )
            )
            for refs, _, units, cost in tasks:
                if cost is None:
                    # Even the smallest permitted request was too large.
                    # The other comparisons may still be processed.
                    unreviewed[units[0]] = list(refs)
            skipped += len(unreviewed)
            if unreviewed and s["batch"]:
                scope["unreviewed"] = unreviewed
        with self.hub.db(True) as db:
            # An adoption, new comparison, authority change or budget edit
            # during planning invalidates even an apparently empty week.
            if self._generation(db) != generation:
                return False
            current = _selected(
                _catalog(db, self.owner, s["batch"]), json.loads(s["selection"])
            )
            if {k: v["stamp"] for k, v in current.items()} != stamps:
                return False
            if not db.execute(
                """UPDATE model_scopes SET due=?,selection=? WHERE id=? AND due=? AND state='active'
               AND selection=?""",
                (
                    None
                    if s["batch"]
                    else s["due"] + ((now - s["due"]) // WEEK + 1) * WEEK,
                    encode(scope),
                    s["id"],
                    s["due"],
                    s["selection"],
                ),
            ).rowcount:
                return False
            rid = uid()
            db.execute(
                "INSERT INTO model_runs VALUES(?,?,'open',?,?)",
                (rid, s["id"], now, skipped),
            )
            for refs, pairs, units, cost in tasks:
                if not cost:
                    continue
                tid = uid()
                db.execute(
                    "INSERT INTO model_tasks(id,run,state,refs,pairs) VALUES(?,?,'pending',?,?)",
                    (tid, rid, json.dumps(refs), encode(pairs)),
                )
                claimed = db.executemany(
                    """INSERT INTO model_coverage VALUES(?,?,?)
                       ON CONFLICT(owner,unit) DO UPDATE SET task=excluded.task
                       WHERE task=?""",
                    [(self.owner, u, tid, retry.get(u)) for u in units],
                )
                require(claimed.rowcount == len(units), "changed_material", 409)
            self._close(db, rid)
        return True

    @staticmethod
    def _close(db, rid):
        r = db.execute("SELECT * FROM model_runs WHERE id=?", (rid,)).fetchone()
        if r["state"] not in ("open", "partial"):
            return
        states = {
            x[0]
            for x in db.execute(
                # Explicit retries shift coverage to a new attempt. Keep old
                # charges in the ledger, but don't count their failures twice.
                """SELECT DISTINCT CASE WHEN problem='failed_requeued' THEN 'ok' ELSE state END
                   FROM model_tasks t WHERE run=?
                   AND (state='cancelled' OR EXISTS (
                     SELECT 1 FROM model_coverage c WHERE c.task=t.id))""",
                (rid,),
            )
        }
        if states & {"pending", "sending"}:
            return
        partial = bool(states - {"ok"} or r["skipped"])
        db.execute(
            "UPDATE model_runs SET state=? WHERE id=?",
            ("partial" if partial else "done", rid),
        )
        if db.execute(
            """SELECT 1 FROM model_tasks t WHERE t.run=? AND t.refs IS NOT NULL
               AND (t.state NOT IN ('ok','partial') OR EXISTS(
                 SELECT 1 FROM model_failures f WHERE f.task=t.id))""",
            (rid,),
        ).fetchone():
            return  # Only an explicit owner retry may send these comparisons.
        db.execute(
            "UPDATE model_scopes SET state='done' WHERE id=? AND batch<>'' AND state='active'",
            (r["scope"],),
        )

    def _pause(self, db, rid, state):
        db.execute(
            "UPDATE model_runs SET state=? WHERE id=? AND state='open'", (state, rid)
        )
        # A paused run keeps its exact unsent references. It cannot be
        # claimed until explicitly resumed or superseded by a later week.

    def _recover(self, now):
        with self.hub.db() as db:
            if not db.execute(
                TASKS + " WHERE s.owner=? AND t.state='sending' AND t.deadline<=?",
                (self.owner, now),
            ).fetchone():
                return
        with self.hub.db(True) as db:
            for t in db.execute(
                TASKS + " WHERE s.owner=? AND t.state='sending' AND t.deadline<=?",
                (self.owner, now),
            ).fetchall():
                _attempted(db, t["id"])
                db.execute(
                    "UPDATE model_tasks SET state='unknown',problem='expired' WHERE id=?",
                    (t["id"],),
                )
                self._pause(db, t["run"], "unknown")

    def _retire_stale(self):
        """Finish one-off runs whose last retryable comparison has expired."""
        sql = (
            TASKS
            + """ WHERE s.owner=? AND s.batch<>'' AND s.state='active'
               AND r.state='partial' AND t.state='partial' AND t.refs IS NOT NULL
               AND EXISTS (SELECT 1 FROM model_failures f WHERE f.task=t.id)"""
        )

        def obsolete(db, task):
            spec = db.execute(
                "SELECT selection FROM model_scopes WHERE id=?", (task["scope"],)
            ).fetchone()[0]
            items = _catalog(
                db, self.owner, task["batch"], only=json.loads(task["refs"])
            )
            live, stale = _failures(db, task, _selected(items, json.loads(spec)))
            return stale and not live

        with self.hub.db() as db:
            ids = [t["id"] for t in db.execute(sql, (self.owner,)) if obsolete(db, t)]
        if ids:
            with self.hub.db(True) as db:
                for tid in ids:
                    t = db.execute(sql + " AND t.id=?", (self.owner, tid)).fetchone()
                    if t and obsolete(db, t):
                        db.execute("DELETE FROM model_failures WHERE task=?", (tid,))
                        db.execute(
                            "UPDATE model_tasks SET problem='some_stale' WHERE id=?",
                            (tid,),
                        )
                        self._close(db, t["run"])

    def _claim(self):
        from .deepseek import TIMEOUT_SECONDS

        now = int(self.clock())
        self._recover(now)
        if not self.client.ready():
            return None
        self._enqueue(now)
        with self.hub.db() as db:
            t = db.execute(
                TASKS
                + """ WHERE s.owner=? AND s.account=? AND s.model=? AND s.state='active'
                 AND r.state='open' AND t.state='pending'
                 AND NOT EXISTS(SELECT 1 FROM model_tasks live WHERE live.run=r.id AND live.state='sending')
                 ORDER BY t.rowid LIMIT 1""",
                (self.owner, self.account, self.model),
            ).fetchone()
        if not t:
            self._retire_stale()
            return None
        with self.hub.db(True) as db:
            s = db.execute(
                """SELECT s.*,a.monthly FROM model_scopes s JOIN model_accounts a ON s.owner=a.owner AND s.account=a.account
               JOIN model_runs r ON r.scope=s.id JOIN model_tasks t ON t.run=r.id
               WHERE t.id=? AND t.state='pending' AND s.state='active' AND r.state='open'""",
                (t["id"],),
            ).fetchone()
            if not s or paused(db, self.owner) or _membership(db, self.owner) is None:
                return None
            # An edit may have narrowed this pending task since the read
            # transaction. Use only the mapping now held by this writer.
            t = db.execute(TASKS + " WHERE t.id=?", (t["id"],)).fetchone()
            materials = _current(db, self.owner, s, json.loads(t["refs"]))
            if not materials:
                _invalidate_request(db, t)
                self._close(db, t["run"])
                return False
            prepared = _prepare(materials, json.loads(t["pairs"]))
            now = int(self.clock())
            month = _month(now)
            if (
                prepared.reserve + _spent(db, self.owner, month) > s["monthly"]
                or prepared.reserve + _spent(db, self.owner, month, t["run"]) > s["cap"]
            ):
                self._pause(db, t["run"], "budget")
                return False
            if not self.client.ready():
                return None
            deadline = now + TIMEOUT_SECONDS + 15
            db.execute(
                """UPDATE model_tasks SET state='sending',worker=?,started=?,deadline=?,reserved=?,month=?
                         WHERE id=?""",
                (self.worker, now, deadline, prepared.reserve, month, t["id"]),
            )
            return t["id"], prepared, deadline

    def _dispatchable(self, tid, deadline):
        """Last check at the transport handoff, after the worker's lease claim."""
        with self.hub.db(True) as db:
            task = db.execute(
                TASKS
                + """ WHERE s.owner=? AND t.id=? AND t.worker=? AND t.state='sending'
                        AND t.deadline=?""",
                (self.owner, tid, self.worker, deadline),
            ).fetchone()
            if not task:
                return False
            s = db.execute(
                """SELECT s.*, a.monthly FROM model_scopes s
                JOIN model_accounts a ON s.owner=a.owner AND s.account=a.account
                JOIN model_runs r ON s.id=r.scope
                WHERE s.owner=? AND s.account=? AND s.model=? AND s.state='active'
                AND r.id=? AND r.state='open'""",
                (self.owner, self.account, self.model, task["run"]),
            ).fetchone()
            now = self.clock()
            if (
                s
                and task["refs"]
                and now < deadline
                and self.client.ready()
                and _membership(db, self.owner) is not None
                and _current(db, self.owner, s, json.loads(task["refs"]))
                and not paused(db, self.owner)
                and task["month"] == _month(now)
                and _spent(db, self.owner, task["month"]) <= s["monthly"]
                and _spent(db, self.owner, task["month"], task["run"]) <= s["cap"]
            ):
                _attempted(db, tid)
                return True
            # Nothing has reached the transport. Releasing an unsent retry
            # must restore the preceding attempt rather than erase its bill.
            db.execute(
                "UPDATE model_tasks SET state='pending',cost=0,reserved=0,problem='not_sent' WHERE id=?",
                (tid,),
            )
            if s and task["refs"]:
                _invalidate_request(db, task)
                db.execute(
                    "UPDATE model_runs SET skipped=skipped+1 WHERE id=?", (task["run"],)
                )
            else:
                _drop(db, tid)
            self._close(db, task["run"])
            return False

    def _finish(self, tid, result):
        with self.hub.db(True) as db:
            t = db.execute(
                TASKS + " WHERE t.id=? AND s.owner=? AND t.worker=?",
                (tid, self.owner, self.worker),
            ).fetchone()
            if not t:
                return
            if t["state"] == "settled":
                if result.cost is not None and t["cost"] != result.cost:
                    db.execute(
                        "UPDATE model_tasks SET problem='billing_mismatch' WHERE id=?",
                        (tid,),
                    )
                return
            if t["state"] not in ("sending", "unknown"):
                return
            _attempted(db, tid)
            state = result.status if result.cost is not None else "unknown"
            if t["state"] == "unknown" or self.clock() >= t["deadline"]:
                state = "unknown" if result.cost is None else "expired"
            if result.cost is not None and result.cost > t["reserved"]:
                state = "usage_mismatch"
            db.execute(
                "UPDATE model_tasks SET state=?,cost=?,usage=?,problem=? WHERE id=?",
                (
                    state,
                    result.cost,
                    encode(result.usage),
                    result.status if state not in ("ok", "partial") else None,
                    tid,
                ),
            )
            if state not in ("ok", "partial"):
                self._pause(db, t["run"], state)
                return
            s = db.execute(
                "SELECT * FROM model_scopes WHERE id=?", (t["scope"],)
            ).fetchone()
            refs = json.loads(t["refs"]) if t["refs"] else None
            current = (
                _current(db, self.owner, s, refs)
                if s["state"] == "active"
                and s["account"] == self.account
                and s["model"] == self.model
                and _membership(db, self.owner) is not None
                else None
            )
            if not current:
                if refs and s["state"] == "active":
                    _invalidate_request(db, t)
                db.execute(
                    "UPDATE model_tasks SET state='stale',refs=NULL,pairs=NULL WHERE id=?",
                    (tid,),
                )
            else:
                pairs = json.loads(t["pairs"])
                advice = {}
                if state == "partial":
                    _partition(db, t, current, pairs, result.failed_groups)
                for suggestion in ambiguity.review(
                    [v["content"] for v in current.values()],
                    pairs,
                    result.suggestions,
                    result.failed_groups,
                ):
                    advice[frozenset(suggestion["items"])] = _record(
                        db, tid, t["scope"], refs, suggestion
                    )
                keys = list(current)
                db.executemany(
                    """UPDATE model_checks SET proof=?,advice=? WHERE task=? AND unit=?""",
                    [
                        (
                            _proof(current, keys[i], keys[j]),
                            advice.get(frozenset((i, j))),
                            tid,
                            _unit(t["batch"], current, keys[i], keys[j]),
                        )
                        for i, j in pairs
                        if tuple(sorted((i, j))) not in result.failed_groups
                    ],
                )
            self._close(db, t["run"])

    def resume(self, rid, *, retry=""):
        """Owner only. Never release a comparison with uncertain cost."""
        with self.hub.db(True) as db:
            r = db.execute(
                """SELECT r.*,s.batch,s.state authorization FROM model_runs r JOIN model_scopes s ON s.id=r.scope
                          WHERE s.owner=? AND r.id=? AND s.account=?""",
                (self.owner, rid, self.account),
            ).fetchone()
            require(
                r
                and r["authorization"] == "active"
                and r["state"] not in ("open", "done", "cancelled", "resumed"),
                "inactive_run",
                409,
            )
            if retry:
                t = db.execute(
                    "SELECT * FROM model_tasks WHERE run=? AND id=?", (rid, retry)
                ).fetchone()
                require(
                    t
                    and t["state"]
                    in (
                        "invalid_output",
                        "partial",
                        "settled",
                        "expired",
                        "service_error",
                        "rate_limited",
                        "auth_failed",
                        "insufficient_balance",
                        "usage_mismatch",
                    )
                    and t["refs"]
                    and t["cost"] is not None,
                    "not_retryable",
                    409,
                )
                scope = db.execute(
                    "SELECT * FROM model_scopes WHERE id=?", (r["scope"],)
                ).fetchone()
                refs, pairs, units, stale = _retry_selection(db, t, scope)
                require(
                    _current(db, self.owner, scope, refs),
                    "changed_material",
                    409,
                )
                new = uid()
                db.execute(
                    "INSERT INTO model_tasks(id,run,state,refs,pairs) VALUES(?,?,'pending',?,?)",
                    (new, rid, json.dumps(refs), pairs),
                )
                if t["state"] == "partial":
                    moved = db.executemany(
                        "UPDATE model_coverage SET task=? WHERE task=? AND unit=?",
                        [(new, retry, u) for u in units],
                    ).rowcount
                    require(moved == len(units), "already_retried", 409)
                    db.execute("DELETE FROM model_failures WHERE task=?", (retry,))
                    db.execute(
                        "UPDATE model_tasks SET problem=? WHERE id=?",
                        (
                            "some_stale"
                            if stale or t["problem"] == "some_stale"
                            else "failed_requeued",
                            retry,
                        ),
                    )
                else:
                    require(
                        db.execute(
                            "UPDATE model_coverage SET task=? WHERE task=?",
                            (new, retry),
                        ).rowcount,
                        "already_retried",
                        409,
                    )
                    db.execute(
                        "UPDATE model_tasks SET refs=NULL,pairs=NULL WHERE id=?",
                        (retry,),
                    )
            require(not paused(db, self.owner), "unsettled", 409)
            require(
                db.execute(
                    "SELECT 1 FROM model_tasks WHERE run=? AND state='pending'", (rid,)
                ).fetchone(),
                "no_remaining_work",
                409,
            )
            db.execute("UPDATE model_runs SET state='open' WHERE id=?", (rid,))
        self.wake()

    async def step(self):
        job = await asyncio.to_thread(self._claim)
        if job is None:
            return False
        if job:
            tid, request, deadline = job
            if await asyncio.to_thread(self._dispatchable, tid, deadline):
                result = await self.client.send(request)
                await asyncio.to_thread(self._finish, tid, result)
        return True

    def wake(self):
        if self._loop:
            self._loop.call_soon_threadsafe(self._wake.set)

    async def _run(self):
        while True:
            self._wake.clear()
            try:
                again = await self.step()
                self.error = ""
                if again:
                    continue
            except (Fault, sqlite3.Error, ValueError, OSError) as exc:
                # Never include transport errors, private fragments or keys.
                self.error = type(exc).__name__
                logging.getLogger(__name__).error(
                    "Memory review paused (%s)", self.error
                )
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self._wake.wait(), 60)

    @contextlib.asynccontextmanager
    async def running(self):
        self._wake = asyncio.Event()
        self._loop = asyncio.get_running_loop()
        task = asyncio.create_task(self._run())
        try:
            yield
        finally:
            self._loop = None
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
