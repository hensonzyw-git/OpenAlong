"""Immutable ancestry, duplicate copies and explicit branch decisions."""

import json

from . import daily_archive
from .daily_resolution import evidence
from .store import digest, encode, now, require, uid

LIVE = """SELECT v.id AS version_id, v.work_id, v.parent_id,v.duplicate_of,d.*,s.conversation,
 s.stored_at,s.delivered_at,c.expires
 FROM daily_versions v JOIN daily_deliveries d ON v.id=d.version
 JOIN daily_snapshots s ON s.id=d.snapshot JOIN daily_conversations c ON c.id=s.conversation
 WHERE v.project=? AND v.retired=0 AND c.expires>? """
TIP = """ AND v.duplicate_of IS NULL
 AND NOT EXISTS(SELECT 1 FROM daily_versions n WHERE n.parent_id=v.id AND n.duplicate_of IS NULL)
 AND NOT EXISTS(SELECT 1 FROM daily_branch_resolutions b WHERE b.superseded_tip=v.id)"""


def one(db, a, vid):
    r = db.execute(LIVE + " AND v.id=?", (a.project, now(), vid)).fetchone()
    require(r, "version_unavailable", 404)
    return r


def tips(db, a, work):
    return list(
        db.execute(
            LIVE + TIP + " AND v.work_id=? ORDER BY v.id", (a.project, now(), work)
        )
    )


def frontier(rows):
    return digest(encode([[r["work_id"], r["version"], r["sha256"]] for r in rows]))


def summary(row, source=None, state="summary_only"):
    result = {
        k: row[k]
        for k in (
            "work_id",
            "version_id",
            "kind",
            "title",
            "filename",
            "delivered_at",
            "stored_at",
            "byte_length",
            "sha256",
        )
    }
    result.update(
        parent_version_id=row["parent_id"],
        conversation_id=row["conversation"],
        expires_at=row["expires"],
    )
    relation = "unverified"
    if source and row["source_binding"] == source:
        ref = json.loads(source)
        relation = "derived_from_verified_archive"
        result["continues_source"] = {
            "verified": True,
            "relation": relation,
            "source_version": ref["commit"],
            "source_body_sha256": ref["body_sha256"],
        }
    result["evidence"] = evidence(
        state,
        daily=True,
        version=row["version"],
        stored=row["stored_at"],
        delivered=row["delivered_at"],
        relation=relation,
    )
    return result


def difference(left, right):
    if left["title"] != right["title"]:
        return [left["title"], right["title"]]
    x, y = left["body"], right["body"]
    index = next(
        (i for i, (a, b) in enumerate(zip(x, y)) if a != b), min(len(x), len(y))
    )
    return [s[max(0, index - 24) : index + 72] for s in (x, y)]


def describe(a, rows):
    result = {
        "branch_state": "branched"
        if len(rows) > 1
        else "current"
        if rows
        else "historical",
        "tip_ids": [r["version"] for r in rows],
    }
    if len(rows) > 1:
        result.update(
            frontier_proof=a.proof("frontier", frontier(rows)),
            difference=difference(*rows[:2]),
        )
    return result


def search(db, a, args, source):
    filters = {
        k: v for k, v in args.items() if k not in ("cursor", "archive_match_proof")
    }
    key = digest(encode([filters, source]))
    start = 0
    if args.get("cursor"):
        bound, start = a.open("search", args["cursor"])
        require(bound == key)
    q = args.get("query", "").casefold().split()
    candidates = {}
    for row in db.execute(
        LIVE + " ORDER BY s.stored_at DESC,v.rowid DESC", (a.project, now())
    ):
        if args.get("work_id", row["work_id"]) != row["work_id"]:
            continue
        if (
            not args.get("from_time", 0)
            <= row["stored_at"]
            <= args.get("to_time", now())
        ):
            continue
        text = (row["title"] + " " + row["body"]).casefold()
        if all(t in text for t in q) or (source and row["source_binding"] == source):
            candidates.setdefault(row["work_id"], row)
    items = []
    representatives = []
    for work, hit in candidates.items():
        rows = tips(db, a, work)
        representatives.append((rows or [hit])[0])
        extra = describe(a, rows)
        for r in rows or [hit]:
            items.append(dict(summary(r, source), **extra))
    items.sort(key=lambda r: "continues_source" not in r)
    result = {
        "matches": items[start : start + 20],
        "coverage_state": "authorized_daily_only",
        "next_cursor": None,
    }
    if start + 20 < len(items):
        result["next_cursor"] = a.proof("search", [key, start + 20])
    if len(representatives) > 1 and "read" in a.rights:
        result["difference"] = difference(*representatives[:2])
    if "read" not in a.rights:
        for r in result["matches"]:
            r.pop("difference", None)
    return result


def read(db, a, args, source):
    r = one(db, a, args["version_id"])
    base = [r["work_id"], r["version"], r["sha256"]]
    start = 0
    if args.get("cursor"):
        version, start = a.open("chunk", args["cursor"])
        require(version == base)
    body = r["body"].encode()[start : start + 32768].decode("utf-8", "ignore")
    end = start + len(body.encode())
    last = end == r["byte_length"]
    result = summary(r, source, "complete" if last else "partial")
    result.update(describe(a, tips(db, a, r["work_id"])))
    if r["version"] not in result["tip_ids"]:
        result["branch_state"] = "historical"
    result.update(
        body=body,
        start_byte=start,
        end_byte=end,
        chunk_sha256=digest(body),
        next_cursor=None,
    )
    if last:
        result["base_proof"] = a.proof("base", base, until=r["expires"])
    else:
        result["next_cursor"] = a.proof("chunk", [base, end], until=r["expires"])
    return result


def baseline(db, a, proof):
    work, vid, sha = a.open("base", proof)
    row = one(db, a, vid)
    require(work == row["work_id"] and sha == row["sha256"])
    return row


def choose(messages, index):
    require(
        type(index) is int
        and 0 <= index < len(messages)
        and messages[index]["role"] == "user",
        "invalid_choice",
        400,
    )


def ancestors(db, project, work, parent):
    # Retired nodes still link the chain, but only LIVE deliveries can match.
    parents = dict(
        db.execute(
            "SELECT id,parent_id FROM daily_versions WHERE project=? AND work_id=?",
            (project, work),
        )
    )
    chain = set()
    while parent is not None:
        chain.add(parent)
        parent = parents[parent]
    return chain


def insert(db, a, endpoints, d, messages, snap, anchor, stored):
    work, vid = uid(), uid()
    parent = duplicate = source = None
    superseded = []
    if d["intent"] == "continue_archive":
        source = daily_archive.binding(db, a, endpoints, d["source_proof"], copy=True)
    elif d["intent"] != "new":
        p = baseline(db, a, d["base_proof"])
        work, parent, source = p["work_id"], p["version"], p["source_binding"]
        current = tips(db, a, work)
        ids = {r["version"] for r in current}
        if d["intent"] == "restore_content":
            old = baseline(db, a, d["restore_source_proof"])
            choose(messages, d["choice_message"])
            require(
                old["work_id"] == work
                and old["version"] != parent
                and ids == {parent}
                and old["body"] == d["body"],
                "invalid_restore",
                409,
            )
        else:
            chain = ancestors(db, a.project, work, parent)
            for row in db.execute(
                LIVE + " AND v.work_id=? AND d.sha256=? AND v.duplicate_of IS NULL",
                (a.project, now(), work, digest(d["body"])),
            ):
                if row["version"] in chain and all(
                    row[k] == d.get(k) for k in ("title", "kind", "filename", "body")
                ):
                    duplicate = row["version"]
                    break
            if resolution := d.get("resolution"):
                choose(messages, resolution["choice_message"])
                superseded = resolution["superseded_tips"]
                require(
                    not duplicate
                    and parent in ids
                    and parent == resolution["selected_version"]
                    and ids - {parent} == set(superseded)
                    and frontier(current)
                    == a.open("frontier", resolution["frontier_proof"]),
                    "branch_changed",
                    409,
                )
            else:
                require(len(ids) <= 1 or duplicate, "branch_changed", 409)
    db.execute(
        "INSERT INTO daily_versions VALUES(?,?,?,?,?,?,0)",
        (vid, a.project, work, parent, duplicate, stored),
    )
    db.execute(
        "INSERT INTO daily_deliveries VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
        (
            uid(),
            snap,
            vid,
            d["slot"],
            d["kind"],
            d["title"],
            d.get("filename"),
            d["body"],
            len(d["body"].encode()),
            digest(d["body"]),
            encode(anchor),
            source,
        ),
    )
    for other in superseded:
        db.execute("INSERT INTO daily_branch_resolutions VALUES(?,?)", (vid, other))
    if superseded:
        require(
            [r["version"] for r in tips(db, a, work)] == [vid], "branch_changed", 409
        )
