"""Immutable ancestry, duplicate copies and explicit branch decisions."""

import json

from . import daily_archive, daily_retrieval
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


def role(row):
    return json.loads(row["anchor"]).get("delivery_role")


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
    if declared := role(row):
        result["delivery_role"] = declared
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


def _message_location(a, row):
    if "context" in a.rights and row["kind"] != "answer":
        return {"delivery_message_seq": json.loads(row["anchor"])["seq"]}
    return {}


def search(db, a, args, source):
    filters = {
        k: v for k, v in args.items() if k not in ("cursor", "archive_match_proof")
    }
    # Bind both the filter and the ranked frontier. A new delivery must not
    # silently move an unread item behind the cursor.
    key = digest(encode(["retrieval-v1", filters, source]))
    start = 0
    if args.get("cursor"):
        page = a.open("search", args["cursor"])
        require(len(page) == 3 and page[0] == key, "search_changed", 409)
        start = page[2]
    query = daily_retrieval.parse(args.get("query", ""))
    candidates = {}
    cutoff = now()
    for row in db.execute(
        LIVE + " ORDER BY s.stored_at DESC,v.rowid DESC", (a.project, cutoff)
    ):
        work = row["work_id"]
        if args.get("work_id", work) != work:
            continue
        if (
            not args.get("from_time", 0)
            <= row["stored_at"]
            <= args.get("to_time", cutoff)
        ):
            continue
        match = daily_retrieval.rank(query, row, role(row))
        if source and row["source_binding"] == source:
            match = (300, "archive")
        if match is None:
            continue
        # Retain evidence for each matching version, including renamed ancestors.
        candidates.setdefault(work, {})[row["version"]] = (match, row)
    groups = []
    for work, hits in candidates.items():
        rows = tips(db, a, work)
        best, hit = max(hits.values(), key=lambda h: h[0][0])
        if query.literal and rows:
            # Do not promote a work solely because a historical title scored
            # higher than a current match. Keep all tips of a branch together.
            current = [hits[r["version"]][0][0] for r in rows if r["version"] in hits]
            score = max(current) if current else -100
        else:
            score = best[0]
        groups.append((score, rows, hit, hits))
    groups.sort(key=lambda group: group[0], reverse=True)
    items = []
    representatives = []
    for _, rows, hit, hits in groups:
        visible = rows or [hit]
        representatives.append(visible[0])
        extra = describe(a, rows)
        for r in visible:
            item = dict(summary(r, source), **extra, **_message_location(a, r))
            if query.literal:
                matched = hits.get(r["version"])
                item["matched_in"] = matched[0][1] if matched else "related_version"
            items.append(item)
    order = digest(encode([i["version_id"] for i in items]))
    if args.get("cursor"):
        require(page[1] == order, "search_changed", 409)
    result = {
        "matches": items[start : start + 20],
        "coverage_state": "authorized_daily_only",
        "next_cursor": None,
    }
    if query.literal and items:
        result["retrieval_hint"] = (
            "核对主稿和配套资料。related_version 仅关联版本命中，body 可能只是提及。"
            "同名或分叉先比较用途和正文，不能靠入库时间选定稿。"
            + (
                "同名文件可用 daily_project_context 按 delivery_message_seq 核对上次交付说明。"
                if "context" in a.rights
                else ""
            )
        )
    if start + 20 < len(items):
        result["next_cursor"] = a.proof("search", [key, order, start + 20])
    if len(representatives) > 1 and "read" in a.rights and not start:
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
    result.update(_message_location(a, r))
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
        origin = getattr(a.hub, "daily_console_origin", None)
        if origin:
            result["delivery_url"] = (
                f"{origin}/console/daily-project?view=delivery&version={r['version']}"
            )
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
    declared = d.get("delivery_role")
    superseded = []
    if d["intent"] == "continue_archive":
        source = daily_archive.binding(db, a, endpoints, d["source_proof"], copy=True)
    elif d["intent"] != "new":
        p = baseline(db, a, d["base_proof"])
        work, parent, source = p["work_id"], p["version"], p["source_binding"]
        declared = role(p)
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
    if declared:
        anchor = {**anchor, "delivery_role": declared}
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
