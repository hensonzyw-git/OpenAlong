"""Delivery submission is atomic. Receipts always re-read the sealed generation."""

import re
from collections import OrderedDict
from dataclasses import dataclass, replace
from threading import Lock

from . import daily_schema as schema
from . import daily_versions as versions
from .store import Fault, digest, encode, now, require, uid

SECRET = re.compile(
    r"-----BEGIN [\w ]*PRIVATE KEY-----|(?:oa_key_|pop_host_|sk-|gh[pousr]_|github_pat_)[\w-]{12,}|(?:Bearer\s+|(?:password|passphrase|api[ _-]?key|(?:access_|refresh_)?token|secret|密码|口令|密钥)\s*[:=：]\s*)\S{6,}|禁止复制|不得留存|未授权私有项目",
    re.IGNORECASE,
)
# Some hosts label injected instructions as user input. Reject the entire
# submission, including when the envelope spans multiple message parts.
HOST_CONTEXT = re.compile(
    r"^\ufeff?[ \t]*(?:"
    r"# AGENTS\.md instructions(?:[ \t]+for[ \t][^\r\n]*|[ \t]*)\r?\n\s*<INSTRUCTIONS>"
    r"|<environment_context>\s*<cwd>)",
    re.ASCII | re.IGNORECASE | re.MULTILINE,
)
REFUSAL = re.compile(
    r"(?:这次|本次|本轮|这段|这份|这个对话|请)?\s*(?:别|不要|不许|禁止|不用|不准)\s*(?:再|帮我|把这[段次份].{0,12})?(?:存|保存|记录|记住|记|上传|同步|归档)|do(?:n't| not) (?:save|record|store)",
    re.IGNORECASE,
)


# References are process-local conveniences, never grants. Keep the proofs
# sealed and the event identity fixed, including after an uncertain response.
TICKET_LIMIT = 64
OWNER_TICKET_LIMIT = 128
TOTAL_TICKET_LIMIT = 2048
_ticket_lock = Lock()


@dataclass(frozen=True, repr=False)
class Ticket:
    owner: str
    scope: str
    event: dict
    expires: int
    base: str | None
    parent: str | None
    version: str | None = None
    prefix: dict | None = None
    previous: tuple[str, dict] | None = None


def issue(a, event_data, read=None):
    require("submit" in a.rights)
    expiry = event_data["submission_expires_at"]
    event_fields = {
        key: event_data[key] for key in ("submission_id", "submission_proof")
    }
    ref = uid()
    item = Ticket(
        digest(a.host.owner),
        digest(encode(a.scope)),
        event_fields,
        expiry,
        read["base_proof"] if read else None,
        read["version_id"] if read else None,
    )
    with _ticket_lock:
        entries = a.hub.__dict__.setdefault("_daily_tickets", OrderedDict())
        # One additional half hour for readback only. The signed event and
        # base proofs retain their original expiry even while cached.
        while entries and next(iter(entries.values())).expires + 1800 <= now():
            entries.popitem(last=False)
        # Only recycle tickets of this exact binding. A busy issuer cannot
        # evict another binding's pending submission or readback.
        owned = [k for k, t in entries.items() if t.owner == item.owner]
        local = [k for k in owned if entries[k].scope == item.scope]
        if len(local) >= TICKET_LIMIT:
            del entries[local[0]]
        else:
            require(
                len(owned) < OWNER_TICKET_LIMIT and len(entries) < TOTAL_TICKET_LIMIT,
                "ticket_capacity",
                429,
            )
        entries[ref] = item
    return {
        "ticket": ref,
        "submission_id": event_fields["submission_id"],
        "submission_expires_at": expiry,
    }


def lookup(a, ref):
    with _ticket_lock:
        item = getattr(a.hub, "_daily_tickets", {}).get(ref)
    require(
        item and item.scope == digest(encode(a.scope)) and item.expires + 1800 > now(),
        "ticket_unavailable",
        409,
    )
    return item


def remember(a, ref, result):
    proof = result.pop("prefix_proof", None)
    if proof and result.get("verification") == "verified":
        with _ticket_lock:
            tickets = getattr(a.hub, "_daily_tickets", {})
            item = tickets.get(ref)
            if (
                item
                and not item.prefix
                and item.event["submission_id"] == result["submission_id"]
            ):
                tickets[ref] = replace(
                    item,
                    version=result["versions"][0]["version_id"],
                    prefix={
                        "conversation_id": result["conversation_id"],
                        "prefix_proof": proof,
                    },
                )
    return result


def single(a, data):
    """Construct the v1 message anchors without guessing a version or history."""
    item = lookup(a, data["ticket"])
    require(
        data["intent"] == ("continue" if item.base else "new"), "ticket_mismatch", 400
    )
    rows = [
        {"role": m["role"], "parts": [{"text": m["text"]}]} for m in data["messages"]
    ]
    conversation = {"coverage": "complete_visible", "messages": rows}
    if "previous_ticket" in data:
        key = digest(data["previous_ticket"])
        if item.previous and item.previous[0] == key:
            prefix = item.previous[1]
        else:
            prior = lookup(a, data["previous_ticket"])
            require(
                prior.prefix and prior.version == item.parent, "prefix_mismatch", 409
            )
            prefix = prior.prefix
            # Preserve the sealed input to the v1 fingerprint after eviction
            # of the previous ticket. submit still checks scope and epoch.
            with _ticket_lock:
                tickets = getattr(a.hub, "_daily_tickets", {})
                if tickets.get(data["ticket"]) is item:
                    tickets[data["ticket"]] = replace(item, previous=(key, prefix))
        conversation.update(coverage="verified_prefix_plus_suffix", **prefix)
    draft = {k: data[k] for k in ("title", "kind", "body", "intent")}
    draft["slot"] = "draft"
    if item.base:
        draft["base_proof"] = item.base
    if data["kind"] == "answer":
        anchor = {"delivery": "draft"}
    else:
        draft.update(filename=data["filename"], linked_message=len(rows))
        anchor = {"text": data["file_reply"]}
    rows.append({"role": "assistant", "parts": [anchor]})
    return {
        **item.event,
        "schema_version": 1,
        "mode": "on_delivery",
        "conversation": conversation,
        "deliveries": [draft],
    }


def valid(text):
    require(
        text.strip()
        and "\0" not in text
        and not SECRET.search(text)
        and not HOST_CONTEXT.search(text),
        "excluded_content",
        400,
    )
    return len(text.encode())


def event(a, data):
    sid, epoch, expiry = a.open("submit", data["submission_proof"], expired=True)
    require(sid == data["submission_id"])
    return sid, epoch, expiry


def expand(data, start):
    deliveries = {d["slot"]: d for d in data["deliveries"]}
    require(len(deliveries) == len(data["deliveries"]), "duplicate_slot", 400)
    messages = data["conversation"]["messages"]
    require(
        messages[0]["role"] == "user" and messages[-1]["role"] == "assistant",
        "conversation_incomplete",
        400,
    )
    anchors = {}
    total = 0
    for d in deliveries.values():
        valid(d["title"])
        size = valid(d["body"])
        require(size <= 131072, "delivery_too_large", 413)
        total += size
        if d["kind"] != "answer":
            name = d["filename"]
            valid(name)
            require(
                re.fullmatch(r"[^/\\:\x00-\x1f]+", name)
                and name not in (".", "..")
                and not re.fullmatch(
                    r"(?i)(?:(?:https?://|file:|/|[A-Za-z]:\\)\S+|\S+\.(?:md|markdown|txt))",
                    d["body"].strip(),
                ),
                "invalid_file",
                400,
            )
    require(total <= 262144, "delivery_too_large", 413)
    rows = []
    for seq, m in enumerate(messages, start):
        mid = uid()
        chunks = []
        offset = 0
        for part in m["parts"]:
            if "delivery" in part:
                slot = part["delivery"]
                require(
                    m["role"] == "assistant"
                    and slot not in anchors
                    and slot in deliveries
                    and deliveries[slot]["kind"] == "answer",
                    "invalid_anchor",
                    400,
                )
                value = deliveries[slot]["body"]
                anchors[slot] = {
                    "type": "answer_span",
                    "message_id": mid,
                    "start_byte": offset,
                    "end_byte": offset + len(value.encode()),
                }
            else:
                value = part["text"]
            offset += len(value.encode())
            require(offset <= 262144, "conversation_too_large", 413)
            chunks.append(value)
        body = "".join(chunks)
        valid(body)
        require(
            m["role"] != "user" or not REFUSAL.search(body), "storage_declined", 400
        )
        rows.append(
            {
                "id": mid,
                "seq": seq,
                "role": m["role"],
                "body": body,
                "byte_length": offset,
                "sha256": digest(body),
            }
        )
    require(
        sum(r["byte_length"] for r in rows) <= 262144, "conversation_too_large", 413
    )
    for slot, d in deliveries.items():
        if d["kind"] == "answer":
            require(slot in anchors, "invalid_anchor", 400)
        else:
            i = d["linked_message"]
            require(
                type(i) is int
                and 0 <= i < len(rows)
                and rows[i]["role"] == "assistant"
                and any(p.get("text", "").strip() for p in messages[i]["parts"]),
                "invalid_anchor",
                400,
            )
            anchors[slot] = {
                "type": "file_delivery",
                "message_id": rows[i]["id"],
                "seq": start + i,
                "filename": d["filename"],
            }
    return rows, anchors


def request_hash(a, data):
    purposes = {
        "base_proof": "base",
        "prefix_proof": "prefix",
        "source_proof": "copy",
        "frontier_proof": "frontier",
        "restore_source_proof": "base",
    }

    def identity(obj):
        if isinstance(obj, list):
            return [identity(x) for x in obj]
        if isinstance(obj, dict):
            return {
                k: a.open(purposes[k], v, expired=True)
                if k in purposes
                else identity(v)
                for k, v in obj.items()
                if k != "submission_proof"
            }
        return obj

    return digest(encode(identity(data)))


def conversation(db, a, cid, *, origin=False):
    c = db.execute(
        "SELECT * FROM daily_conversations WHERE project=? AND id=? AND expires>?",
        (a.project, cid, now()),
    ).fetchone()
    require(c, "event_retired", 409)
    if origin:
        require(
            c["origin_host"] == a.host.id and c["binding_version"] == a.host.version
        )
    return c


def capacity(db, a):
    from . import vault_schema

    for table, limit in (("daily_conversations", 200), ("daily_versions", 500)):
        condition = " AND retired=0" if table == "daily_versions" else ""
        require(
            db.execute(
                f"SELECT count(*) FROM {table} WHERE project=?" + condition,
                (a.project,),
            ).fetchone()[0]
            <= limit,
            "daily_capacity_exceeded",
            409,
        )
    # Reuse Vault's ownership partition so all dependent rows count, including
    # repeated answer text and jobs. Never read material from memory tables here.
    tables = [t for t in vault_schema.LINKS if t.startswith("daily_")]
    sizes = {}
    owners = dict(db.execute("SELECT project,owner FROM daily_projects"))
    for table in tables:
        via = {
            "daily_messages": "JOIN daily_conversations c ON c.id=t.conversation",
            "daily_snapshots": "JOIN daily_conversations c ON c.id=t.conversation",
            "daily_deliveries": "JOIN daily_versions c ON c.id=t.version",
            "daily_branch_resolutions": "JOIN daily_versions c ON c.id=t.version",
            "daily_folds": "JOIN daily_conversations c ON c.id=t.conversation",
            "daily_job_messages": "JOIN daily_jobs c ON c.id=t.job",
        }.get(table, "")
        for row in db.execute(
            f"SELECT {'c' if via else 't'}.project,t.rowid,t.* FROM {table} t {via}"
        ):
            owner = owners[row[0]]
            sizes[owner] = sizes.get(owner, 0) + len(encode(row[1:]).encode())
    require(
        sizes[a.host.owner] <= 8 * 1024**2 and sum(sizes.values()) <= 16 * 1024**2,
        "daily_capacity_exceeded",
        409,
    )


def submit(db, a, endpoints, data, *, require_current=False):
    from .daily_organizer import enqueue

    sid, epoch, expiry = event(a, data)
    stored = now()
    require(epoch == a.submit_epoch)
    retired = db.execute(
        "SELECT 1 FROM daily_tombstones WHERE project=? AND kind='submission' AND ref=?",
        (a.project, sid),
    ).fetchone()
    require(not retired, "event_retired", 409)
    fingerprint = request_hash(a, data)
    existing = db.execute("SELECT * FROM daily_snapshots WHERE id=?", (sid,)).fetchone()
    if existing:
        conversation(db, a, existing["conversation"], origin=True)
        require(existing["request_hash"] == fingerprint, "idempotency_conflict", 409)
        return False
    require(expiry > stored, "submission_expired", 409)
    if require_current:
        draft = data["deliveries"][0]
        if draft["intent"] == "continue":
            base = versions.baseline(db, a, draft["base_proof"])
            current = versions.tips(db, a, base["work_id"])
            require(
                [r["version"] for r in current] == [base["version"]],
                "branch_changed",
                409,
            )
    require(data.get("delivered_at", 0) <= stored, "invalid_time", 400)
    conv = data["conversation"]
    prefix = []
    if conv["coverage"] == "verified_prefix_plus_suffix":
        cid = conv["conversation_id"]
        old = conversation(db, a, cid, origin=True)
        prefix = schema.verify_conversation(db, old)
        require(
            a.open("prefix", conv["prefix_proof"])
            == [cid, len(prefix), schema.transcript(prefix), epoch],
            "conversation_changed",
            409,
        )
        expires = old["expires"]
    else:
        cid = uid()
        expires = stored + schema.RETENTION
    start = len(prefix) + 1
    rows, anchors = expand(data, start)
    require(
        sum(r["byte_length"] for r in prefix + rows) <= 1048576,
        "conversation_too_large",
        413,
    )
    record = uid()
    protected = {an["message_id"] for an in anchors.values()}
    with schema.restricted(db, "submit"):
        if not prefix:
            db.execute(
                "INSERT INTO daily_conversations VALUES(?,?,?,?,?,?)",
                (cid, a.project, a.host.id, a.host.version, stored, expires),
            )
        db.execute(
            "INSERT INTO records VALUES(?,?,?,?,?,?)",
            (record, a.project, a.host.id, stored, "daily:" + sid, schema.PAYLOAD),
        )
        for r in rows:
            db.execute(
                "INSERT INTO daily_messages VALUES(?,?,?,?,?,?,?,?)",
                (
                    r["id"],
                    cid,
                    r["seq"],
                    r["role"],
                    r["body"],
                    r["byte_length"],
                    r["sha256"],
                    r["id"] in protected,
                ),
            )
        db.execute(
            "INSERT INTO daily_snapshots VALUES(?,?,?,?,?,?,?,?,?)",
            (
                sid,
                record,
                cid,
                start,
                rows[-1]["seq"],
                schema.transcript(prefix + rows),
                fingerprint,
                data.get("delivered_at"),
                stored,
            ),
        )
        for d in data["deliveries"]:
            versions.insert(db, a, endpoints, d, rows, sid, anchors[d["slot"]], stored)
        enqueue(db, a, sid, expires)
        capacity(db, a)
    return True


def receipt(db, a, data):
    sid, epoch, _ = event(a, data)
    s = db.execute("SELECT * FROM daily_snapshots WHERE id=?", (sid,)).fetchone()
    if not s:
        retired = db.execute(
            "SELECT 1 FROM daily_tombstones WHERE project=? AND kind='submission' AND ref=?",
            (a.project, sid),
        ).fetchone()
        return {"status": "retired" if retired else "not_confirmed"}
    try:
        c = conversation(db, a, s["conversation"], origin=True)
    except Fault as exc:
        if exc.code == "event_retired":
            return {"status": "retired"}
        raise
    messages = schema.verify_conversation(db, c)
    result = {
        "status": "verified",
        "verification": "verified",
        "submission_id": sid,
        "record_id": s["record"],
        "conversation_id": c["id"],
        "through_seq": s["through_seq"],
        "transcript_hash": s["transcript_hash"],
        "delivered_at": s["delivered_at"],
        "stored_at": s["stored_at"],
        "expires_at": c["expires"],
        "versions": [],
    }
    if (
        "submit" in a.rights
        and epoch == a.submit_epoch
        and len(messages) == s["through_seq"]
    ):
        result["prefix_proof"] = a.proof(
            "prefix",
            [c["id"], len(messages), s["transcript_hash"], epoch],
            until=c["expires"],
        )
    rows = list(
        db.execute(
            versions.LIVE + " AND s.id=? ORDER BY d.rowid", (a.project, now(), sid)
        )
    )
    require(rows, "event_retired", 409)
    short = sum(r["byte_length"] for r in rows) <= 32768
    for r in rows:
        item = versions.summary(r)
        item.update(
            slot=r["slot"],
            classification="duplicate" if r["duplicate_of"] else "new_version",
            duplicate_of=r["duplicate_of"],
        )
        if short:
            item["body"] = r["body"]
        result["versions"].append(item)
    return result


def context(db, a, args):
    cid = args["conversation_id"]
    c = conversation(db, a, cid)
    start = 1
    if args.get("cursor"):
        bound, start = a.open("context", args["cursor"])
        require(bound == cid)
    rows = list(
        db.execute(
            """SELECT m.seq,m.role,CASE WHEN f.id IS NULL THEN m.body END AS body,
         f.id IS NOT NULL AS folded FROM daily_messages m LEFT JOIN daily_folds f
         ON f.message=m.id AND f.restored_at IS NULL WHERE m.conversation=? AND seq>=? ORDER BY seq LIMIT 21""",
            (cid, start),
        )
    )
    return {
        "messages": [dict(r) for r in rows[:20]],
        "next_cursor": a.proof("context", [cid, start + 20], until=c["expires"])
        if len(rows) > 20
        else None,
    }
