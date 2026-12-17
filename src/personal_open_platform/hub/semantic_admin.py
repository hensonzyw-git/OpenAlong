"""Local owner controls. Viewing status never schedules or retries work."""

import json
import re
from datetime import datetime

from . import consolidation, deepseek, semantic
from .store import now, require


def _micros(value):
    require(
        isinstance(value, str) and re.fullmatch(r"[0-9]{1,7}(?:\.[0-9]{1,6})?", value),
        "invalid_amount",
        400,
    )
    whole, _, fraction = value.partition(".")
    return int(whole) * 1000000 + int(fraction.ljust(6, "0"))


def pending(hub, owner):
    t = int(hub.organizer.clock()) if hub.organizer else now()
    with hub.db() as db:
        return sum(
            1
            for a in semantic._advice(db, owner)
            if a["state"] == "open" or (a["until"] and a["until"] <= t)
        )


def dashboard(hub, owner, batches):
    organizer = hub.organizer
    if organizer and owner != organizer.owner:
        organizer = None
    t = int(organizer.clock()) if organizer else now()
    with hub.db() as db:
        scopes = [
            dict(s)
            for s in db.execute(
                "SELECT * FROM model_scopes WHERE owner=? ORDER BY rowid DESC", (owner,)
            )
        ]
        for s in scopes:
            spec = json.loads(s["selection"])
            s.update(
                enabled=s["state"] == "active",
                future=spec.get("future"),
                count=len(spec.get("ids", [])),
                groups=spec.get("collections", []),
            )
        history = [
            dict(r)
            for r in db.execute(
                """SELECT r.id,r.state,r.created,r.skipped,s.batch,
          sum(t.state='ok') AS complete,sum(t.state='partial') AS partial,count(t.id) AS total,s.state='active' AS active,
          sum(t.state='pending') AS remaining,
          sum(CASE WHEN t.state IN ('ok','partial') AND t.pairs IS NOT NULL
            THEN json_array_length(t.pairs)-(SELECT count(*) FROM model_advice a WHERE a.task=t.id)
            ELSE 0 END) AS unrelated FROM model_runs r
          JOIN model_scopes s ON s.id=r.scope LEFT JOIN model_tasks t ON t.run=r.id
          WHERE s.owner=? GROUP BY r.id ORDER BY r.rowid DESC""",
                (owner,),
            )
        ]
        tasks = [
            dict(r)
            for r in db.execute(
                semantic.TASKS
                + " WHERE s.owner=? AND t.started IS NOT NULL ORDER BY t.rowid DESC",
                (owner,),
            )
        ]
        active = {s["id"]: s for s in scopes if s["enabled"]}
        eligible = {}
        for task in tasks:
            if task["state"] != "partial" or not task["refs"]:
                continue
            task["verified"] = len(json.loads(task["pairs"]))
            scope = task["scope"]
            if scope in active and task["problem"] != "failed_requeued":
                if scope not in eligible:
                    eligible[scope] = semantic._selected(
                        semantic._catalog(db, owner, task["batch"]),
                        json.loads(active[scope]["selection"]),
                    )
                live, task["stale"] = semantic._failures(db, task, eligible[scope])
                task["failed"] = len(live)
                task["failed_items"] = [
                    " / ".join(
                        eligible[scope][k]["content"]["topic"]
                        for k in dict.fromkeys((a, b))
                    )
                    for _, a, b in live
                ]
        advice = list(semantic._advice(db, owner))
        for a in advice:
            a["deferred"] = a["state"] == "defer" and (not a["until"] or a["until"] > t)
        account = db.execute(
            "SELECT * FROM model_accounts WHERE owner=?", (owner,)
        ).fetchone()
        for batch in batches:
            batch["drafts"] = consolidation.materials(db, owner, batch["id"])
        return {
            "ai_ready": bool(organizer and organizer.client.ready()),
            "ai_paused": semantic.paused(db, owner),
            "ai_account": organizer.account if organizer else "",
            "ai_model": deepseek.MODEL,
            "ai_rate_end": datetime.fromtimestamp(
                deepseek.RATE_END, semantic.BILLING_ZONE
            ).strftime("%Y-%m-%d %H:%M"),
            "ai_input_price": deepseek.INPUT_PRICE,
            "ai_output_price": deepseek.OUTPUT_PRICE,
            "ai_error": organizer.error if organizer else "",
            "ai_scopes": scopes,
            "ai_runs": history,
            "ai_tasks": tasks,
            "ai_spent": semantic._spent(db, owner, semantic._month(t)),
            "ai_cap": account["monthly"] if account else None,
            "ai_advice": advice,
        }


def action(hub, owner, op, f):
    if op == "ai_stop":
        semantic.revoke(hub, owner, f["scope"])
        return {"notice": "已停用。已发送的材料无法撤回，未结费用仍可核对。"}
    if op == "ai_advice":
        clock = hub.organizer.clock if hub.organizer else now
        semantic.review_advice(
            hub,
            owner,
            f["advice"],
            f["choice"],
            int(clock()) + semantic.WEEK if f.get("later") else None,
        )
        return {"notice": "复核状态已更新。有效记忆未改动。"}
    if op == "ai_settle":
        require(f.get("verified") == "yes", "check_bill_first", 409)
        semantic.settle(hub, owner, f["task"], _micros(f["cost"]))
        return {"notice": "费用已结清，本次操作不会重发。"}
    o = hub.organizer
    require(o and o.owner == owner and o.client.ready(), "model_unavailable", 409)
    if op == "ai_preview":
        quote = o.preview(
            batch=f.get("batch", ""),
            ids=f.getlist("ids"),
            collections=f.getlist("collections"),
            exclude=f.getlist("exclude"),
            future=f.get("future") == "yes",
            retry_unreviewed=f.get("retry_unreviewed") == "yes",
            cap=_micros(f["cap"]),
            monthly=_micros(f["monthly"]),
        )
        return {"quote": quote}
    require(f.get("confirmed") == "yes", "confirmation_required", 409)
    if op == "ai_confirm":
        o.approve(json.loads(f["selection"]), f["proof"])
        return {"notice": "已确认授权。实际发送和处理结果请查看下方记录。"}
    require(op == "ai_continue", "invalid_action", 400)
    o.resume(f["run"], retry=f.get("retry", ""))
    return {"notice": "已核对本批剩余额度和可处理项，发送前还会重新核验。"}
