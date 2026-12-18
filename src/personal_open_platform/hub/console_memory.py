"""Browser-owned memory operations. The account always comes from the session."""

import copy
import json
from contextlib import contextmanager

from . import (
    accounts,
    consolidation,
    memory,
    memory_review,
    semantic,
    semantic_admin,
    weekly,
)
from .store import Fault, digest, now, require


class SessionHub:
    """Check the original browser inside *each* business transaction."""

    def __init__(self, hub, token, owner, csrf):
        self._hub, self._owner, self._token, self._csrf = hub, owner, token, csrf
        self.organizer = None
        if hub.organizer and hub.organizer.owner == owner:
            self.organizer = copy.copy(hub.organizer)
            self.organizer.hub = self

    def __getattr__(self, attr):
        return getattr(self._hub, attr)

    @contextmanager
    def db(self, write=False):
        with self._hub.db(write) as db:
            require(not write or self._csrf, "login_required", 401)
            require(
                accounts.session(db, self._token, self._csrf)["owner"] == self._owner
            )
            yield db


def _questions(db, owner):
    # No history, proposal text or credentials are needed on the overview.
    for row in db.execute(
        """SELECT * FROM memories WHERE owner=?
            AND id IN (SELECT memory FROM memory_candidates)""",
        (owner,),
    ):
        item = memory._question(db, owner, row)
        if item and not item["deferred"]:
            yield item["id"]


def _active(advice, timestamp):
    return advice["state"] == "open" or (
        advice["until"] and advice["until"] <= timestamp
    )


def decorate(site, token, data):
    from . import console_transfer

    if data["tab"] not in ("home", "memory"):
        return
    owner = data["user"]["owner"]
    hub = SessionHub(site.hub, token, owner, None)
    clock = int(hub.organizer.clock()) if hub.organizer else now()
    with hub.db() as db:
        data["migration_pending"] = console_transfer.pending(db, owner)
        if data["tab"] == "home":
            data["review_count"] = (
                sum(1 for _ in _questions(db, owner))
                + sum(1 for a in semantic._advice(db, owner) if _active(a, clock))
                + data["migration_pending"]
            )
            return
        data["review"] = memory.review(db, owner)
        data["history"] = db.execute(
            """SELECT h.* FROM history h JOIN memories m
               ON h.memory=m.id WHERE m.owner=? ORDER BY h.version DESC""",
            (owner,),
        ).fetchall()
        data["memories"] = [
            dict(
                m, details=memory.details(db, m["id"]), impact=memory.impact(db, hub, m)
            )
            for m in db.execute(
                f"SELECT * FROM memories WHERE id IN ({accounts.CURRENT_MEMORY_IDS}) ORDER BY changed DESC",
                (owner, now()),
            )
        ]
        data["collections"] = sorted(
            set(data["collections"]) | {m["collection"] for m in data["memories"]}
        )
        rules = db.execute(
            "SELECT * FROM rule_reviews WHERE owner=?", (owner,)
        ).fetchone()
        data["rule_plan"] = (
            dict(rules, groups=json.loads(rules["collections"])) if rules else None
        )
    batches = consolidation.batches(hub, owner)
    data["batches"] = batches
    # The web preview resolves only its open batch. Never expand every
    # pending draft merely to render a list of choices.
    data.update(semantic_admin.dashboard(hub, owner, ()))
    data["model_plan"] = next(
        (s for s in data["ai_scopes"] if s["enabled"] and not s["batch"]), None
    )
    data["ordinary_groups"] = sorted(
        {"个人"} | {m["collection"] for m in data["memories"] if not m["sensitive"]}
    )


def quote(site, token, owner, f, *, batch, ids):
    """Bind the approved scope to a short-lived browser flow, never a hidden payload."""
    hub = SessionHub(site.hub, token, owner, f["csrf"])
    o = hub.organizer
    require(o and o.client.ready(), "model_unavailable", 409)
    monthly = semantic_admin._micros(f["monthly"]) if f.get("monthly") else None
    with hub.db() as db:
        require(not semantic.paused(db, owner), "billing_pending", 409)
        if batch:
            consolidation._batch(db, owner, batch)
            draft_total = len(consolidation._pending(db, batch, None))
    plan = o.preview_console(
        batch=batch,
        ids=ids,
        collections=[] if batch else f.getlist("collections"),
        future=not batch and f.get("future") == "yes",
        exclude=[] if batch else f.getlist("exclude"),
        retry_unreviewed=f.get("retry_unreviewed") == "yes",
        monthly=monthly,
    )
    selection = plan["payload"]["selection"]
    plan["draft_count"] = sum(k.startswith("d:") for k in selection["ids"])
    plan["old_count"] = len(selection["ids"]) - plan["draft_count"]
    if batch:
        plan["local"] = max(0, draft_total - plan["draft_count"])
    plan["key"] = site.put(
        "memory_quote:" + digest(token),
        (digest(token), (owner, plan["payload"], plan["proof"])),
    )
    return site.page(token, "memory", quote=plan)


def action(site, token, owner, f):
    from . import console_transfer
    from .website import redirect

    hub = SessionHub(site.hub, token, owner, f["csrf"])
    op = f["op"]
    try:
        if op.startswith("tr_"):
            return console_transfer.action(site, token, owner, f)
        if op.startswith("mr_"):
            reply = memory_review.action(hub, owner, op, f)
            if reply.keys() - {"notice"}:
                return site.page(token, "memory", **reply)
        elif op == "mem_archive":
            return site.page(token, "memory", archive=True)
        elif op in {"mem_add", "mem_delete", "mem_restore"}:
            adding = op == "mem_add"
            restoring = op == "mem_restore"
            if not adding:
                require(f.get("confirm") == "yes", "confirmation_required", 409)
            memory.manage(
                hub,
                owner,
                operation="save" if adding else "restore" if restoring else "delete",
                mid=None if adding else f["mid"],
                version=None if adding else int(f["version"]),
                collection=f.get("collection", "个人"),
                topic=f.get("topic", ""),
                value=f.get("value", ""),
                restore=int(f["restore"]) if restoring else None,
                confirmed=(
                    f.get("confirm") == "yes"
                    if op == "mem_delete"
                    else f.get("sensitive") == "yes"
                ),
                preview=f.get("preview", "") if op == "mem_delete" else None,
            )
        elif op in {"mem_rule", "mem_stop"}:
            groups = f.getlist("groups") if op == "mem_rule" else []
            require(groups or op == "mem_stop", "invalid_collection", 400)
            require(f.get("confirm") == "yes", "confirmation_required", 409)
            weekly.change(
                hub,
                owner,
                f["plan"],
                groups,
                int(hub.organizer.clock()) if hub.organizer else now(),
            )
        elif op == "ai_preview":
            return quote(site, token, owner, f, batch="", ids=f.getlist("ids"))
        elif op == "ai_confirm":
            require(f.get("confirmed") == "yes", "confirmation_required", 409)
            account, payload, proof = site.take(
                "memory_quote:" + digest(token), f["key"], token
            )
            require(account == owner and hub.organizer, "model_unavailable", 409)
            hub.organizer.approve(payload, proof)
        elif op == "ai_monthly":
            require(
                hub.organizer and f.get("confirm") == "yes",
                "confirmation_required",
                409,
            )
            semantic.set_monthly(
                hub, owner, int(f["old"]), semantic_admin._micros(f["monthly"])
            )
        elif op in {"ai_stop", "ai_advice", "ai_settle", "ai_continue"}:
            # Paid retries use a new signed quote. Resume only the unsent remainder.
            if op == "ai_continue":
                require(not f.get("retry"), "preview_required", 409)
            if op == "ai_stop":
                require(f.get("confirm") == "yes", "confirmation_required", 409)
            semantic_admin.action(hub, owner, op, f)
        else:
            raise Fault("invalid_input", 400)
    except (KeyError, ValueError, OverflowError):
        raise Fault("invalid_input", 400) from None
    return redirect("/console/memory")
