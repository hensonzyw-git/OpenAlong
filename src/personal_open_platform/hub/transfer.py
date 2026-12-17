"""Form adapter for owner-only transfer. Commit never accepts submitted bodies."""

from datetime import datetime

from . import consolidation
from .store import require


def action(hub, owner, op, f, raw):
    batch = f.get("batch", "")
    reply = {}
    if op == "preview":
        batch = consolidation.stage(
            hub,
            owner,
            raw,
            source=f.get("source", ""),
            collection=f.get("collection", ""),
            batch=batch,
            lines=f.get("format") == "lines",
            missing=f.get("format") == "missing",
        )
    elif op == "import":
        if not batch or f.getlist("row"):
            return {"error": "旧表单已失效，请重新预览来源材料。"}
        until = None
        if f.get("choice") == "defer" and f.get("until"):
            until = int(datetime.strptime(f["until"], "%Y-%m-%d").timestamp())
        selections = []
        for pair in f.getlist("reviewed"):
            group, revision = pair.split(".", 1)
            selections.append(
                {
                    "group": group,
                    "revision": revision,
                    "choice": f.get("choice", "adopt"),
                    "share": f.get("share") == "yes",
                    "rebuild": f.get("rebuild") == "yes",
                    "until": until,
                }
            )
        reply["report"] = consolidation.commit(hub, owner, batch, selections)
    elif op == "tr_discard":
        consolidation.discard(hub, owner, batch, int(f["revision"]))
        return {"notice": "未提交的草稿已丢弃，已生效的记忆保持不变。"}
    elif op == "tr_edit":
        values = {
            name: f[name]
            for name in (
                "source",
                "collection",
                "topic",
                "value",
                "scene",
                "base",
                "expressed_at",
                "timezone",
            )
            if name in f
        }
        values["time_basis"] = f.get("time_basis", "unknown")
        if "aliases" in f:
            values["aliases"] = [
                a.strip() for a in f["aliases"].splitlines() if a.strip()
            ]
        if "expires" in f:
            values["expires"] = int(f["expires"]) if f["expires"] else None
        consolidation.edit(
            hub,
            owner,
            batch,
            f["item"],
            int(f["revision"]),
            action=f["action"],
            **values,
        )
    elif op == "tr_sensitive":
        consolidation.confirm_sensitive(
            hub,
            owner,
            batch,
            f["item"],
            int(f["revision"]),
            topic=f["topic"],
            value=f["value"],
            collection=f["collection"],
            confirmed=f.get("confirm") == "yes",
        )
    else:
        require(op == "tr_open", "invalid_action", 400)
    reply["preview"] = consolidation.preview(hub, owner, batch)
    return reply
