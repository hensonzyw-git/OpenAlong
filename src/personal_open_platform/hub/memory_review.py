"""Loopback owner actions for memory relationships and unresolved changes."""

from datetime import UTC, date, datetime, timedelta

from . import memory
from .store import Fault, digest, encode, require


def _after_day(text):
    try:
        day = date.fromisoformat(text) + timedelta(days=1)
        return int(datetime.combine(day, datetime.min.time(), UTC).timestamp())
    except (ValueError, OverflowError):
        raise Fault("invalid_time", 400) from None


def action(hub, owner, op, f):
    mid = f.get("mid")
    if op == "mr_details":
        with hub.db() as db:
            memory.owned(db, owner, mid)
            expiry = memory.details(db, mid)["expires"]
        if f.get("clear") == "yes":
            expiry = None
        elif f.get("date"):
            expiry = _after_day(f["date"])
        result = memory.configure(
            hub,
            owner,
            mid,
            int(f["version"]),
            int(f["revision"]),
            aliases=[x.strip() for x in f.get("aliases", "").splitlines() if x.strip()],
            base=f.get("base", "").strip(),
            scene=f.get("scene", "").strip(),
            expires=expiry,
        )
        return {
            "notice": "已更新别名和适用条件"
            if result["status"] == "saved"
            else "内容没有变化"
        }
    if op == "mr_merge_preview":
        with hub.db() as db:
            return {"merge_preview": memory.merge_preview(db, owner, mid, f["other"])}
    if op == "mr_merge":
        memory.merge(
            hub,
            owner,
            mid,
            f["other"],
            f["revision"],
            keep_alias=f.get("alias") == "yes",
        )
        return {"notice": "已合并。旧条目已停用，可在整理记录中预览撤回。"}
    if op == "mr_undo_preview":
        with hub.db() as db:
            return {"undo_preview": memory.undo_preview(db, owner, f["change"])}
    if op == "mr_undo":
        memory.undo(hub, owner, f["change"], f["revision"])
        return {"notice": "已撤回本组变更。已收回的授权保持关闭。"}
    if op == "mr_split_preview":
        with hub.db() as db:
            p = memory.split_preview(
                db, owner, mid, f["revision"], f["option"], f["scene"]
            )
        p["check"] = digest(encode([mid, p["revision"], p["option"], p["scene"]]))
        return {"split_preview": p}
    require(op == "mr_resolve", "invalid_input", 400)
    choice = f["choice"]
    if choice == "split":
        check = digest(encode([mid, f["revision"], f["option"], f["scene"]]))
        require(f.get("check") == check, "stale_preview", 409)
    memory.resolve(
        hub,
        owner,
        mid,
        f["revision"],
        choice,
        option=f.get("option", ""),
        value=f.get("value", ""),
        scene=f.get("scene", ""),
        until=_after_day(f["until"]) if choice == "defer" and f.get("until") else None,
    )
    return {
        "notice": "已暂缓，现值保持不变"
        if choice == "defer"
        else "已按你的选择处理本组偏好"
    }
