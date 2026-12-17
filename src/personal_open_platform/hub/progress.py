"""Explain an authorized task snapshot without requesting a decision or doing I/O downstream."""

import re

from . import review_access
from .store import digest, require

NAMES = {"kb": "我的知识库", "wardrobe": "我的衣橱", "finance": "我的账本"}
SOURCES = {
    "card": "卡片",
    "form": "Host 直接回传",
    "relay": "Agent 代传",
    "owner": "所有者控制台",
}


def _service_decisions(receipt, action):
    # An authenticated service can report one decision, only for its own step.
    entries = receipt.get("decisions")
    if not isinstance(entries, list) or len(entries) != 1:
        return []
    entry = entries[0]
    status = receipt["status"]
    if (
        not isinstance(entry, dict)
        or entry.get("stage") != "service"
        or status == "pending"
        or entry.get("choice") != ("reject" if status == "cancelled" else "approve")
        or not isinstance(entry.get("source"), str)
        or entry["source"] not in SOURCES
        or (action != review_access.ACTION and entry["source"] != "owner")
        or type(entry.get("decided")) is not int
        or entry["decided"] <= 0
    ):
        return []
    return [{key: entry[key] for key in ("stage", "choice", "source", "decided")}]


def _decision_text(decision, name):
    platform = decision["stage"] == "platform"
    if decision["choice"] == "reject":
        outcome = "拒绝发送" if platform else "拒绝执行"
    else:
        outcome = "批准发送" if platform else "确认执行"
    return f"{'OpenAlong' if platform else name}已{outcome}（{SOURCES[decision['source']]}）。"


def _business(row, receipt, name):
    # A provider receipt is evidence of a response, not necessarily of a successful write.
    unverified = (
        "provider_receipt",
        f"已收到{name}回执，请核对业务结果。",
        "verify_receipt",
    )
    if not isinstance(receipt, dict):
        return unverified
    status = receipt.get("status")
    error = receipt.get("error")
    code = error.get("code") if isinstance(error, dict) else error
    if status == "unknown" or code in ("timeout", "provider_result_unverified"):
        return (
            "service_unknown",
            f"{name}执行结果未知，请核查原任务，不要重提。",
            "service_task",
        )
    if (
        status in ("failed", "error", "rejected")
        or receipt.get("success") is False
        or receipt.get("ok") is False
        or error
    ):
        reason = {
            "stale_revision": "版本已变化，请核对版本。",
            "invalid_argument": "参数无效，请核对申请内容。",
            "invalid_action_or_input": "服务在执行前拒绝了操作或参数，请核对申请内容。",
            "check_task_identity": "服务在执行前拒绝了任务标识，请核对原任务号。",
            "permission_denied": "权限不足，请核对原授权。",
        }.get(
            code.lower() if isinstance(code, str) else "", "请查看原业务回执中的原因。"
        )
        return (
            "failed",
            f"{name}报告操作失败。{reason}",
            "verify_receipt",
        )
    if row["action"] != review_access.ACTION:
        return unverified
    draft = receipt.get("draft_id")
    revision = receipt.get("revision")
    checksum = receipt.get("review_digest")
    if (
        status not in ("building", "ready")
        or not isinstance(draft, str)
        or not re.fullmatch(r"[\w-]{1,100}", draft)
        or type(revision) is not int
        or revision < 1
        or not isinstance(checksum, str)
        or not re.fullmatch("[0-9a-f]{64}", checksum)
        or row["expected_revision"] is None
        or (row["draft_id"] is None and row["expected_revision"] != 0)
        or (row["draft_id"] is not None and row["draft_id"] != digest(draft))
    ):
        return unverified
    title = f"草案 {draft} 第 {revision} 版"
    if row["draft_id"] is not None and revision == row["expected_revision"]:
        return (
            "draft_unchanged",
            f"仍为{title}，未新增版本，尚未发布。",
            "verify_receipt",
        )
    if revision != row["expected_revision"] + 1:
        return unverified
    detail = (
        "仍需继续整理。"
        if status == "building"
        else "可查看草案，发布需另行申请和复核。"
    )
    return "draft_" + status, f"{title}已保存，尚未发布。{detail}", None


def _explain(row, state, platform, name, receipt, review):
    if state == "pending":
        if platform:
            text = f"申请尚未发送给{name}，等待你在 OpenAlong 批准发送。"
            console = "OpenAlong"
        else:
            text = (
                f"{name}已收到申请，等待你确认生成草案。本次不会发布。"
                if row["action"] == review_access.ACTION
                else f"{name}已收到申请，等待你确认执行。"
            )
            console = name
        stage = "platform_pending" if platform else "service_pending"
        if review:
            return stage, text + "可在当前对话核对本步内容。", "review_service_task"
        return stage, text + f"请到{console}控制台核对原任务。", "owner_console"
    if state == "in_progress":
        if platform:
            return (
                "platform_sending",
                f"OpenAlong 正在发送给{name}，请用原任务号查询。",
                "service_task",
            )
        return (
            "service_executing",
            f"{name}正在执行，请用原任务号查询。",
            "service_task",
        )
    if state == "cancelled":
        if platform:
            return "platform_cancelled", f"申请已终止，未发送给{name}。", None
        return "service_cancelled", f"申请已发送给{name}，已终止，未执行。", None
    if state == "provider_receipt":
        return _business(row, receipt, name)
    if platform:
        return (
            "platform_unknown",
            f"未核实是否送达{name}，请核查原任务，不要重提。",
            "service_task",
        )
    return (
        "service_unknown",
        f"{name}已收到申请，执行结果未核实。请按原号查询，不要重提。",
        "service_task",
    )


def describe(hub, host, endpoints, result, *, can_read=True):
    """Keep both raw statuses. Follow only the original request's verified service receipt."""
    result = dict(result)
    state = result["status"]
    receipt = result.get("receipt")
    with hub.db() as db:
        row = db.execute(
            """SELECT q.service, q.action, s.provider, s.resource, d.choice, d.source, d.decided,
                      k.draft_id, k.expected_revision
               FROM requests q JOIN services s ON s.id=q.service AND s.owner=q.owner
               LEFT JOIN review_decisions d ON d.task=q.id
               LEFT JOIN review_drafts k ON k.task=q.id
               WHERE q.id=? AND q.host=? AND q.owner=?""",
            (result["task"], host.id, host.owner),
        ).fetchone()
        require(row)
        name = NAMES.get(row["provider"], "服务方")
        ep = endpoints[(row["provider"], row["resource"])]
        platform = bool(ep.delegation)
        decisions = []
        if can_read and row["choice"] and state != "pending":
            decisions.append(
                {
                    "stage": "platform" if platform else "service",
                    "choice": row["choice"],
                    "source": row["source"],
                    "decided": row["decided"],
                }
            )
        if not can_read:
            result.pop("receipt", None)
            result.pop("lookup_error", None)
            receipt = None
        elif state == "sent_for_review":
            platform = False
            if "lookup_error" in result or not receipt:
                result.pop("receipt", None)
                state = "unknown"
            else:
                downstream = _service_decisions(receipt, row["action"])
                decisions.extend(downstream)
                # Summarize locally. Never let a nested instruction control the next action.
                receipt = dict(receipt)
                for key in ("stage", "summary", "next_action", "proof"):
                    receipt.pop(key, None)
                if "decisions" in receipt:
                    receipt["decisions"] = downstream
                result["receipt"] = receipt
                state, receipt = receipt["status"], receipt.get("receipt")
        review = False
        if (
            can_read
            and state == "pending"
            and ep.delegation
            and row["action"] == review_access.ACTION
        ):
            review = bool(review_access.licenses(db, host, row["service"], ep))

    if state == "sent_for_review":
        stage, text, action = (
            state,
            f"申请已发送给{name}，本连接无权查询服务回执。请在 OpenAlong 控制台核对原任务。",
            "owner_console",
        )
    else:
        stage, text, action = _explain(row, state, platform, name, receipt, review)
    if not can_read and action == "service_task":
        prior = "正在发送。" if state == "in_progress" else "送达情况未核实。"
        text = prior + "本连接无权查询回执，请到 OpenAlong 控制台核对原任务。"
        action = "owner_console"
    if action == "owner_console" and platform:
        text += (
            "在「我的服务与任务」查看近期任务和回执。"
            if getattr(hub.continuous, "multi", False)
            else "查看「任务与记录」。"
        )
    summary = "".join(_decision_text(d, name) for d in decisions) + text
    return {
        **result,
        "stage": stage,
        "summary": summary,
        "next_action": action,
        "decisions": decisions,
    }
