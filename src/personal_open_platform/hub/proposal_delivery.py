"""Read-only delivery of shareable proposal lines selected by the calling client."""

from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from difflib import SequenceMatcher
from typing import Literal

Read = Callable[[str, str], Awaitable[dict]]
Context = Callable[[str], Awaitable[dict]]


def _hide(text, hidden):
    for value in sorted(
        {s for s in hidden if isinstance(s, str) and s}, key=len, reverse=True
    ):
        text = text.replace(value, "〔已隐藏〕")
    return text


@dataclass(frozen=True)
class Delivery:
    status: Literal["recorded", "unknown", "declined", "read_only"]
    verified: bool
    text: str
    notice: str

    @property
    def answer(self):
        return f"{self.text}\n\n{self.notice}"


@dataclass(frozen=True)
class Proposal:
    """Items include their scope and proposal status. Shared constraints appear once."""

    items: tuple[str, ...]
    shared: tuple[str, ...] = ()

    @property
    def text(self):
        return "\n".join((*self.items, *self.shared))

    def unsent(self, reason: Literal["declined", "read_only"], draft=None, hidden=()):
        notice = {
            "declined": "按要求未提交记录。",
            "read_only": "只读，本次未提交记录。",
        }
        body = self.text if draft is None else draft
        return Delivery(reason, False, _hide(body, hidden), notice[reason])


async def _fetch(operation, *args):
    if operation is None:
        return {}
    try:
        result = await operation(*args)
    except Exception:  # noqa: BLE001 -- client failures cannot discard the answer or expose transport details.
        return {}
    return result if isinstance(result, dict) and "error" not in result else {}


def _valid_id(value):
    return isinstance(value, str) and 0 < len(value) <= 128 and value.strip() == value


async def _proposal(read, project_id, record_id):
    if not _valid_id(record_id):
        return {}
    row = await _fetch(read, project_id, record_id)
    if (
        row.get("id") == record_id
        and row.get("project", project_id) == project_id
        and row.get("project_id", project_id) == project_id
        and row.get("kind") == "proposal"
        and row.get("mode") in ("requested", "automatic", "backfill")
        and isinstance(row.get("text"), str)
        and row["text"].strip()
        and row.get("corrections") == []
    ):
        return row
    return {}


def _changes(original, draft, verified):
    before, after = original.split("\n"), draft.split("\n")
    label = "已存" if verified else "申请稿"
    lines = [
        "本稿文字有变化，改动未随本次申请保存。"
        if verified
        else "本稿与申请稿文字不同，无法确认本稿已保存。"
    ]
    for tag, i, j, k, end in SequenceMatcher(
        None, before, after, autojunk=False
    ).get_opcodes():
        if tag != "equal":
            old = " / ".join(before[i:j]) or "（无）"
            new = " / ".join(after[k:end]) or "（无）"
            lines.append(f"{label}「{old}」，本稿「{new}」。")
    return "\n".join(lines)


@dataclass(frozen=True)
class ProposalCall:
    """Bind the exact append arguments and the submitting session's read operation.

    The caller handles permission, approval and submission. Pass only the receipt
    from that call, never a search hit or a receipt from another session.
    Client-defined keys can be ordinary words in the plan. Add any private ones
    to hidden explicitly if also present in user-facing text.
    """

    proposal: Proposal
    project_id: str
    idempotency_key: str
    mode: Literal["automatic", "requested"]
    read: Read | None

    def arguments(self):
        return {
            "project_id": self.project_id,
            "idempotency_key": self.idempotency_key,
            "mode": self.mode,
            "kind": "proposal",
            "text": self.proposal.text,
        }

    async def deliver(self, receipt, draft=None, hidden=()) -> Delivery:
        original = self.proposal.text
        body = original if draft is None else draft
        receipt = receipt if isinstance(receipt, dict) else {}
        rid = receipt.get("record_id")
        hidden = (*hidden, self.project_id, rid, receipt.get("request_id"))
        recorded = (
            "error" not in receipt
            and receipt.get("status") == "recorded"
            and _valid_id(rid)
        )
        row = await _proposal(self.read, self.project_id, rid) if recorded else {}
        verified = row.get("mode") == self.mode and row.get("text") == original
        if verified:
            notice = "原提案已记录并按号核实。记录许可不代表批准实施。"
        elif recorded:
            notice = "已记录，未核实正文及后续更正，请按原号核对。"
        else:
            notice = "记录结果不明，请在原授权内核对原项目，暂勿重发。"
        if body != original:
            notice += "\n" + _changes(original, body, verified)
        hidden = (*hidden, row.get("actor"), row.get("request_id"))
        return Delivery(
            "recorded" if recorded else "unknown",
            verified,
            _hide(body, hidden),
            _hide(notice, hidden),
        )


def _decisions(project_id, row, view):
    # Only context evaluates stage, expiration, supersession and conflicting votes.
    # Record-level approvals and connection identity alone cannot establish these.
    source = view.get("review_source")
    if (
        view.get("id") != project_id
        or not isinstance(source, dict)
        or "error" in source
        or source.get("kind") not in ("owner", "git")
        or source != row.get("review_source")
        or not isinstance(view.get("current_decisions"), list)
        or not isinstance(view.get("needs_review"), list)
    ):
        return []
    return [
        f"{d['topic']}（{d['stage']}，{d['version']}）"
        for d in view["current_decisions"]
        if isinstance(d, dict)
        and d.get("project") == project_id
        and d.get("record") == row["id"]
        and d.get("authority") == source["kind"]
        and d.get("stage") == view.get("stage")
        and d.get("topic") not in view["needs_review"]
        and all(
            isinstance(d.get(k), str) and d[k].strip()
            for k in ("topic", "stage", "version")
        )
        and isinstance(d.get("basis"), dict)
        and all(d["basis"].get(k) == row[k] for k in ("id", "kind", "mode", "text"))
    ]


async def handoff(
    project_id: str,
    record_id: str,
    read: Read,
    context: Context,
    *,
    suggestion="",
    hidden=(),
) -> str:
    """Read afresh under the receiving session. Never use the sender's preview."""
    row = await _proposal(read, project_id, record_id)
    view = await _fetch(context, project_id) if row else {}
    decisions = _decisions(project_id, row, view) if row else []
    sections = [
        "项目记录中的提案\n"
        + (row.get("text") or "未核实当前版本，请按原号核对正文及更正。"),
        "已确认决定\n" + ("\n".join(decisions) or "未核实这份提案有当前有效的批准。"),
    ]
    if suggestion:
        sections.append("本端新建议\n" + suggestion)
    hidden = (
        *hidden,
        project_id,
        record_id,
        row.get("actor"),
        row.get("request_id"),
        view.get("request_id"),
    )
    return _hide("\n\n".join(sections), hidden)
