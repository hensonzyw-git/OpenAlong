"""Evidence describes only the object and range actually retrieved."""

from .store import now


def evidence(
    state,
    *,
    daily=False,
    version=None,
    checked=None,
    stored=None,
    delivered=None,
    relation="unverified",
):
    return {
        "source_type": "daily_project" if daily else "archive",
        "source_label": "日常项目" if daily else "已授权归档",
        "source_version": version,
        "delivered_at": delivered,
        "stored_at": stored,
        "document_time": None,
        "source_checked_at": checked,
        "retrieved_at": now(),
        "body_state": state,
        "coverage_state": "authorized_daily_only"
        if daily
        else "authorized_archive_only",
        "index_state": "snapshot" if checked else "unknown",
        "continuation_relation": relation,
    }


def archive(action, args, result):
    # The knowledge provider reports when the snapshot was checked.
    state = "unreadable"
    from .services import read_success

    if not read_success(result):
        return evidence(state)
    if action == "kb.search" and isinstance(result.get("hits"), list):
        state = "summary_only"
    elif (
        action == "kb.read_page"
        and isinstance(result.get("text"), str)
        and result["text"]
    ):
        complete = not (args.get("offset") or args.get("line_start")) and ended(result)
        state = "complete" if complete else "partial"
    return evidence(
        state, version=result.get("commit"), checked=result.get("source_checked_at")
    )


def ended(page):
    return page.get("next_offset") is None and (
        page.get("has_more") is False
        or ("next_offset" in page and not page.get("has_more"))
    )
