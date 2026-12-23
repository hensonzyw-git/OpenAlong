from personal_open_platform.hub.daily_resolution import archive


def test_snapshot_time_is_not_work_time():
    page = {
        "source_checked_at": 13,
        "commit": "old",
        "text": "全文",
        "next_offset": None,
    }
    r = archive("kb.read_page", {}, page)
    assert r["body_state"] == "complete" and r["source_checked_at"] == 13
    assert r["document_time"] is None and r["continuation_relation"] == "unverified"
    assert (
        r["coverage_state"] == "authorized_archive_only"
        and r["index_state"] == "snapshot"
    )
    assert archive("kb.search", {}, {"hits": []})["body_state"] == "summary_only"
    assert (
        archive("kb.read_page", {}, {"error": "source_unavailable"})["body_state"]
        == "unreadable"
    )
    assert archive("kb.read_page", {"offset": 2}, page)["body_state"] == "partial"
