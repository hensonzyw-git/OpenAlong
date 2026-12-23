import jsonschema
import pytest
from daily_fixture import daily_domain  # noqa: F401

from personal_open_platform.hub.daily_tools import OAUTH, SUBMIT, dispatch
from personal_open_platform.hub.store import Fault


def fork(x):
    root = x.save(body="原稿")
    base = x.call("read", version_id=root)["base_proof"]
    a, b = (
        x.save(body=body, intent="continue", base_proof=base)
        for body in ("包车出发", "东门集合")
    )
    return x.call("read", version_id=a), x.call("read", version_id=b)


def test_sibling_text_requires_branch_resolution(daily):
    x = daily
    a, b = fork(x)
    req = x.request(body=b["body"], intent="continue", base_proof=a["base_proof"])
    host = x.d.sessions.authenticate(x.a)
    with pytest.raises(Fault, match="branch_changed") as error:
        dispatch(x.hub, host, {}, "daily_project_submit", req, OAUTH)
    assert error.value.status == 409
    assert {r["version_id"] for r in x.call("search")["matches"]} == {
        a["version_id"],
        b["version_id"],
    }
    with x.hub.db() as db:
        assert db.execute("SELECT count(*) FROM daily_versions").fetchone()[0] == 3


def test_superseded_sibling_text_becomes_current(daily):
    x = daily
    a, b = fork(x)
    current = x.save(
        body="包车，周日出发",
        user="选包车版本",
        intent="continue",
        base_proof=a["base_proof"],
        resolution={
            "selected_version": a["version_id"],
            "superseded_tips": [b["version_id"]],
            "frontier_proof": a["frontier_proof"],
            "choice_message": 2,
        },
    )
    base = x.call("read", version_id=current)["base_proof"]
    req = x.request(body=b["body"], intent="continue", base_proof=base)
    version = x.call("submit", **req)["versions"][0]
    assert (
        version["classification"] == "new_version" and version["duplicate_of"] is None
    )
    assert version["parent_version_id"] == current
    assert [r["version_id"] for r in x.call("search", x.b)["matches"]] == [
        version["version_id"]
    ]


def test_late_parent_and_ancestor_copies_keep_current_tip(daily):
    x = daily
    root = x.save(body="初稿")
    first = x.call("read", version_id=root)["base_proof"]
    second = x.save(body="二稿", intent="continue", base_proof=first)
    base = x.call("read", version_id=second)["base_proof"]
    current = x.save(body="三稿", intent="continue", base_proof=base)
    for proof in (first, base):
        req = x.request(body="初稿", intent="continue", base_proof=proof)
        version = x.call("submit", **req)["versions"][0]
        assert (
            version["classification"] == "duplicate" and version["duplicate_of"] == root
        )
        assert [r["version_id"] for r in x.call("search")["matches"]] == [current]


def test_parallel_choice_historical_and_duplicate(daily):
    x = daily

    def read(vid, token=None):
        return x.call("read", token, version_id=vid)["base_proof"]

    def edit(vid, text, token=None, **options):
        return x.save(
            token, body=text, intent="continue", base_proof=read(vid, token), **options
        )

    first = x.save(body="周日出发")
    v2 = edit(first, "周日出发。", title="新的标题")
    va = edit(v2, "周日出发，包车")
    vb = edit(v2, "周日出发，东门集合", x.b)
    matches = x.call("search", query="春游")["matches"]
    assert {r["version_id"] for r in matches} == {va, vb}
    assert "包车" in str(matches[0]["difference"])
    choice = {
        "frontier_proof": matches[0]["frontier_proof"],
        "selected_version": va,
        "superseded_tips": [vb],
        "choice_message": 2,
    }
    vc = edit(va, "包车，周日出发。", user="选包车版本", resolution=choice)
    assert x.call("read", version_id=vb)["body"].endswith("东门集合")
    edit(first, "周日出发")
    assert [r["version_id"] for r in x.call("search")["matches"]] == [vc]
    vd = edit(vb, "东门出发")
    assert {r["version_id"] for r in x.call("search")["matches"]} == {vc, vd}
    stale = x.request(
        intent="continue", base_proof=read(va), resolution=choice, body="迟到"
    )
    assert x.call("submit", **stale)["error"] == "branch_changed"
    with x.hub.db() as db:
        assert (
            db.execute(
                "SELECT count(*) FROM daily_versions WHERE duplicate_of=?", (first,)
            ).fetchone()[0]
            == 1
        )


def test_restore_schema_requires_user_and_old_full_read(daily):
    x = daily
    old = x.save(body="原稿")
    proof = x.call("read", version_id=old)["base_proof"]
    current = x.save(body="修改", intent="continue", base_proof=proof)
    base = x.call("read", version_id=current)["base_proof"]
    req = x.request(
        body="原稿",
        intent="restore_content",
        base_proof=base,
        restore_source_proof=proof,
        choice_message=2,
        user="恢复原稿",
    )
    validator = jsonschema.Draft202012Validator(SUBMIT)
    d = req["deliveries"][0]
    for k in ("restore_source_proof", "choice_message"):
        val = d.pop(k)
        assert not validator.is_valid(req)
        d[k] = val
    d["intent"] = "continue"
    assert not validator.is_valid(req)
    d.update(intent="restore_content", choice_message=1)
    assert x.call("submit", **req).get("error")
    d["choice_message"] = 2
    result = x.call("submit", **req)["versions"][0]
    assert result["parent_version_id"] == current and not result["duplicate_of"]
    other = x.save(body="原稿")
    assert other != old and len(x.call("search")["matches"]) == 2


def test_resolution_is_immutable_and_deletion_never_promotes_history(daily):
    from contextlib import closing

    from test_daily_recovery import preview
    from test_daily_vault import denied

    from personal_open_platform.hub import vault

    x = daily
    first = x.save()
    base = x.call("read", version_id=first)["base_proof"]
    a, b = (
        x.save(body=body, intent="continue", base_proof=base)
        for body in ("方向一", "方向二")
    )
    chosen = x.call("read", version_id=a)
    v = x.save(
        body="确定方向一",
        intent="continue",
        base_proof=chosen["base_proof"],
        resolution={
            "choice_message": 2,
            "selected_version": a,
            "frontier_proof": chosen["frontier_proof"],
            "superseded_tips": [b],
        },
    )
    with x.hub.db() as db, closing(vault.clone(db)) as copy:
        denied(copy, "DELETE FROM daily_branch_resolutions")
        denied(copy, "UPDATE daily_branch_resolutions SET version=superseded_tip")
        denied(
            copy,
            "INSERT OR REPLACE INTO daily_branch_resolutions SELECT * FROM daily_branch_resolutions",
        )
    x.post(
        "delete_confirm",
        status=200,
        **preview(x, x.call("read", version_id=v)["conversation_id"]),
    )
    assert x.call("read", version_id=b)["body"] == "方向二"
    assert all(
        i["branch_state"] == "historical" and not i["tip_ids"]
        for i in x.call("search")["matches"]
    )
