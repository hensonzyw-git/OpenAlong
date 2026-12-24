from daily_fixture import daily_domain  # noqa: F401
from test_web_console import listed


def test_lookup_discovery_rechecks_grants_on_cached_tools(daily):
    from test_continuous import mcp, rpc
    from test_daily_archive import setup

    from personal_open_platform.hub import projects, services

    x = daily
    setup(x)
    x.save(body="仅在交付中出现的内容")
    names = ("project_list", "search_services", "execute_read_tool")

    def discover(token, *, search, read=False):
        tools = mcp(x.d.http, x.d.path, token).json()["result"]["tools"]
        descriptions = {t["name"]: t["description"] for t in tools}
        assert ("daily_project_search" in descriptions) == search
        for name in names:
            assert ("daily_project_search" in descriptions[name]) == search
            assert ("daily_project_read" in descriptions[name]) == read
        catalog = rpc(x.d.http, token, "project_list", {})
        assert catalog["projects"] == []
        available = rpc(x.d.http, token, "search_services", {})
        assert available["status"] == "available"
        empty = rpc(x.d.http, token, "search_services", {"query": "无此服务"})
        assert empty["status"] == "no_match" and empty["hint"]
        for response in (catalog, available, empty):
            assert ("daily_search_hint" in response) == search
            if search:
                hint = response["daily_search_hint"]
                assert "daily_project_search" in hint and "旧归档" in hint
                assert ("daily_project_read" in hint) == read
                assert all(hint in descriptions[name] for name in names)
            assert "仅在交付中出现的内容" not in str(response)

    reader = x.connect(rights=["search", "read"])
    discover(reader, search=True, read=True)
    discover(x.connect(rights=["search"]), search=True)
    discover(x.connect(rights=["read"]), search=False)
    discover(x.connect(rights=[]), search=False)
    discover(x.browser.key()[1], search=False)
    host = x.d.sessions.authenticate(reader)
    # A separate transport using the same host has no discovery hint.
    assert "daily_search_hint" not in services.search(x.hub, host, x.d.endpoints)
    assert "daily_search_hint" not in projects.project_call(
        x.hub, host, "project.list", {}
    )
    x.post("revoke", host=host.id)
    discover(reader, search=False)
    discover(x.a, search=True, read=True)


def test_daily_roundtrip(daily):
    x = daily
    assert "daily_project_submit" in listed(x.d, x.a)
    assert "daily_project_deliver" in listed(x.d, x.a)
    x.post("model_enable")
    vid = x.save()
    assert x.call("read", x.b, version_id=vid)["body"].endswith("🌲\n")
    assert x.run() == 1
    assert x.run() == 0
    assert "寒暄" in x.browser.http.get("/console/daily-project?view=folds").text


def test_paused_receipt_and_revoke(daily):
    x = daily
    req = x.request()
    event = {k: v for k, v in req.items() if k.startswith("submission_")}
    assert x.call("receipt", **event)["status"] == "not_confirmed"
    assert x.call("submit", **req)["prefix_proof"]
    assert x.call("receipt", x.b, **event).get("error")
    x.post("pause")
    r = x.call("receipt", **event)
    assert r["status"] == "verified" and "prefix_proof" not in r
    assert "daily_project_submit" not in listed(x.d, x.a)
    assert "submission_id" not in x.call("status", purpose="delivery")
    x.post("resume")
    assert x.call("submit", **req).get("error")
    assert "prefix_proof" not in x.call("receipt", **event)
    x.post("close")
    assert not any(k.startswith("daily_project_") for k in listed(x.d, x.a))
    x.post("enable")
    assert x.call("search").get("error")


def test_denied_entries_proactive_and_disabled(daily):
    from test_account_policy import set_rule
    from test_hub import auth

    from personal_open_platform.hub import accounts, daily_project

    x = daily
    key = x.browser.key()[1]
    ungranted = x.connect(rights=[])
    for denied in (key, ungranted):
        assert "daily_project_status" not in listed(x.d, denied)
        assert x.call("search", denied).get("error")
    assert (
        x.d.http.post(
            "/tools/daily_project_submit", headers=auth(x.a), content=b"invalid"
        ).status_code
        == 404
    )
    read = x.connect(rights=["read"])
    assert "daily_project_submit" not in listed(x.d, read)
    assert "daily_project_deliver" not in listed(x.d, read)
    assert (
        x.d.http.post(
            "/tools/daily_project_deliver", headers=auth(x.a), content=b"invalid"
        ).status_code
        == 404
    )
    assert not x.call("status", read, purpose="delivery").get("submission_proof")
    assert not x.call("status", purpose="inspect").get("submission_id")
    x.post("model_enable")
    x.save()
    set_rule(x.browser, "defaults", create="1", preset=["project.list"])
    assert "daily_project_submit" not in listed(x.d, x.b)
    with x.hub.db(True) as db:
        old = daily_project.project(db, x.owner)
        accounts.end_access(db, x.owner)
        new = daily_project.project(db, x.owner)
        assert new["state"] == "closed" and all(
            old[k] != new[k] for k in ("access_epoch", "submit_epoch")
        )
        for table in ("daily_access", "daily_model_grants"):
            assert not db.execute(f"SELECT * FROM {table}").fetchone()
        assert db.execute("SELECT state FROM daily_jobs").fetchone()[0] == "cancelled"


def test_expired_submission_read_only_receipt_and_wrong_transport(daily, monkeypatch):
    from dataclasses import replace

    import pytest

    from personal_open_platform.hub import daily_delivery, daily_project, daily_tools
    from personal_open_platform.hub.store import Fault, now

    x = daily
    args = x.request()
    event = {k: v for k, v in args.items() if k.startswith("submission_")}
    assert x.call("submit", **args)["status"] == "committed"
    pending = x.request()
    at = now() + 1900
    for module in daily_project, daily_delivery:
        monkeypatch.setattr(module, "now", lambda: at)
    assert x.call("receipt", **event)["verification"] == "verified"
    assert x.call("submit", **pending)["error"] == "submission_expired"
    host = x.d.sessions.authenticate(x.a)
    for changed in (
        {"transport": "tools"},
        {"authentication": "key"},
        {"audience": "project"},
        {"complete": False},
        {"multi": False},
    ):
        entry = replace(daily_project.OAUTH, **changed)
        assert not daily_tools.available(x.hub, host, entry)
        with pytest.raises(Fault):
            daily_tools.dispatch(x.hub, host, {}, "daily_project_receipt", event, entry)


def test_denies_erroneous_access_row_for_muse_and_key(daily):
    from contextlib import closing

    import pytest

    from personal_open_platform.hub import accounts, continuous, daily_project, vault
    from personal_open_platform.hub.store import Fault

    x = daily
    host = x.d.sessions.authenticate(x.a)
    with x.hub.db() as db, closing(vault.clone(db)) as copy:
        for client in accounts.KEY, continuous.MUSE:
            copy.execute("UPDATE sessions SET client=? WHERE host=?", (client, host.id))
            with pytest.raises(Fault):
                daily_project.access(copy, x.hub, host, daily_project.OAUTH)


def test_delivery_readback_without_conversation_permission(daily):
    x = daily
    reader = x.connect(rights=["read"])
    status = x.call("status", reader, purpose="inspect")
    assert status["can_read"] and not status["can_read_context"]
    assert not status["can_search"] and not status["can_submit"]
    text = "春游计划\n\n周日出发。\n" * 1500
    event = x.request(body=text)
    reply = x.call("submit", **event)
    assert reply["verification"] == "verified"
    proof = {k: event[k] for k in ("submission_id", "submission_proof")}
    assert x.call("receipt", **proof)["verification"] == "verified"
    assert x.call("receipt", reader, **proof)["error"] == "forbidden"
    version = reply["versions"][0]
    assert "body" not in version
    context = x.call("context", reader, conversation_id=reply["conversation_id"])
    assert context["error"] == "forbidden"
    assert x.call("search", reader, query="春游")["error"] == "forbidden"
    page = x.call("read", reader, version_id=version["version_id"])
    assert page["next_cursor"] and "base_proof" not in page
    body = page["body"]
    while page["next_cursor"]:
        page = x.call(
            "read", reader, version_id=version["version_id"], cursor=page["next_cursor"]
        )
        body += page["body"]
    assert page["base_proof"] and body == text


def test_owner_scope_rechecks_existing_grants_and_direct_requests(daily, monkeypatch):
    x = daily
    saved = x.save()
    form = x.request()
    monkeypatch.setenv("POP_DAILY_OWNER_ONLY", "1")
    with x.hub.db(True) as db:
        db.execute("UPDATE members SET admin=1 WHERE owner=?", (x.owner,))
    tools = listed(x.d, x.a)
    assert "project_list" in tools
    assert not any(t.startswith("daily_project_") for t in tools)
    assert x.call("read", x.b, version_id=saved).get("error")
    assert x.call("submit", **form).get("error")
    assert x.call("status", purpose="delivery").get("error")
    assert "/console/daily-project" not in x.browser.http.get("/console/projects").text
    assert x.browser.http.get("/console/daily-project?view=settings").status_code == 404

    def unexpected_preflight(*args):
        raise AssertionError("denied account must not trigger a role check")

    monkeypatch.setattr(x.hub.continuous, "check_current", unexpected_preflight)
    x.post("grant", host="invalid", rights=["submit"], status=404)
    x.post("pause", status=404)
    x.post("model_review", status=404)
    monkeypatch.delenv("POP_DAILY_OWNER_ONLY")
    assert x.call("read", x.b, version_id=saved)["body"].endswith("🌲\n")


def test_owner_scope_verifies_principal_preserves_invitations(daily, monkeypatch):
    from test_web_console import Browser

    from personal_open_platform.hub import daily_project as dp

    x = daily
    service = x.hub.continuous
    owner = x.d.admin
    url = "/console/daily-project"
    invitation = owner.invite()
    for value in ("", "0", "true"):
        monkeypatch.setenv("POP_DAILY_OWNER_ONLY", value)
        assert owner.http.get(url).status_code == 404
        assert owner.post("dp_enable", tab="daily-project").status_code == 404
    monkeypatch.setenv("POP_DAILY_OWNER_ONLY", "1")
    assert owner.http.get(url).status_code == 200
    assert owner.post("dp_enable", tab="daily-project").status_code == 303
    member = Browser(x.d).login("invited", invitation)
    assert member.http.get("/console/projects").status_code == 200
    assert member.http.get(url).status_code == 404
    assert (
        member.post("dp_enable", tab="daily-project", owner=owner.owner).status_code
        == 404
    )
    with x.hub.db() as db:
        assert dp.project(db, owner.owner)["state"] == "active"
        assert dp.project(db, member.owner) is None
        assert dp.allowed_account(db, service, owner.owner)
        for field in ("issuer", "subject", "identity"):
            with monkeypatch.context() as patch:
                patch.setattr(service, field, "unmatched")
                assert not dp.allowed_account(db, service, owner.owner)


def test_bound_owner_needs_explicit_grant_and_active_membership(daily, monkeypatch):
    from test_account_policy import set_rule
    from test_web_console import SUB, agent

    from personal_open_platform.hub import daily_project as dp

    monkeypatch.setenv("POP_DAILY_OWNER_ONLY", "1")
    d = daily.d
    admin = d.admin
    set_rule(
        admin,
        "defaults",
        proactive="1",
        create="1",
        preset=["project.list", "project.append"],
    )
    token = agent(d, SUB, [])().json()
    assert admin.post("dp_enable", tab="daily-project").status_code == 303
    assert "daily_project_status" not in listed(d, token["access_token"])
    with d.hub.db() as db:
        revision = dp.project(db, admin.owner)["revision"]
    grant = admin.post(
        "dp_grant",
        tab="daily-project",
        revision=revision,
        host=token["binding"],
        rights=["read", "submit"],
        confirm="yes",
    )
    assert grant.status_code == 303
    assert "daily_project_submit" in listed(d, token["access_token"])
    vid = daily.save(token=token["access_token"])
    assert daily.call("read", token["access_token"], version_id=vid)["body"].endswith(
        "🌲\n"
    )
    with d.hub.db(True) as db:
        db.execute("UPDATE members SET enabled=0 WHERE owner=?", (admin.owner,))
        assert not dp.allowed_account(db, d.hub.continuous, admin.owner)
