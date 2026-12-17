"""Consent settings on independent synthetic OpenAlong and KB databases."""

import re
import sqlite3
from contextlib import closing
from dataclasses import replace

import pytest
from fastapi.testclient import TestClient
from test_continuous import OWNER, PERSONAL, SUB, Domain
from test_web_console import ROOT, Browser, extract, install_test_login

from personal_open_platform.hub import (
    accounts,
    admin,
    cli,
    entry,
    review,
    services,
    website,
)
from personal_open_platform.hub import (
    review_access as access,
)
from personal_open_platform.hub.store import Fault, Host, uid

ACTION = access.ACTION


def isolated(tmp_path, kind="hub", *, multi=False):
    relay = kind == "hub"
    ep = services.Endpoint(
        "kb",
        "fixture",
        "https://kb.invalid/kb/mcp/",
        {ACTION: services.obj({})},
        fees="待核验",
        delegation={"issuer": PERSONAL, "client_id": "relay-kb", "subject": SUB}
        if relay
        else None,
    )
    d = Domain(
        tmp_path,
        kind,
        {("kb", "fixture"): ep},
        scope="platform.use" if relay else ACTION,
    )
    if relay:
        d.allowed.append("service.request")
        d.clients["codex"]["scopes"] = d.allowed
    if multi:
        d.config["web"] = {"origin": ROOT, "login_client": "root", "port": 18889}
    d.restart()
    d.ep = ep
    d.sid = services.connect(
        d.hub,
        d.endpoints,
        OWNER,
        "kb",
        "合成知识库",
        "fixture",
        [ACTION],
        "synthetic",
        audience=kind,
    )
    d.app_id = "codex" if relay else d.app
    consent = d.sessions.begin(d.app_id, d.allowed, None)
    if multi:
        consent, _ = accounts.consent_options(d.hub, consent, SUB)
        consent = accounts.pick(
            consent, {"cap_query": "yes", "cap_request": "yes", "cap_receipt": "yes"}
        )
    d.ticket = d.sessions.issue(consent, None)
    d.host = d.sessions.authenticate(d.ticket["access_token"])
    d.hub.grant(OWNER, d.host.id, "service", d.sid, [ACTION])
    return d


def configure(d, *, enabled=True, **kw):
    return access.configure(
        d.hub, OWNER, d.host.id, d.sid, d.endpoints, enabled=enabled, **kw
    )


def licenses(d, host=None, ep=None):
    with d.hub.db() as db:
        return access.licenses(db, host or d.host, d.sid, ep or d.ep)


def test_same_delegation_independent_references_and_explicit_fee_policy(tmp_path):
    p, k = isolated(tmp_path), isolated(tmp_path, "kb")
    assert licenses(p) == licenses(k) == []
    reference = configure(p)
    assert not licenses(p)[0]["relay"]
    with pytest.raises(Fault, match="confirm_no_fee"):
        configure(k, reference=reference)
    with pytest.raises(Fault, match="invalid_review_reference"):
        configure(p, reference=reference)
    with pytest.raises(Fault, match="invalid_review_reference"):
        configure(k, reference="not-minted", no_fee=True)
    configure(k, reference=reference, no_fee=True)
    second = uid()
    configure(k, reference=second, no_fee=True, relay=True)
    assert {e["ref"]: e["relay"] for e in licenses(k)} == {
        reference: False,
        second: True,
    }
    assert licenses(k, ep=replace(k.ep, version="2")) == []
    assert licenses(k, ep=replace(k.ep, fees="changed")) == []
    configure(k, reference=second, enabled=False)
    assert [r["ref"] for r in licenses(k)] == [reference]
    original = licenses(p)[0]["version"]
    configure(p, enabled=False)
    assert licenses(p) == [] and licenses(k)
    assert configure(p, relay=True) == reference
    assert licenses(p)[0]["version"] != original and not licenses(k)[0]["relay"]


def test_direct_or_other_client_cannot_inherit(tmp_path):
    d = isolated(tmp_path, "kb")
    ref = configure(d, reference=uid(), no_fee=True)
    ticket = d.sessions.issue(d.sessions.begin("codex", d.allowed, None), None)
    direct = d.sessions.authenticate(ticket["access_token"])
    d.hub.grant(OWNER, direct.id, "service", d.sid, [ACTION])
    assert licenses(d, host=direct) == []
    with pytest.raises(Fault, match="review_unavailable"):
        access.configure(
            d.hub,
            OWNER,
            direct.id,
            d.sid,
            d.endpoints,
            enabled=True,
            reference=ref,
            no_fee=True,
        )
    with pytest.raises(Fault, match="connection_not_found"):
        access.configure(
            d.hub,
            "other",
            d.host.id,
            d.sid,
            d.endpoints,
            enabled=True,
            reference=ref,
            no_fee=True,
        )
    assert not licenses(d, Host(d.host.id, OWNER, "kb"))
    state = d.sessions.issue(
        d.sessions.begin(d.app_id, d.allowed, d.host.id), d.ticket["installation"]
    )
    assert state["restored"]
    assert not licenses(d, d.sessions.authenticate(state["access_token"]))
    with pytest.raises(Fault):
        licenses(d)


def test_second_delegation_cannot_take_over_pending_pairing(tmp_path):
    d = isolated(tmp_path, "kb")
    ref = configure(d, reference=uid(), no_fee=True)
    ticket = d.sessions.issue(d.sessions.begin(d.app_id, d.allowed, None), None)
    other = d.sessions.authenticate(ticket["access_token"])
    d.hub.grant(OWNER, other.id, "service", d.sid, [ACTION])

    def pair_other(reference):
        return access.configure(
            d.hub,
            OWNER,
            other.id,
            d.sid,
            d.endpoints,
            enabled=True,
            reference=reference,
            no_fee=True,
        )

    with pytest.raises(Fault, match="review_reference_in_use"):
        pair_other(ref)
    task = services.request_write(
        d.hub,
        d.host,
        d.endpoints,
        services.operation_id(d.host, d.sid, ACTION),
        {},
        "P",
        review_origin={
            "ref": ref,
            "version": licenses(d)[0]["version"],
            "channel": "card",
        },
    )["task"]
    configure(d, reference=ref, enabled=False)
    with pytest.raises(Fault, match="review_reference_in_use"):
        pair_other(ref)
    other_ref = pair_other(uid())
    with d.hub.db() as db, pytest.raises(Fault, match="review_task_unavailable"):
        review.request(db, other, d.endpoints, task, parent="P", ref=other_ref)
    configure(d, reference=ref, no_fee=True)
    with d.hub.db() as db:
        assert review.request(db, d.host, d.endpoints, task, parent="P", ref=ref)
    restored = d.sessions.issue(
        d.sessions.begin(d.app_id, d.allowed, d.host.id), d.ticket["installation"]
    )
    d.host = d.sessions.authenticate(restored["access_token"])
    assert not licenses(d)
    configure(d, reference=ref, no_fee=True)
    with d.hub.db() as db, pytest.raises(Fault, match="no_pending_task"):
        review.request(db, d.host, d.endpoints, task, parent="P", ref=ref)


@pytest.mark.parametrize(
    "can_request,can_read", [(True, False), (False, True), (False, False), (True, True)]
)
def test_migrate_single_write_limits_to_editable_web_policy(
    tmp_path, can_request, can_read
):
    d = isolated(tmp_path)
    access.set_write_rights(
        d.hub, OWNER, d.host.id, request=can_request, receipt=can_read
    )
    d.config["web"] = {"origin": ROOT, "login_client": "root", "port": 18889}
    d.restart()
    with d.hub.db() as db:
        assert access.write_rights(db, d.host) == (can_request, can_read)
        assert not db.execute("SELECT 1 FROM write_rights").fetchone()
    portal = entry.complete_portal(d.hub, d.host, d.endpoints)
    assert ("request_service_write" in portal) == can_request
    assert ("service_task" in portal) == can_read
    tools = {"search_services", "request_service_write", "service_task"}
    with d.hub.db(True) as db:
        accounts.configure(db, OWNER, d.host.id, tools, set())
    d.restart()
    with d.hub.db() as db:
        assert access.write_rights(db, d.host) == (True, True)
    assert tools <= entry.complete_portal(d.hub, d.host, d.endpoints).keys()


def test_single_limits_and_revocation_are_independent(tmp_path):
    d = isolated(tmp_path)
    ref = configure(d)
    task = services.request_write(
        d.hub,
        d.host,
        d.endpoints,
        services.operation_id(d.host, d.sid, ACTION),
        {},
        "synthetic",
    )["task"]

    def rights():
        with d.hub.db() as db:
            return access.write_rights(db, d.host)

    def state():
        with d.hub.db() as db:
            return db.execute(
                "SELECT state FROM requests WHERE id=?", (task,)
            ).fetchone()[0]

    assert rights() == (True, True)
    configure(d, enabled=False)
    assert state() == "pending" and rights() == (True, True)
    configure(d, relay=True)
    old = licenses(d)[0]
    access.set_write_rights(d.hub, OWNER, d.host.id, request=True, receipt=False)
    assert rights() == (True, False) and not licenses(d) and state() == "pending"
    with pytest.raises(Fault):
        configure(d)
    access.set_write_rights(d.hub, OWNER, d.host.id, request=False, receipt=True)
    assert rights() == (False, True) and state() == "cancelled"
    access.set_write_rights(d.hub, OWNER, d.host.id, request=True, receipt=True)
    assert not licenses(d)
    assert configure(d) == ref
    new = licenses(d)[0]
    assert new["version"] != old["version"] and not new["relay"]
    d.hub.grant(OWNER, d.host.id, "service", d.sid, [])
    d.hub.grant(OWNER, d.host.id, "service", d.sid, [ACTION])
    assert not licenses(d)
    configure(d)
    services.service_status(d.hub, OWNER, d.sid, "disabled")
    services.service_status(d.hub, OWNER, d.sid, "active")
    assert not licenses(d)


def test_checkpoint_and_backup_do_not_restore_consent(tmp_path):
    d = isolated(tmp_path)
    access.set_write_rights(d.hub, OWNER, d.host.id, request=True, receipt=True)
    old = d.hub.checkpoint.read_text()
    configure(d)
    assert old != d.hub.checkpoint.read_text()
    d.restart()
    assert licenses(d)
    path = tmp_path / "copy.sqlite3"
    cli.backup(d.root, path)

    def empty(db):
        for table in ("write_rights", "review_licenses", "review_prompts"):
            assert not db.execute(f"SELECT 1 FROM {table}").fetchone()

    with closing(sqlite3.connect(path)) as snapshot:
        empty(snapshot)
    d.hub.checkpoint.write_text(old)
    d.restart()
    with d.hub.db() as db:
        empty(db)


def test_loopback_settings(tmp_path):
    ref = None
    for kind in ("hub", "kb"):
        d = isolated(tmp_path, kind)
        origin = "http://127.0.0.1:8021"
        app = admin.create_admin(
            d.hub,
            OWNER,
            "synthetic-only-test",
            endpoints=d.endpoints,
            personal_service="kb" if kind == "kb" else None,
            complete=True,
        )
        with TestClient(app, base_url=origin, headers={"origin": origin}) as client:
            assert client.post("/", data={"op": "review_access"}).status_code == 401
            page = client.post(
                "/", data={"op": "login", "login": "synthetic-only-test"}
            )
            assert "允许 Agent 代传后" in page.text
            assert not re.search('name="relay" value="yes" checked', page.text)
            settings = page.text.split('name="op" value="review_access"', 1)[1]
            form = {
                "op": "review_access",
                "mode": "enable",
                "host": d.host.id,
                "target": d.sid,
                "revision": re.search('name="revision" value="([^"]+)"', settings)[1],
            }
            if kind == "kb":
                assert "已核实本版知识库草案无额外费用" in page.text
                form["reference"] = ref
                denied = client.post("/", data=form)
                assert "请先核实本版" in denied.text and not licenses(d)
                form["no_fee"] = "yes"
            done = client.post("/", data=form)
            assert "已更新知识库草案" in done.text
            (item,) = licenses(d)
            if kind == "hub":
                ref = item["ref"]
            assert item["ref"] == ref and ref in done.text
            assert "设置已变更" in client.post("/", data=form).text
            if kind == "hub":
                page = client.post(
                    "/",
                    data={
                        "op": "write_rights",
                        "host": d.host.id,
                        "receipt": "yes",
                        "revision": extract(done, "revision"),
                    },
                )
                assert "已更新此连接" in page.text and not licenses(d)


def test_web_owner_and_multi_policy(tmp_path, monkeypatch):
    install_test_login(monkeypatch)
    # Exercise the legacy per-connection settings before the owner migrates.
    monkeypatch.setattr(accounts.account_policy, "initialize", lambda db, owner: None)
    d = isolated(tmp_path, multi=True)
    d.site = website.create_site(
        d.hub, d.endpoints, d.config, d.issuer, d.issuer + "/jwks"
    )
    user = Browser(d).login(SUB)
    tools = ["search_services", "request_service_write", "service_task"]
    user.change(d.host.id, tools=tools)
    page = user.http.get("/console/agents")
    assert "允许 Agent 代传后" in page.text
    form = {
        "host": d.host.id,
        "target": d.sid,
        "tab": "agents",
        "mode": "enable",
        "revision": extract(page, "revision"),
        "relay": "yes",
    }
    other = Browser(d).login("second", user.invite())
    assert other.post("review_access", **form).status_code == 404
    assert user.post("review_access", **form, csrf="wrong").status_code == 403
    assert not licenses(d)
    assert user.post("review_access", **form).status_code == 303
    (item,) = licenses(d)
    assert item["relay"] and item["ref"] in user.http.get("/console/agents").text
    assert item["ref"] not in other.http.get("/console/agents").text
    assert user.post("review_access", **form).status_code == 409
    with pytest.raises(Fault):
        access.set_write_rights(d.hub, OWNER, d.host.id, request=True, receipt=True)
    user.change(d.host.id, tools=tools[:2])
    with d.hub.db() as db:
        assert access.write_rights(db, d.host) == (True, False)
    user.change(d.host.id, tools=tools)
    assert not licenses(d)
    assert configure(d) == item["ref"]
    assert licenses(d)[0]["version"] != item["version"]
    key, _ = user.key()
    user.change(key, tools=tools)
    user.change(key, kind="service", target=d.sid, rights=[ACTION])
    with pytest.raises(Fault):
        access.configure(d.hub, OWNER, key, d.sid, d.endpoints, enabled=True)
