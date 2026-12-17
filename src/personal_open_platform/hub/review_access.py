"""Owner-only settings for in-conversation review of KB drafts."""

import json
import re

from . import accounts
from .continuous import JOIN
from .store import Host, active, digest, encode, now, permissions, require, uid

ACTION = "kb.propose_update"
REQUEST = {"search_services", "request_service_write"}


def write_rights(db, host):
    """Additional limits only. Callers still check service.request and action grants."""
    if host.version is None or host.audience != "hub":
        return True, True
    row = db.execute(
        "SELECT request,receipt FROM write_rights WHERE host=?", (host.id,)
    ).fetchone()
    request, receipt = map(bool, row) if row else (True, True)
    tools = accounts.restrictions(db, host)
    if tools is not None:
        request &= REQUEST <= tools
        receipt &= "service_task" in tools
    return request, receipt


def _binding(db, owner, hid):
    row = db.execute(
        JOIN + "WHERE h.owner=? AND h.id=? AND h.revoked IS NULL", (owner, hid)
    ).fetchone()
    require(row, "connection_not_found", 404)
    return row


def set_write_rights(hub, owner, hid, *, request, receipt, expected=None):
    """Single-owner console equivalent of the existing web tool selection."""
    sessions = hub.continuous
    require(sessions and not sessions.multi and sessions.audience == "hub")
    require(type(request) is bool and type(receipt) is bool, "invalid_input", 400)
    with hub.db(True) as db:
        row = _binding(db, owner, hid)
        require(
            "service.request" in json.loads(row["scopes"]) and row["expires"] > now()
        )
        old = write_rights(db, _host(row))
        if expected is not None:
            require(expected == _revision(row, old), "policy_changed", 409)
        db.execute(
            "INSERT OR REPLACE INTO write_rights VALUES(?,?,?)", (hid, request, receipt)
        )
        if not request or not receipt:
            accounts.suspend_reviews(db, hid)
        if not request:
            db.execute(
                "UPDATE requests SET state='cancelled',payload=NULL WHERE host=? AND state='pending'",
                (hid,),
            )


def _host(row):
    return Host(
        row["id"],
        row["owner"],
        row["audience"],
        frozenset(json.loads(row["scopes"])),
        row["version"],
        row["checked_until"],
    )


def _revision(row, values):
    return digest(encode([row["id"], row["version"], values]))


def _eligible(db, host, s, ep, row):
    if (
        s["provider"] != "kb"
        or s["audience"] != host.audience
        or s["status"] != "active"
        or not ep
        or not ep.enabled
        or ep.provider != "kb"
        or s["contract"] != ep.fingerprint
        or ACTION not in ep.schemas
        or ACTION not in json.loads(s["actions"])
        or ACTION not in permissions(db, host, "service", s["id"])
        or row["app"].startswith(":")
    ):
        return False
    if host.audience == "hub":
        return bool(
            ep.delegation
            and not row["delegated"]
            and {"platform.use", "service.request"} <= host.scopes
            and all(write_rights(db, host))
        )
    return bool(
        host.audience == "kb"
        and not ep.delegation
        and row["delegated"]
        and ACTION in host.scopes
    )


def _records(db, row, sid, contract):
    return [
        {
            "ref": r["ref"],
            "version": r["version"],
            "relay": bool(r["relay"]),
            "enabled": bool(r["enabled"]),
        }
        for r in db.execute(
            """SELECT ref,version,relay,enabled FROM review_licenses
            WHERE owner=? AND host=? AND service=? AND binding=? AND client=? AND contract=?
              AND action=? AND (no_fee=1 OR ?='hub') ORDER BY ref""",
            (
                row["owner"],
                row["id"],
                sid,
                row["version"],
                row["app"],
                contract,
                ACTION,
                row["audience"],
            ),
        )
    ]


def licenses(db, host, sid, ep):
    """Return no authority for short-lived, key-based or direct connections."""
    if host.version is None or host.audience not in ("hub", "kb"):
        return []
    active(db, host)
    row = _binding(db, host.owner, host.id)
    service = db.execute(
        "SELECT * FROM services WHERE id=? AND owner=?", (sid, host.owner)
    ).fetchone()
    if not service or not _eligible(db, host, service, ep, row):
        return []
    return [
        {"ref": r["ref"], "version": r["version"], "relay": r["relay"]}
        for r in _records(db, row, sid, service["contract"])
        if r["enabled"]
    ]


def settings(hub, db, owner, hid, endpoints):
    """Return only fields needed by the authenticated owner forms."""
    row = _binding(db, owner, hid)
    host = _host(row)
    view = {"reviews": [], "limits": None}
    if row["expires"] <= now() or not hub.continuous.registered(row):
        return view
    if (
        not hub.continuous.multi
        and host.audience == "hub"
        and "service.request" in host.scopes
    ):
        rights = write_rights(db, host)
        view["limits"] = {
            "request": rights[0],
            "receipt": rights[1],
            "revision": _revision(row, rights),
        }
    for s in db.execute(
        "SELECT * FROM services WHERE owner=? AND provider='kb'", (owner,)
    ):
        ep = endpoints.get(("kb", s["resource"]))
        if _eligible(db, host, s, ep, row):
            records = _records(db, row, s["id"], s["contract"])
            view["reviews"].append(
                {
                    "sid": s["id"],
                    "label": s["label"],
                    "resource": s["resource"],
                    "contract": s["contract"],
                    "version": ep.version,
                    "provider": host.audience == "kb",
                    "records": records,
                    "revision": _revision(row, [s["id"], s["contract"], records]),
                }
            )
    return view


def configure(
    hub,
    owner,
    hid,
    sid,
    endpoints,
    *,
    enabled,
    relay=False,
    reference=None,
    no_fee=False,
    expected=None,
    web_token=None,
):
    sessions = hub.continuous
    require(sessions and sessions.audience in ("hub", "kb"))
    require(
        all(type(x) is bool for x in (enabled, relay, no_fee)), "invalid_input", 400
    )
    provider = sessions.audience == "kb"
    if provider:
        require(
            isinstance(reference, str) and re.fullmatch("[0-9a-f]{32}", reference),
            "invalid_review_reference",
            400,
        )
        require(not enabled or no_fee, "confirm_no_fee", 400)
    else:
        require(reference is None, "invalid_review_reference", 400)
    if enabled:
        with hub.db() as db:
            row = _binding(db, owner, hid)
            require(sessions.registered(row) and row["expires"] > now())
        sessions.check_current(row)
    with hub.db(True) as db:
        if web_token is not None:
            require(accounts.session(db, web_token)["owner"] == owner)
        binding = _binding(db, owner, hid)
        if enabled:
            require(binding["version"] == row["version"], "policy_changed", 409)
            hub.requesting_host(db, hid, owner)
        entries = settings(hub, db, owner, hid, endpoints)["reviews"]
        item = next((it for it in entries if it["sid"] == sid), None)
        require(item, "review_unavailable", 403)
        if expected is not None:
            require(expected == item["revision"], "policy_changed", 409)
        records = item["records"]
        if provider:
            records = [r for r in records if r["ref"] == reference]
            if enabled and not records:
                # An opt-out leaves S pending on the original delegation.
                # Keep its pairing number reserved until the task is closed.
                conflict = db.execute(
                    """SELECT 1 FROM review_licenses WHERE ref=?
                    UNION ALL
                    SELECT 1 FROM review_origins o JOIN requests r ON r.id=o.task
                    WHERE o.reference=? AND r.state='pending'
                      AND (r.host<>? OR r.service<>?) LIMIT 1""",
                    (reference, reference, hid, sid),
                ).fetchone()
                require(not conflict, "review_reference_in_use", 409)
        require(enabled or records, "review_unavailable", 409)
        ref = records[0]["ref"] if records else reference or uid()
        if provider and not enabled:
            db.execute(
                "DELETE FROM review_licenses WHERE host=? AND service=? AND ref=?",
                (hid, sid, ref),
            )
        else:
            # Keep the platform pairing number stable across owner opt-out.
            # Each change still invalidates previously issued challenges.
            db.execute(
                """INSERT OR REPLACE INTO review_licenses
                (host,service,ref,owner,client,binding,contract,action,version,enabled,relay,no_fee)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    hid,
                    sid,
                    ref,
                    owner,
                    binding["app"],
                    binding["version"],
                    item["contract"],
                    ACTION,
                    uid(),
                    enabled,
                    enabled and relay,
                    provider and no_fee,
                ),
            )
        if sessions.multi:
            accounts.log(
                db,
                owner,
                "review_access",
                hid,
                "disabled" if not enabled else "relay" if relay else "direct",
            )
        return ref


def submit(hub, owner, form, endpoints, *, web_token=None):
    mode = form.get("mode")
    require(mode in ("enable", "disable"), "invalid_input", 400)
    return configure(
        hub,
        owner,
        form.get("host"),
        form.get("target"),
        endpoints,
        enabled=mode == "enable",
        relay=form.get("relay") == "yes",
        reference=form.get("reference"),
        no_fee=form.get("no_fee") == "yes",
        expected=form.get("revision", ""),
        web_token=web_token,
    )
