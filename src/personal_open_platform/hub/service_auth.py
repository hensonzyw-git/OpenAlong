"""OpenAlong as an OAuth public client. Never share the platform's own tokens."""

import re
from urllib.parse import urlencode

from .continuous import secret
from .identity import challenge
from .outbound import destination
from .store import Fault, clean, digest, now, require

WRITE = re.compile(
    r"write|modify|creat|append|insert|update|delete|manage|admin|publish|destruct|"
    r"payment|purchase|charge|billing|full[_:-]?access|写入|付款|扣费|修改|删除|创建",
    re.IGNORECASE,
)
SCOPE = re.compile(r"[\x21\x23-\x5b\x5d-\x7e]{1,160}")


def allowed_scope(value):
    if not isinstance(value, str) or not SCOPE.fullmatch(value) or "*" in value:
        return False
    # A plural resource such as updates:read is distinct from an update grant.
    name = re.sub(r"(?i)(^|[.:/])updates(?=[.:/]read$)", r"\1", value)
    return not WRITE.search(name) and not re.search(
        r"(?i)(?:^|[.:/_-])(?:send|post|remove|edit|set|pay|paid|fee|transfer|all|full|rw)(?:$|[.:/_-])",
        name,
    )


def default_read_scope(value):
    # No requested scope to compare against. Only accept explicit read grants.
    return allowed_scope(value) and bool(
        re.fullmatch(
            r"(?:[a-z0-9]+[.:/_-])*read(?:[_-]?only)?|read[.:/_-][a-z0-9]+",
            value,
            re.IGNORECASE | re.ASCII,
        )
    )


def credential(value):
    require(
        isinstance(value, str)
        and re.fullmatch(r"[!-~]{1,8192}", value)
        and not value.startswith(("pop_", "oa_key_", "oa_muse_")),
        "invalid_credential",
        400,
    )
    return value


def external(db, value):
    # Even an accidentally pasted platform bearer must not leave this domain.
    proof = digest(credential(value))
    require(
        not db.execute(
            """SELECT hash FROM accesses WHERE hash=?
        UNION SELECT hash FROM refreshes WHERE hash=?
        UNION SELECT hash FROM browsers WHERE hash=?
        UNION SELECT hash FROM invites WHERE hash=?
        UNION SELECT proof FROM sessions WHERE proof=?""",
            (proof,) * 5,
        ).fetchone(),
        "invalid_credential",
        400,
    )


def metadata(origin):
    return {
        "client_id": origin + "/oauth/client.json",
        "client_name": "OpenAlong",
        "redirect_uris": [origin + "/oauth/service"],
        "token_endpoint_auth_method": "none",
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
    }


def read_document(wire, urls):
    for url in dict.fromkeys(urls):
        status, _, body = wire("GET", url)
        if status == 200:
            return body
        require(status in (401, 404, 405), "discovery_failed", 502)
    raise Fault("discovery_unsupported", 400)


def discover(wire, url):
    parts = destination(url)
    base = "https://" + parts.netloc
    standard = base + "/.well-known/oauth-protected-resource"
    urls = [standard + parts.path, standard]
    status, h, _ = wire(
        "POST",
        url,
        data={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "OpenAlong", "version": "1.0"},
            },
        },
        headers={"Accept": "application/json, text/event-stream"},
    )
    hint = h.get("www-authenticate", "") if status == 401 else ""
    match = re.search(r'\bresource_metadata="([^"]+)"', hint, re.IGNORECASE)
    if match:
        require(destination(match[1]).netloc == parts.netloc, "resource_mismatch", 400)
        urls.insert(0, match[1])
    resource = read_document(wire, urls)
    require(resource.get("resource") == url, "resource_mismatch", 400)
    servers = resource.get("authorization_servers")
    require(isinstance(servers, list) and len(servers) == 1, "ambiguous_issuer", 400)
    issuer = servers[0]
    host = destination(issuer)
    root = "https://" + host.netloc
    meta = read_document(
        wire,
        [
            root + "/.well-known/oauth-authorization-server" + host.path,
            root + "/.well-known/openid-configuration" + host.path,
            issuer.rstrip("/") + "/.well-known/openid-configuration",
        ],
    )
    require(meta.get("issuer") == issuer, "issuer_mismatch", 400)
    require(
        all(
            isinstance(meta.get(k, []), list)
            for k in (
                "code_challenge_methods_supported",
                "response_types_supported",
                "token_endpoint_auth_methods_supported",
            )
        ),
        "oauth_incompatible",
        400,
    )
    require(
        "S256" in (meta.get("code_challenge_methods_supported") or [])
        and "code" in (meta.get("response_types_supported") or ["code"])
        and "none" in meta.get("token_endpoint_auth_methods_supported", ["none"]),
        "oauth_incompatible",
        400,
    )
    for name in ("authorization_endpoint", "token_endpoint"):
        destination(meta.get(name))
    if meta.get("client_id_metadata_document_supported") is not True:
        require(meta.get("registration_endpoint"), "manual_registration_required", 400)
        destination(meta["registration_endpoint"])
    from . import outbound

    if wire is outbound.request:
        try:
            outbound.public_address(
                destination(meta["authorization_endpoint"]).hostname
            )
        except OSError:
            raise Fault("upstream_unavailable", 502) from None
    scopes = set()
    for source in (resource, meta):
        values = source.get("scopes_supported", [])
        require(
            isinstance(values, list)
            and len(values) <= 256
            and all(isinstance(v, str) for v in values),
            "invalid_scopes",
            400,
        )
        scopes.update(values)
    suggested = re.search(r'\bscope="([^"]+)"', hint, re.IGNORECASE)
    if suggested:
        scopes.update(suggested[1].split())
    return {
        "issuer": issuer,
        "url": url,
        "authorize": meta["authorization_endpoint"],
        "token": meta["token_endpoint"],
        "registration": None
        if meta.get("client_id_metadata_document_supported") is True
        else meta["registration_endpoint"],
        "check_iss": meta.get("authorization_response_iss_parameter_supported") is True,
        "choices": sorted(v for v in scopes if allowed_scope(v)),
    }


def authorize(wire, origin, flow, chosen, state):
    require(chosen <= set(flow["choices"]), "invalid_scope", 400)
    details = metadata(origin)
    client = details.pop("client_id")
    if flow["registration"]:
        status, _, reply = wire("POST", flow["registration"], data=details)
        require(
            status in (200, 201)
            and not reply.get("client_secret")
            and reply.get("token_endpoint_auth_method", "none") == "none"
            and reply.get("redirect_uris", details["redirect_uris"])
            == details["redirect_uris"],
            "registration_failed",
            400,
        )
        client = clean(reply.get("client_id"), 1024)
    verifier = secret()
    flow.update(
        client=client,
        verifier=verifier,
        scopes=sorted(chosen),
        callback=details["redirect_uris"][0],
    )
    query = {
        "client_id": client,
        "response_type": "code",
        "redirect_uri": flow["callback"],
        "state": state,
        "code_challenge": challenge(verifier),
        "code_challenge_method": "S256",
        "resource": flow["url"],
    }
    if chosen:
        query["scope"] = " ".join(sorted(chosen))
    return flow["authorize"] + "?" + urlencode(query)


def exchange(wire, flow, params=None):
    form = {"client_id": flow["client"], "resource": flow["url"]}
    if params is not None:
        require(
            params.get("iss", None if flow["check_iss"] else flow["issuer"])
            == flow["issuer"],
            "issuer_mismatch",
            400,
        )
        require(
            params.get("code") and "error" not in params, "authorization_cancelled", 400
        )
        form.update(
            grant_type="authorization_code",
            code=clean(params["code"], 4096),
            code_verifier=flow["verifier"],
            redirect_uri=flow["callback"],
        )
    else:
        require(flow.get("refresh"), "needs_reauth", 401)
        form.update(grant_type="refresh_token", refresh_token=flow["refresh"])
    status, _, reply = wire("POST", flow["token"], form=form)
    require(status < 500 and status != 429, "upstream_unavailable", 502)
    require(
        status == 200
        and str(reply.get("token_type", "")).lower() == "bearer"
        and reply.get("resource", flow["url"]) == flow["url"]
        and reply.get("iss", flow["issuer"]) == flow["issuer"],
        "needs_reauth",
        401,
    )
    scope = reply.get("scope", " ".join(flow["scopes"]))
    require(isinstance(scope, str), "scope_mismatch", 403)
    granted = set(scope.split(" ")) if scope else set()
    if params is not None and not flow["scopes"]:
        require(all(map(default_read_scope, granted)), "scope_mismatch", 403)
    else:
        require(granted <= set(flow["scopes"]), "scope_mismatch", 403)
    ttl = reply.get("expires_in")
    require(ttl is None or type(ttl) is int and 0 < ttl <= 2**40, "needs_reauth", 401)
    result = {k: flow[k] for k in ("url", "client", "issuer", "token")}
    refresh = reply.get("refresh_token", flow.get("refresh"))
    return dict(
        result,
        scopes=sorted(granted),
        access=credential(reply.get("access_token")),
        refresh=credential(refresh) if refresh else None,
        expires=now() + ttl if ttl else None,
    )
