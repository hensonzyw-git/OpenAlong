"""Single-resource authorization code server for the opt-in, single-worker profile."""

import base64
import hmac
import re
from html import escape
from urllib.parse import parse_qsl, urlencode, urlsplit

from fastapi import Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from oauthlib.common import Request as OAuthRequest
from oauthlib.oauth2 import AuthorizationCodeGrant, OAuth2Error, RequestValidator
from starlette.concurrency import run_in_threadpool

from .continuous import Sessions, secret
from .identity import Logto, RoleView, webhook
from .mcp import trusted_url
from .store import Fault, clean, digest, now, require

COOKIE = "__Host-openalong-flow"
HEADERS = {
    "Cache-Control": "no-store",
    "Pragma": "no-cache",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
}


class Registration(RequestValidator):
    def __init__(self, clients):
        self.clients = clients

    def validate_client_id(self, client_id, request):
        request.client = self.clients.get(client_id)
        return bool(request.client)

    def validate_redirect_uri(self, client_id, redirect_uri, request):
        return request.client["redirect_uri"] == redirect_uri

    def validate_response_type(self, client_id, response_type, client, request):
        return response_type == "code"

    def is_pkce_required(self, client_id, request):
        return True

    def validate_scopes(self, client_id, scopes, client, request):
        return bool(scopes and set(scopes) <= set(client["scopes"]))


class Flows:
    """Only short-lived codes and browser challenges. Restart aborts unfinished logins."""

    def __init__(self):
        self.entries = {}

    def put(self, kind, data, lifetime=300, key=None):
        current = now()
        self.entries = {k: v for k, v in self.entries.items() if v[0] > current}
        require(len(self.entries) < 1024, "temporarily_unavailable", 503)
        key = key or secret()
        self.entries[(kind, digest(key))] = (current + lifetime, data)
        return key

    def take(self, kind, key):
        item = self.entries.pop((kind, digest(key)), None)
        require(item and item[0] > now(), "invalid_grant", 400)
        return item[1]


def parameters(raw):
    try:
        pairs = parse_qsl(
            raw,
            keep_blank_values=True,
            strict_parsing=True,
            max_num_fields=18,
            errors="strict",
        )
        require(
            len(dict(pairs)) == len(pairs)
            and all(k and v and len(v) <= 4096 for k, v in pairs),
            "invalid_request",
            400,
        )
        return dict(pairs)
    except ValueError:
        raise Fault("invalid_request", 400) from None


async def form(request):
    require(
        not request.url.query
        and request.headers.get("content-type", "").split(";")[0]
        == "application/x-www-form-urlencoded",
        "invalid_request",
        400,
    )
    raw = await request.body()
    require(len(raw) <= 16384 and raw.isascii(), "invalid_request", 400)
    return parameters(raw.decode())


def authenticate_client(headers, params, clients):
    auth = headers.getlist("authorization")
    client = params.get("client_id")
    require("client_secret" not in params and len(auth) <= 1, "invalid_client", 401)
    if auth:
        try:
            scheme, value = auth[0].split(" ", 1)
            identifier, password = (
                base64.b64decode(value, validate=True).decode("ascii").split(":", 1)
            )
        except ValueError:
            raise Fault("invalid_client", 401) from None
        expected = clients.get(identifier, {}).get("secret_hash")
        require(
            scheme.lower() == "basic"
            and client in (None, identifier)
            and expected
            and hmac.compare_digest(digest(password), expected),
            "invalid_client",
            401,
        )
        return identifier
    require(
        client in clients and "secret_hash" not in clients[client],
        "invalid_client",
        401,
    )
    return client


def mount(
    app, hub, config, origin, aud, resource, scopes, issuer, jwks, personal_subject
):
    trusted_url(origin)
    clients = config["clients"]
    if aud == "hub" and config.get("web"):
        from .openalong_connect import registrations

        builtins = registrations()
        require(not clients.keys() & builtins.keys(), "duplicate_client", 400)
        clients = {**clients, **builtins}
    subject = clean(config["subject"], 500)
    require(
        clients and (not personal_subject or personal_subject == subject),
        "invalid_registration",
        400,
    )
    for name, c in clients.items():
        clean(c["name"])
        trusted_url(c["redirect_uri"], allow_loopback_http=True)
        require(
            re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", name)
            and c["scopes"]
            and set(c["scopes"]) <= set(scopes)
            and (
                "secret_hash" not in c
                or (aud != "hub" and re.fullmatch("[a-f0-9]{64}", c["secret_hash"]))
            ),
            "invalid_registration",
            400,
        )
    require(len(config["hook_key"]) >= 24 and config["hook_id"], "invalid_hook", 400)
    multi = bool(config.get("web"))
    require(not multi or aud == "hub")
    identity = Logto(issuer, jwks, config["login_client"], origin, subject)
    sessions = Sessions(
        hub,
        config["owner"],
        aud,
        resource,
        issuer,
        subject,
        clients,
        RoleView(config["dsn"], config["schema"], **({"multi": True} if multi else {})),
        multi=multi,
        muse=config.get("muse_tools", False),
        muse_business=config.get("muse_business", False),
    )
    if aud == "hub":
        from .renewal import Relay

        hub.relay = Relay(hub, config.get("relay_passwords", {}))
    flows = Flows()
    grant = AuthorizationCodeGrant(Registration(clients))

    @app.middleware("http")
    async def protect(request, call_next):
        if request.headers.get("host") != urlsplit(origin).netloc:
            return Response(status_code=400)
        response = await call_next(request)
        if request.url.path.startswith("/oauth/"):
            response.headers.update(HEADERS)
            if (
                request.url.path == "/oauth/oidc-callback"
                and response.status_code == 200
            ):
                # Chromium sends Origin: null on form POST under no-referrer.
                # Send only the origin, never the callback code or state.
                response.headers["Referrer-Policy"] = "strict-origin"
        return response

    @app.exception_handler(Fault)
    async def error(request, exc):
        return JSONResponse(
            {"error": exc.code},
            exc.status,
            headers={"WWW-Authenticate": "Basic"} if exc.status == 401 else {},
        )

    @app.get("/.well-known/oauth-authorization-server")
    async def metadata():
        return {
            "issuer": origin,
            "authorization_endpoint": origin + "/oauth/authorize",
            "token_endpoint": origin + "/oauth/token",
            "revocation_endpoint": origin + "/oauth/revoke",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "token_endpoint_auth_methods_supported": ["none", "client_secret_basic"],
            "revocation_endpoint_auth_methods_supported": [
                "none",
                "client_secret_basic",
            ],
            "code_challenge_methods_supported": ["S256"],
            "scopes_supported": scopes,
        }

    @app.get("/oauth/authorize")
    async def authorize(request: Request):
        p = parameters(request.url.query)
        # ChatGPT supplies this display hint. Never use it for identity or forward it.
        if aud == "hub":
            p.pop("ui_locales", None)
        require(p.get("resource") == resource, "invalid_target", 400)
        require(
            p.keys()
            <= {
                "client_id",
                "response_type",
                "redirect_uri",
                "state",
                "scope",
                "resource",
                "code_challenge",
                "code_challenge_method",
                "binding",
            }
            and p.get("redirect_uri")
            and p.get("state")
            and p.get("scope")
            and p.get("code_challenge_method") == "S256"
            and re.fullmatch(r"[\w-]{43}", p.get("code_challenge", ""), re.ASCII),
            "invalid_request",
            400,
        )
        try:
            requested, _ = grant.validate_authorization_request(
                OAuthRequest(origin + "/oauth/authorize?" + urlencode(p))
            )
        except (OAuth2Error, ValueError):
            raise Fault("invalid_request", 400) from None
        require(aud != "hub" or "platform.use" in requested, "invalid_scope", 400)
        consent = sessions.begin(p["client_id"], requested, p.get("binding"))
        browser = secret()
        state = secret()
        url, context = identity.start(state)
        # Bind the upstream code to the initiating browser, state and nonce.
        flows.put("state", (digest(browser), consent, p, context), key=state)
        response = RedirectResponse(url, 303)
        response.set_cookie(
            COOKIE, browser, httponly=True, secure=True, samesite="lax", max_age=300
        )
        return response

    @app.get("/oauth/oidc-callback")
    async def callback(request: Request):
        p = parameters(request.url.query)
        require(p.get("code") and not p.get("error") and p.get("iss", issuer) == issuer)
        state = p.get("state", "")
        browser, consent, params, context = flows.take("state", state)
        require(digest(request.cookies.get(COOKIE, "")) == browser)
        options = ""
        if multi:
            from .accounts import consent_options

            sub = await run_in_threadpool(
                identity.verify, p["code"], context, any_member=True
            )
            consent, options = consent_options(hub, consent, sub)
        else:
            await run_in_threadpool(identity.verify, p["code"], context)
        csrf = flows.put("consent", (browser, consent, params))
        client = clients[consent.client]
        rule = (
            "这项中转委托可持续使用，直至撤销或账号失效。"
            if client.get("secret_hash")
            else "连续闲置满 90 天需重新登录。成功的业务查询和定时调用会延长此设备的连接。"
        )
        binding = (
            "确认恢复原连接 " + escape(consent.binding[:8]) + "。须验证本机安装凭据。"
            if consent.binding
            else f"本次安装 {consent.new_binding[:8]}。"
            + ("" if consent.unified else "新连接默认没有数据权限。")
        )
        return HTMLResponse(f"""<!doctype html><html lang="zh-CN"><meta charset="utf-8">
            <meta name="viewport" content="width=device-width, initial-scale=1"><title>核对授权</title>
            <h1>允许 {escape(client["name"])} 访问此服务？</h1>
            <p>应用 {escape(consent.client)} · 资源 {escape(resource)}</p>
            <p>请求范围 {escape("、".join(sorted(consent.scopes)))}</p><p>{binding}</p>
            <p>{rule} 可在服务控制台随时撤销。原有写入确认规则不变。</p>
            <form action="/oauth/consent" method="post"><input name="csrf" type="hidden" value="{csrf}">
            {options}<button name="choice" value="deny">拒绝</button> <button name="choice" value="allow">{"允许并连接" if consent.unified else "同意并继续"}</button></form></html>""")

    @app.post("/oauth/consent")
    async def consent_screen(request: Request):
        require(request.headers.get("origin") == origin)
        f = await form(request)
        browser, consent, p = flows.take("consent", f.get("csrf", ""))
        require(digest(request.cookies.get(COOKIE, "")) == browser)
        result = {"state": p["state"], "iss": origin}
        if f.get("choice") == "allow":
            if multi:
                from .accounts import pick

                consent = pick(consent, f)
            result["code"] = flows.put(
                "code", (consent, p["redirect_uri"], p["code_challenge"]), 60
            )
        else:
            result["error"] = "access_denied"
        response = RedirectResponse(p["redirect_uri"] + "?" + urlencode(result), 303)
        response.delete_cookie(COOKIE, secure=True)
        return response

    @app.post("/oauth/token")
    async def token(request: Request):
        f = await form(request)
        require(f.get("resource") == resource, "invalid_target", 400)
        client = authenticate_client(request.headers, f, clients)
        scopes = frozenset(f["scope"].split()) if "scope" in f else None
        common = {"resource", "client_id", "grant_type", "scope"}
        if f.get("grant_type") == "refresh_token":
            require(
                f.keys() <= common | {"refresh_token"} and f.get("refresh_token"),
                "invalid_request",
                400,
            )
            return await run_in_threadpool(
                sessions.refresh, client, f["refresh_token"], scopes
            )
        require(
            f.get("grant_type") == "authorization_code", "unsupported_grant_type", 400
        )
        require(
            f.keys()
            <= common | {"code", "redirect_uri", "code_verifier", "installation"},
            "invalid_request",
            400,
        )
        consent, redirect, expected = flows.take("code", f.get("code", ""))
        verifier = f.get("code_verifier", "")
        require(
            consent.client == client
            and f.get("redirect_uri") == redirect
            and re.fullmatch(r"[A-Za-z0-9._~-]{43,128}", verifier)
            and grant.validate_code_challenge(expected, "S256", verifier),
            "invalid_grant",
            400,
        )
        require(scopes in (None, consent.scopes), "invalid_scope", 400)
        return await run_in_threadpool(sessions.issue, consent, f.get("installation"))

    @app.post("/oauth/revoke")
    async def revoke(request: Request):
        f = await form(request)
        require(
            f.get("resource") == resource and f.get("token"), "invalid_request", 400
        )
        client = authenticate_client(request.headers, f, clients)
        await run_in_threadpool(sessions.revoke, client, f["token"])
        return Response(status_code=200)

    @app.post("/oauth/logto-event")
    async def event(request: Request):
        body = await request.body()
        require(len(body) <= 262144, "invalid_event", 400)
        webhook(
            sessions,
            config["hook_id"],
            config["hook_key"],
            body,
            request.headers.get("logto-signature-sha-256", ""),
        )
        return Response(status_code=204)
