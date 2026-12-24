"""Public root website, on its own listener. No operator routes or credentials."""

import asyncio
import json
import sqlite3
import threading
from pathlib import Path
from urllib.parse import parse_qs, parse_qsl, urlsplit

from cryptography.exceptions import InvalidTag
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import FormData

from . import (
    account_policy,
    console_memory,
    console_transfer,
    memory,
    remote_mcp,
    review_access,
    service_auth,
    services,
)
from . import accounts as a
from . import console_data as view
from .admin import env
from .authorization import Flows, parameters
from .continuous import secret
from .identity import Logto
from .release_info import public_changelog
from .renewal import ConsentFlow
from .store import Fault, clean, digest, now, require, revoke_host
from .web_signin import SignIn

COOKIE = "__Host-oa-web"
BROWSER = "__Host-oa-start"
LANGUAGE = "__Host-oa-lang"
MESSAGES = {
    "invalid_login": "用户名或密码不正确。",
    "invalid_input": "请检查输入内容后重试。",
    "invalid_username": "用户名只能使用英文字母、数字和下划线，不能以数字开头。",
    "password_rejected": "请换一个更难猜的密码，避免重复、连续字符或包含用户名。",
    "username_taken": "用户名已被使用。如已设置过密码，请选择「继续开通」或直接登录。",
    "signin_pending": "正在处理本次登录或邀请，请稍候。",
    "signin_limited": "尝试次数过多，请稍后再试。",
    "signin_unavailable": "目前无法在此完成身份验证，请联系管理员。",
    "form_expired": "登录表单已更新，请重新输入密码后提交。",
    "already_signed_in": "当前浏览器已登录，请刷新后确认账号。",
    "identity_check_failed": "暂时无法确认登录结果，请稍后重试。",
    "oauth_incompatible": "服务方不支持此次公开客户端授权，请使用服务方提供的只读专用凭据。",
    "invalid_credential": "凭据不能使用，请确认提供的是目标服务的专用只读凭据。",
    "resource_mismatch": "服务方声明的资源与输入地址不一致，请核对 MCP 地址。",
    "missing_scope": "服务方未授予这项查询，请检查账号和授权范围。",
    "protocol_unsupported": "仅支持兼容的 Streamable HTTP MCP 服务。",
    "invalid_mcp_response": "服务方未返回有效的 MCP 数据，请核对 MCP 地址和授权。",
    "login_required": "登录已失效，请从首页重新登录。",
    "not_enrolled": "账号尚未开通或已停用。未完成注册可凭邀请继续开通，停用请联系管理员。",
    "invitation_required": "请核对邀请码，或向管理员获取新邀请。",
    "invitation_used": "邀请已被使用，请登录或向管理员获取新邀请。",
    "invitation_expired": "邀请已过期，请向管理员获取新邀请。",
    "invitation_revoked": "邀请已撤回，请向管理员获取新邀请。",
    "already_registered": "账号已开通，请直接登录。邀请码未消耗。",
    "last_admin": "必须保留至少一名可用管理员。",
    "invalid_grant": "授权已失效，请重新开始。",
    "temporarily_unavailable": "身份服务暂时不可用，请稍后再试。",
    "authorization_cancelled": "授权已取消，原有权限未改变。",
    "receipt_role_required": "当前账号缺少查询业务回执所需的平台权限。",
    "review_unavailable": "请核对连接、申请与回执权限和知识库的草案操作授权。",
    "role_required": "账号尚未取得平台基础角色，请联系管理员。",
    "discovery_unsupported": "服务未提供可用的 OAuth 发现信息。请核对地址或使用服务方专用只读凭据。",
    "manual_registration_required": "服务方要求人工注册客户端，目前无法自助授权。",
    "needs_reauth": "授权失效，请重新连接这项服务。",
    "upstream_unavailable": "服务方暂时未响应，请稍后再试。原授权状态未变。",
    "scope_mismatch": "服务方返回的范围未能确认为只读或超出选择，已停止接入。请核对并缩小服务方权限。",
    "invalid_destination": "仅支持公开的 HTTPS 地址，不能包含密钥、查询参数或非标准端口。",
    "policy_changed": "权限已改变，请刷新后重新核对。",
    "dependency_required": "缺少相应的工具权限，请先在 Agent 连接中勾选所需工具。",
    "file_too_large": "文件过大，请拆分来源后再导入。",
    "invalid_bundle": "请检查副本格式，选择 UTF-8 编码的 JSON 文件。",
    "invalid_selection": "请重新核对要处理的项目。",
    "batch_already_submitted": "这次迁入已有结果，请打开原记录核对。",
    "unknown_batch": "没有找到本次迁入记录。",
    "stale_preview": "材料或权限已变化，请重新预览。",
    "stale_plan": "整理设置已变化，请刷新并核对当前范围。",
    "invalid_collection": "请选择本人要整理的集合。",
    "confirmation_required": "请先核对操作范围并确认。",
    "owner_confirmation_required": "请核对敏感标记或补充完整条件。",
    "secret_rejected": "不能保存凭据或密钥，请移除后重试。",
    "stale_budget": "月上限已变化，请刷新后核对。",
    "account_changed": "当前计费账号与原授权不符，已暂停发送。",
    "unknown_material": "所选条目已不可用，请刷新后重选。",
    "select_collection": "包含未来新增时，请至少选择一个集合。",
    "no_eligible_items": "请先选择可分析的普通偏好，或明确包含未来新增。",
    "model_unavailable": "当前账号暂时无法使用模型，仍可在平台内整理。",
    "preview_required": "原预览已失效，请重新核对范围和费用。",
    "changed_material": "内容已改变，请重新检查涉及的记忆。",
    "invalid_budget": "请设置有效的月度上限。",
    "invalid_amount": "请填写有效的人民币金额，最多六位小数。",
    "monthly_change_required": "如需调整已有额度，请单独修改月度上限。",
    "billing_pending": "还有费用待核对，暂不安排新的付费分析。",
    "incompatible_sharing": "共享范围不同，不能直接合并。",
    "incompatible_memories": "请选择同一集合、场景与有效期的不同条目。",
    "version_conflict": "记录已更新，请回到列表核对最新内容。",
}


def redirect(path):
    return RedirectResponse(path, 303)


def render(**fields):
    return HTMLResponse(
        env.get_template("website.html").render(
            pages={
                k: v
                for k, v in view.PAGES.items()
                if k != "daily-project" or fields.get("daily_enabled")
            },
            labels=a.LABELS,
            project_rights=view.PROJECT,
            memory_rights=view.MEMORY,
            **fields,
        )
    )


def cookie(response, key, value, age):
    response.set_cookie(
        key, value, httponly=True, secure=True, samesite="lax", max_age=age
    )


def number(f, key):
    value = f.get(key, "")
    require(
        value.isascii() and value.isdigit() and len(value) < 12, "invalid_input", 400
    )
    return int(value)


def apply_policy(db, owner, f):
    require(not account_policy.settings(db, owner), "policy_changed", 409)
    hid = f.get("host")
    host = a.owned_host(db, owner, hid)
    require(f.get("signature") == a.signature(db, hid), "policy_changed", 409)
    if f.get("op") == "configure":
        tools = set(f.getlist("tools"))
        preset = set(f.getlist("preset"))
        require(
            not preset or "project.create" in tools and preset <= tools,
            "dependency_required",
            400,
        )
        a.configure(db, owner, hid, tools, preset)
        return
    kind, target = f.get("kind"), f.get("target")
    rights = set(f.getlist("rights"))
    if kind == "memory" and "inherit" in f:
        item = memory.owned(db, owner, target)
        require(
            not item["sensitive"] and memory.effective(db, item), "policy_changed", 409
        )
        db.execute(
            "DELETE FROM grants WHERE host=? AND kind='memory' AND target=?",
            (hid, target),
        )
        db.execute(
            "UPDATE confirmations SET status='cancelled',payload=NULL WHERE host=? AND target=? AND status='pending'",
            (hid, target),
        )
        a.log(db, owner, "inherit", hid)
        return
    if kind == "service":
        row = db.execute(
            "SELECT * FROM services WHERE owner=? AND id=?", (owner, target)
        ).fetchone()
        require(row)
        if row["provider"] == "custom":
            remote_mcp.get(db, owner, target, number(f, "version"))
    enabled = (a.policy(db, hid) or a.legacy(db, host))["enabled"]
    if kind == "project":
        needs = {"project.append" if k == "append" else k for k in rights}
    elif kind == "service":
        needs = {"search_services"} if rights else set()
        for tool in rights:
            needs.add(
                "request_service_write"
                if tool in services.WRITE.get(row["provider"], ())
                else "execute_read_tool"
            )
    else:
        needs = {"recall_memory" if t == "read" else "save_memory" for t in rights}
    require(needs <= enabled, "dependency_required", 400)
    a.assign(db, owner, hid, kind, target, rights)


class Site:
    def __init__(self, hub, endpoints, origin, identity):
        self.hub, self.endpoints, self.origin = hub, endpoints, origin
        self.signin = SignIn(hub, identity)
        self.flows = Flows()
        self.lock = threading.Lock()

    def put(self, *args, **kw):
        with self.lock:
            return self.flows.put(*args, **kw)

    def take(self, kind, key, token):
        with self.lock:
            binding, value = self.flows.take(kind, key)
        require(binding == digest(token), "login_required", 401)
        return value

    def verify(self, token, csrf=None):
        with self.hub.db() as db:
            user = a.session(db, token, csrf)
        scopes, until = self.hub.continuous.check(user["owner"])
        require("platform.use" in scopes, "role_required", 403)
        return user["owner"], scopes, until

    def page(self, token, tab, q="", *, daily_query=None, **kw):
        data = view.snapshot(
            self.hub, self.endpoints, token, tab, q, daily_query=daily_query
        )
        if tab == "home":
            from .diagnostics import personal

            data["diagnostic_rows"] = personal(self.hub, data["user"]["owner"])
        if self.memory_console and tab != "daily-project":
            console_memory.decorate(self, token, data)
        return render(**data, memory_console=self.memory_console, **kw)

    def remote_callback(self, token, params):
        flow = self.take("authorize", params.get("state", ""), token)
        owner, _, _ = self.verify(token)
        require(owner == flow["owner"])
        if flow.get("old"):
            with self.hub.db() as db:
                remote_mcp.get(db, owner, flow["old"], flow["version"])
        auth = service_auth.exchange(self.hub.remote.wire, flow, params)
        sid = self.hub.remote.install(flow, auth, token)
        return redirect("/console/services#s-" + sid)

    def remote_start(self, f, token, owner):
        require(f.get("allowed") == "yes", "relay_permission_required", 400)
        flow = {
            "owner": owner,
            "url": clean(f.get("url"), 2048),
            "label": clean(f.get("label")),
            "alias": clean(f.get("alias")),
            "method": f.get("method"),
            "old": f.get("old"),
        }
        service_auth.destination(flow["url"])
        before = []
        if flow["old"]:
            flow["version"] = number(f, "version")
            with self.hub.db() as db:
                r = remote_mcp.get(db, owner, flow["old"], flow["version"])
                if r["method"] == "oauth" and r["credential"]:
                    before = json.loads(
                        self.hub.open_secret(owner, r["id"], r["credential"])
                    )["scopes"]
        if flow["method"] == "oauth":
            flow.update(service_auth.discover(self.hub.remote.wire, flow["url"]))
            key = self.put("scope", (digest(token), flow))
            return self.page(token, "services", oauth=flow, before=before, key=key)
        require(flow["method"] in ("bearer", "api_key"))
        sid = self.hub.remote.install(
            flow, {"access": service_auth.credential(f.get("credential"))}, token
        )
        return redirect("/console/services#s-" + sid)

    def existing(self, f, token, owner):
        ep = services.endpoint_for(self.endpoints, f.get("provider"), f.get("resource"))
        require(ep in view.available(self.hub, self.endpoints, owner))
        actions = sorted(set(f.getlist("actions")))
        label = clean(f.get("label"))
        require(actions and set(actions) <= ep.schemas.keys())
        if ep.delegation:
            flow = ConsentFlow(
                self.hub.relay.client(ep),
                self.origin + "/oauth/linked",
                [services.action_scope(t) for t in actions],
            )
            self.put(
                "linked", (digest(token), (flow, ep, actions, label)), key=flow.state
            )
            return redirect(flow.url())
        services.connect(
            self.hub,
            self.endpoints,
            owner,
            ep.provider,
            label,
            ep.resource,
            actions,
            service_auth.credential(f.get("credential")),
            web_token=token,
        )
        return redirect("/console/services")

    def linked(self, token, params):
        owner, _, _ = self.verify(token)
        flow, ep, actions, label = self.take(
            "linked", params.get("state", [""])[0], token
        )
        require(ep in view.available(self.hub, self.endpoints, owner))
        state, _ = flow.exchange(params, ep.delegation["subject"])
        services.connect(
            self.hub,
            self.endpoints,
            owner,
            ep.provider,
            label,
            ep.resource,
            actions,
            state,
            web_token=token,
        )
        return redirect("/console/services")

    def post(self, token, f):
        hub = self.hub
        op = f.get("op")
        tab = f.get("tab", "home")
        require(tab in view.PAGES)
        if op != "logout" and (tab == "daily-project" or (op or "").startswith("dp_")):
            from . import console_daily

            require(tab == "daily-project" and (op or "").startswith("dp_"))
            owner, _, until = self.verify(token, f.get("csrf", ""))
            return console_daily.action(self, token, owner, f, until)
        if op in ("disable", "enable"):
            csrf = f.get("csrf", "")
            owner, _, _ = self.verify(token, csrf)
            a.manage_access(
                hub,
                token,
                csrf,
                owner,
                f.get("target", ""),
                op == "enable",
                bool(f.get("confirm")),
            )
            return redirect("/console/" + tab)
        if tab == "admin":
            with hub.db() as db:
                a.session(db, token, f.get("csrf", ""), admin=True)
        if op == "logout":
            with hub.db(True) as db:
                a.session(db, token, f.get("csrf", ""))
                db.execute("DELETE FROM browsers WHERE hash=?", (digest(token),))
            response = redirect("/")
            cookie(response, COOKIE, "", 0)
            return response
        owner, scopes, until = self.verify(token, f.get("csrf", ""))
        if f.get("credential"):
            with self.hub.db() as db:
                service_auth.external(db, f["credential"])
        if op and op.startswith(("mem_", "mr_", "tr_", "ai_")):
            require(self.memory_console and tab == "memory", "not_found", 404)
            return console_memory.action(self, token, owner, f)
        if op == "remote":
            return self.remote_start(f, token, owner)
        if op == "existing":
            return self.existing(f, token, owner)
        if op == "authorize":
            flow = self.take("scope", f.get("key", ""), token)
            require(flow["owner"] == owner and f.get("agree"))
            state = secret()
            url = service_auth.authorize(
                hub.remote.wire, self.origin, flow, set(f.getlist("scope")), state
            )
            self.put("authorize", (digest(token), flow), key=state)
            return redirect(url)
        if op == "sync":
            hub.remote.sync(owner, clean(f.get("sid")))
            return redirect("/console/services")
        if op == "review_access":
            require(f.get("mode") == "disable" or "service.request" in scopes)
            review_access.submit(hub, owner, f, self.endpoints, web_token=token)
            return redirect("/console/agents#h-" + f["host"])
        if op == "receipt":
            require("service.request" in scopes, "receipt_role_required", 403)
            receipt = asyncio.run(
                services.owner_receipt(
                    hub, owner, token, f.get("target"), self.endpoints
                )
            )
            return self.page(token, "services", progress=receipt)
        if op == "decide":
            approve = f.get("answer") == "yes"
            require(not approve or f.get("confirm"))
            asyncio.run(
                services.decide(
                    hub,
                    owner,
                    self.endpoints,
                    f.get("target"),
                    approve,
                    web_token=token,
                )
            )
            return redirect("/console/services")
        if op == "correct":
            memory.manage(
                hub,
                owner,
                operation="save",
                mid=f.get("target"),
                version=number(f, "version"),
                value=f.get("value"),
                confirmed=bool(f.get("sensitive")),
                web_token=token,
            )
            return redirect("/console/memory")
        if op == "note" and f.get("answer") == "yes":
            with hub.db() as db:
                row = db.execute(
                    a.JOIN
                    + "JOIN confirmations c ON c.host=h.id WHERE c.owner=? AND c.id=? AND c.status='pending'",
                    (owner, f.get("target")),
                ).fetchone()
                require(row)
            hub.continuous.check_current(row)
        if op in ("configure", "grant"):
            with hub.db(True) as db:
                a.session(db, token, f.get("csrf", ""))
                db.execute("SAVEPOINT preview")
                apply_policy(db, owner, f)
                preview = next(
                    h
                    for h in view.hosts(hub, db, owner, self.endpoints)
                    if h["id"] == f.get("host")
                )
                db.execute("ROLLBACK TO preview")
            key = self.put("preview", (digest(token), f))
            return self.page(token, tab, preview=preview, change=f, key=key)
        value = message = None
        withdrawal = None
        with hub.db(True) as db:
            a.session(
                db,
                token,
                f.get("csrf", ""),
                admin=op in ("invite", "cancel_invite"),
            )
            target = f.get("target")
            if op == "account_rule":
                account_policy.configure(db, owner, f)
            elif op == "unify":
                account_policy.migrate(db, owner, f)
            elif op == "apply":
                original = self.take("preview", f.get("key", ""), token)
                apply_policy(db, owner, original)
            elif op == "invite":
                value = a.invitation(db, owner, number(f, "days"))
                message = "一次性邀请码"
            elif op == "cancel_invite":
                require(
                    db.execute(
                        "UPDATE invites SET revoked=? WHERE id=? AND revoked IS NULL AND used IS NULL AND expires>?",
                        (now(), target, now()),
                    ).rowcount
                )
                a.log(db, owner, op, target)
            elif op in ("create", "rotate", "recover"):
                host = None if op == "create" else clean(target)
                require(
                    not host
                    or f.get("confirm")
                    and a.signature(db, host) == f.get("signature")
                )
                _, value = a.new_key(
                    db, owner, f.get("name"), scopes, until, host, op == "recover"
                )
                message = "MCP Key"
            elif op == "revoke":
                require(f.get("confirm") and revoke_host(db, owner, target))
                a.log(db, owner, op, target)
            elif op == "note":
                memory.confirm(db, hub, owner, target, f.get("answer") == "yes")
            elif op == "review":
                remote_mcp.review(
                    db,
                    owner,
                    target,
                    number(f, "version"),
                    f.get("tool"),
                    set(f.getlist("checks")),
                )
            elif op == "status":
                state = f.get("state")
                require(state != "removed" or f.get("confirm"))
                r = db.execute(
                    "SELECT * FROM services WHERE id=? AND owner=? AND audience='hub'",
                    (target, owner),
                ).fetchone()
                require(r)
                ep = self.endpoints.get((r["provider"], r["resource"]))
                if ep and ep.delegation and state == "removed":
                    withdrawal = (r, ep)
                services.change_status(db, owner, target, state)
                a.log(db, owner, state, target)
            else:
                raise Fault("invalid_input", 400)
        if withdrawal:
            done = hub.relay.revoke(*withdrawal)
            return self.page(
                token,
                "services",
                notice="上游已确认撤销" if done else "本地已移除，请到服务方核对授权",
            )
        if value:
            return self.page(token, tab, notice=message, once=value)
        return redirect("/console/" + tab)


def create_site(
    hub,
    endpoints,
    config,
    issuer,
    jwks,
    *,
    identity=None,
    wire=None,
    memory_console=True,
):
    web = config["web"]
    origin = web["origin"]
    host = service_auth.destination(origin)
    require(
        origin == "https://" + host.netloc
        and web["login_client"] != config["login_client"]
        and host.netloc
        not in (urlsplit(issuer).netloc, urlsplit(hub.continuous.resource).netloc)
        and hub.continuous.multi
        and hub.cipher,
        "invalid_site",
        400,
    )
    identity = identity or Logto(
        issuer, jwks, web["login_client"], origin, config["subject"]
    )
    identity.callback = origin + "/oauth/login"
    hub.remote = remote_mcp.Remote(hub, wire) if wire else remote_mcp.Remote(hub)
    # Delivery links use the validated console origin, never a request header.
    hub.daily_console_origin = origin
    site = Site(hub, endpoints or {}, origin, identity)
    site.memory_console = memory_console
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    from .setup_site import mount_install

    release = mount_install(app, env, origin, hub.continuous.resource)
    changelog = public_changelog(release)
    css = Path(__file__).with_name("website.css").read_text()
    landing_css = Path(__file__).with_name("landing.css").read_text()
    script = Path(__file__).with_name("website.js").read_text()

    @app.middleware("http")
    async def protected(request, call_next):
        if request.headers.get("host") != host.netloc:
            return Response(status_code=400)
        if (
            request.method == "GET"
            and request.url.path in ("/", "/install")
            and request.url.query in ("lang=en", "lang=zh")
        ):
            response = redirect(request.url.path)
            cookie(response, LANGUAGE, request.query_params["lang"], 365 * 86400)
        else:
            request.state.zh = request.cookies.get(LANGUAGE) == "zh"
            from time import monotonic

            from . import diagnostics
            from .store import uid

            request.state.ref = uid()
            began = monotonic()
            try:
                response = await call_next(request)
            except Exception as exc:  # noqa: BLE001 -- no raw exception details in the HTTP response.
                request.state.problem = diagnostics.failure(exc)
                response = JSONResponse(
                    {"error": request.state.problem, "request_id": request.state.ref},
                    503,
                )
            owner = None
            if request.url.path.startswith(("/console", "/actions", "/login")):
                problem = getattr(request.state, "problem", None)
                # Do not reopen a failed store just to attribute a diagnostic.
                if problem != "integrity_failed" and request.cookies.get(COOKIE):
                    try:
                        with hub.db() as db:
                            owner = a.session(db, request.cookies[COOKIE])["owner"]
                    except (Fault, ValueError, OSError, sqlite3.Error, InvalidTag):
                        pass
                outcome = problem or ("ok" if response.status_code < 400 else "failed")
                operation = {
                    "/login": "console.login",
                    "/actions/transfer": "console.transfer",
                }.get(request.url.path, "console")
                if getattr(request.state, "approval", False):
                    operation = "console.approval"
                stage = (
                    "storage"
                    if problem == "integrity_failed"
                    else "approval"
                    if operation == "console.approval"
                    else "console"
                )
                diagnostics.record(
                    hub,
                    owner,
                    operation,
                    stage,
                    outcome,
                    error=problem,
                    ref=request.state.ref,
                    elapsed=round(1000 * (monotonic() - began)),
                )
            response.headers["X-Request-Id"] = request.state.ref
        response.headers.update(
            {
                "Cache-Control": "no-store",
                # Chromium sends Origin: null on form POST under no-referrer.
                "Referrer-Policy": "strict-origin"
                if not request.url.path.startswith("/oauth/")
                else "no-referrer",
                "X-Content-Type-Options": "nosniff",
                "Content-Security-Policy": (
                    "default-src 'none'; style-src 'self'; img-src 'self'; "
                    "frame-ancestors 'none'; base-uri 'none'; script-src 'self'; "
                    + (
                        "connect-src 'self'; form-action 'self'"
                        if request.url.path == "/"
                        else "form-action 'self' https:"
                    )
                ),
            }
        )
        return response

    @app.exception_handler(Fault)
    async def fault(request, exc):
        request.state.problem = exc.code
        if request.url.path == "/login":
            code = exc.code if exc.code in MESSAGES else "signin_unavailable"
            payload = {"code": code, "message": MESSAGES[code]}
            if code == "form_expired":
                # Refresh only the CSRF binding. The user resubmits credentials.
                browser = secret()
                payload["challenge"] = digest(browser)
                response = JSONResponse(payload, status_code=exc.status)
                cookie(response, BROWSER, browser, 600)
                return response
            return JSONResponse(payload, status_code=exc.status)
        english = exc.code == "login_required" and not request.state.zh
        result = render(
            error="Please sign in from the homepage to continue."
            if english
            else MESSAGES.get(exc.code, "操作未完成，请核对当前状态后重试。"),
            code=exc.code,
            request_id=getattr(request.state, "ref", None),
            zh=not english,
        )
        result.status_code = exc.status
        return result

    @app.get("/website.js")
    def javascript():
        return Response(script, media_type="text/javascript")

    @app.get("/website.css")
    def stylesheet():
        return Response(css, media_type="text/css")

    @app.get("/landing.css")
    def landing_style():
        return Response(landing_css, media_type="text/css")

    @app.get("/oauth/client.json")
    def metadata():
        return service_auth.metadata(origin)

    def token(req):
        return req.cookies.get(COOKIE, "")

    @app.get("/")
    def home(request: Request):
        if session_token := token(request):
            try:
                with hub.db() as db:
                    a.session(db, session_token)
            except Fault as exc:
                if exc.code != "login_required":
                    raise
            else:
                return render(signed_in=True, zh=request.state.zh, changelog=changelog)
        browser = secret()
        response = render(
            challenge=digest(browser), zh=request.state.zh, changelog=changelog
        )
        cookie(response, BROWSER, browser, 600)
        return response

    @app.get("/oauth/service")
    def service(request: Request):
        return site.remote_callback(token(request), parameters(request.url.query))

    @app.get("/oauth/linked")
    def linked(request: Request):
        return site.linked(token(request), parse_qs(request.url.query))

    @app.get("/console")
    @app.get("/console/{tab}")
    def console(request: Request, tab: str = "home", q: str = ""):
        site.verify(token(request))
        if tab == "daily-project":
            from . import console_daily

            return site.page(
                token(request),
                tab,
                daily_query=console_daily.query(request.query_params),
            )
        return site.page(token(request), tab, q[:128])

    @app.post("/login")
    @app.post("/actions")
    async def change(request: Request):
        require(
            request.headers.get("origin") == origin
            and not request.url.query
            and request.headers.get("content-type", "").split(";")[0]
            == "application/x-www-form-urlencoded"
        )
        login = request.url.path == "/login"
        body = bytearray()
        async for chunk in request.stream():
            require(
                len(body) + len(chunk) <= (16384 if login else 65536),
                "invalid_input",
                400,
            )
            body.extend(chunk)
        try:
            f = FormData(
                parse_qsl(
                    body.decode("ascii"),
                    keep_blank_values=True,
                    max_num_fields=5 if login else 300,
                    errors="strict",
                    strict_parsing=login,
                )
            )
        except ValueError:
            raise Fault("invalid_input", 400) from None
        if login:
            new = await run_in_threadpool(
                site.signin, token(request), request.cookies.get(BROWSER, ""), f
            )
            result = Response(status_code=204)
            cookie(result, COOKIE, new, 43200)
            cookie(result, BROWSER, "", 0)
            return result
        request.state.approval = f.get("op") in ("decide", "correct", "note", "review")
        return await run_in_threadpool(site.post, token(request), f)

    if memory_console:
        console_transfer.install(app, site, token)
    return app
