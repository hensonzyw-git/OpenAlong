"""Loopback-only owner console. No management credential is sent to agent routes."""

import json
import secrets
from datetime import datetime
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from fastapi import FastAPI, Request
from fastapi.responses import (
    HTMLResponse,
    PlainTextResponse,
    RedirectResponse,
    Response,
)
from jinja2 import Environment, FileSystemLoader
from starlette.concurrency import run_in_threadpool

from . import consolidation, memory, projects, review_access, services
from .oauth import Login
from .store import Fault, clean, digest, now, require

env = Environment(loader=FileSystemLoader(Path(__file__).parent), autoescape=True)
env.filters["stamp"] = lambda t: (
    datetime.fromtimestamp(t).strftime("%m-%d %H:%M") if t else "未知"
)
env.filters["decode"] = json.loads


def snapshot(hub, owner, endpoints, tab, *, include_memory=True):
    with hub.db() as db:

        def rows(sql):
            return [dict(r) for r in db.execute(sql, (owner,))]

        hosts = rows(
            "SELECT id,name,created,expires,revoked,audience FROM hosts WHERE owner=? ORDER BY rowid DESC"
        )
        if hub.continuous:
            for h in hosts:
                h.update(
                    db.execute(
                        "SELECT last_used,delegated FROM sessions WHERE host=?",
                        (h["id"],),
                    ).fetchone()
                )
                if tab == "hosts" and h["revoked"] is None:
                    h.update(review_access.settings(hub, db, owner, h["id"], endpoints))
        grants = {
            (r["host"], r["kind"], r["target"]): json.loads(r["rights"])
            for r in rows(
                "SELECT g.* FROM grants g JOIN hosts h ON h.id=g.host WHERE h.owner=?"
                + ("" if include_memory else " AND g.kind IN ('service','project')")
            )
        }
        memories, history = [], []
        if include_memory:
            memories = [
                m
                for m in rows(
                    "SELECT * FROM memories WHERE owner=? ORDER BY changed DESC"
                )
                if memory.effective(db, m)
            ]
            if tab in ("memory", "transfer"):
                for m in memories:
                    m["impact"] = memory.impact(db, hub, m)
                    m["details"] = memory.details(db, m["id"])
            history = rows(
                "SELECT h.* FROM history h JOIN memories m ON m.id=h.memory WHERE m.owner=? ORDER BY h.version DESC"
            )
        names = {h["id"]: h["name"] for h in hosts}
        for item in memories + history:
            item["source"] = names.get(item["source"], item["source"])
        accounts = rows(
            "SELECT id,provider,label,resource,actions,status,contract,audience,verified FROM services WHERE owner=? ORDER BY rowid DESC"
        )
        for s in accounts:
            try:
                ep = services.endpoint_for(endpoints, s["provider"], s["resource"])
                s["changed"] = s["contract"] != ep.fingerprint
                s["fees"] = ep.fees
                s["delegated"] = bool(ep.delegation)
            except Fault:
                s["changed"] = True
        work = [
            r
            for r in rows("SELECT * FROM projects WHERE owner=?")
            if not projects.is_daily_project(db, r["id"])
        ]
        for p in work if tab == "projects" else []:
            p["approvals"], source = projects.reviews(hub, db, p["id"])
            p["context"] = projects.context(db, p, p["approvals"], source)
            p["records"] = [
                projects.serialize(r)
                for r in db.execute(
                    "SELECT * FROM records WHERE project=? ORDER BY rowid DESC",
                    (p["id"],),
                )
            ]
        tasks = rows("""SELECT r.*,s.label,s.provider,s.resource,h.name FROM requests r JOIN services s ON s.id=r.service
                 JOIN hosts h ON h.id=r.host WHERE r.owner=? ORDER BY r.rowid DESC LIMIT 100""")
        for task in tasks:
            for key in ("payload", "receipt"):
                if task[key]:
                    try:
                        task[key] = hub.open_secret(owner, task["id"], task[key])
                    except Fault:
                        task[key] = "无法解密，请核对原密钥"
                        task["locked"] = True
            task["delegated"] = any(
                s.get("delegated") and s["id"] == task["service"] for s in accounts
            )
            task["fees"] = next(
                (s.get("fees") for s in accounts if s["id"] == task["service"]), None
            )
        return {
            "hosts": hosts,
            "review": memory.review(db, owner)
            if include_memory and tab in ("memory", "hosts")
            else {},
            "grants": grants,
            "memories": memories,
            "history": history,
            "accounts": accounts,
            "work": work,
            "tasks": tasks,
            "events": rows(
                "SELECT * FROM audit WHERE owner=?"
                + (
                    ""
                    if include_memory
                    else " AND action NOT IN ('recall_memory','save_memory')"
                )
                + " ORDER BY rowid DESC LIMIT 40"
            ),
        }


def download(data, name):
    return Response(
        json.dumps(data, indent=2, ensure_ascii=False),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="{name}.json"'},
    )


def create_admin(
    hub,
    owner,
    login,
    *,
    origin="http://127.0.0.1:8021",
    endpoints=None,
    issuer=None,
    client=services.remote,
    demo=False,
    personal_service=None,
    personal_subject=None,
    complete=False,
    memory_console_origin=None,
    mcp_url=None,
):
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    owner = clean(owner)
    endpoints = endpoints or {}
    require(len(login) >= 16, "login_too_short", 400)
    password = digest(login)
    sessions = {}
    pending = {}
    reviewed = set()
    cookie = "pop_owner_" + digest(origin)[:8]
    tabs = (
        ("hosts", "services", "audit")
        if personal_service
        else (
            "hosts",
            "memory",
            "services",
            "projects",
            "audit",
            "transfer",
            "organize",
        )
    )
    template = env.get_template("console.html")
    restricted = memory_console_origin is not None and not personal_service
    freeze = restricted and getattr(hub, "memory_frozen", False)
    memory_tabs = ("memory", "transfer", "organize")

    def retired():
        message = (
            "正在核对记忆迁移进度，暂停管理操作。请稍后登录官网查看。"
            if freeze
            else f"个人记忆已移至官网。请登录 {memory_console_origin}/console/memory"
        )
        return PlainTextResponse(message, status_code=410)

    brand = (
        services.PERSONAL[personal_service][0].replace("-", " ").title()
        if personal_service
        else "OpenAlong"
    )

    @app.middleware("http")
    async def private(request, call_next):
        if request.headers.get("host") != urlsplit(origin).netloc or (
            request.method == "POST" and request.headers.get("origin") != origin
        ):
            return Response(status_code=403)
        response = await call_next(request)
        response.headers.update(
            {
                "Cache-Control": "no-store",
                "Referrer-Policy": "same-origin",
                "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
            }
        )
        return response

    def owner_session(request):
        session = sessions.get(digest(request.cookies.get(cookie, "")))
        return session if session and session["expires"] > now() else None

    def render(tab="hosts", query="", **extra):
        view = snapshot(hub, owner, endpoints, tab, include_memory=not restricted)
        if tab in ("transfer", "organize"):
            view["batches"] = consolidation.batches(hub, owner)
        if tab == "organize":
            from .semantic_admin import dashboard

            view.update(dashboard(hub, owner, view["batches"]))
        if not restricted and not personal_service and tab in ("hosts", "memory"):
            from .semantic_admin import pending

            view["ai_due"] = pending(hub, owner)
        if query:
            view["memories"] = [
                row
                for row in view["memories"]
                if query.casefold()
                in " ".join([row["topic"], row["value"], row["collection"]]).casefold()
            ]
        return HTMLResponse(
            template.render(
                brand=brand,
                continuous=bool(hub.continuous),
                mcp_url=mcp_url,
                personal_service=personal_service,
                restricted=restricted,
                freeze=freeze,
                complete=complete,
                owner=owner,
                tab=tab,
                clock=now(),
                demo=demo,
                catalog={personal_service: services.CATALOG[personal_service]}
                if personal_service
                else {
                    **services.CATALOG,
                    **{ep.provider: ep.details for ep in endpoints.values()},
                },
                endpoints=list(endpoints.values()),
                issuer=issuer,
                query=query,
                **view,
                **extra,
            )
        )

    @app.get("/")
    async def home(request: Request, tab: str = "hosts"):
        if restricted and tab in memory_tabs:
            return retired()
        session = owner_session(request)
        if not session:
            return HTMLResponse(template.render(tab="login", brand=brand))
        if tab not in tabs:
            return Response(status_code=404)
        if tab == "organize":
            return await run_in_threadpool(
                render, tab, notice=session.pop("notice", None)
            )
        return await run_in_threadpool(render, tab)

    if complete and not personal_service:

        @app.get("/oauth/callback")
        async def callback(request: Request):
            # The old in-process flow store cannot survive a restart. Freeze
            # never starts a new flow, even if the owner signs back in.
            if freeze:
                return PlainTextResponse(
                    "旧授权请求已失效。请在服务方核对原授权，再从官网重新发起。",
                    status_code=410,
                )
            if not owner_session(request):
                return Response(status_code=401)
            params = parse_qs(request.url.query)
            state = params.get("state", [""])[0]
            flow = pending.pop(state, None)
            if not flow:
                return Response(status_code=403)
            login, ep, label, actions, existing = flow
            token = None
            try:
                token, _ = await run_in_threadpool(
                    login.exchange, params, ep.delegation["subject"]
                )
                require(owner_session(request), "owner_login_expired")
                if existing:
                    # A fresh consent can renew only an unchanged, non-revoked delegation.
                    with hub.db(True) as db:
                        require(
                            db.execute(
                                """UPDATE services SET credential=?,status='active'
                        WHERE owner=? AND id=? AND contract=? AND actions=?
                        AND status IN ('active','needs_reauth')""",
                                (
                                    hub.seal(owner, existing, token),
                                    owner,
                                    existing,
                                    ep.fingerprint,
                                    services.encode(sorted(actions)),
                                ),
                            ).rowcount,
                            "delegation_changed",
                            409,
                        )
                else:
                    services.connect(
                        hub,
                        endpoints,
                        owner,
                        ep.provider,
                        label,
                        ep.resource,
                        actions,
                        token,
                    )
                return RedirectResponse("/?tab=services", 303)
            except Fault as exc:
                if token and hub.relay:
                    # The owner may have removed the link while consent was in flight.
                    withdrawn = await run_in_threadpool(
                        hub.relay.withdraw, ep, json.loads(token)["refresh"]
                    )
                    if not withdrawn:
                        return render(
                            "services",
                            error="本地未接入。请到对应服务的控制台核对并撤销这次授权。",
                        )
                return render("services", error=exc.code)

    @app.post("/")
    async def post(request: Request):
        f = await request.form()
        op = f.get("op")
        if not isinstance(op, str):
            return Response(status_code=400)
        if op == "login":
            if not secrets.compare_digest(password, digest(f.get("login", ""))):
                return HTMLResponse(
                    template.render(tab="login", brand=brand, error="登录失败"), 401
                )
            session_id = secrets.token_urlsafe(32)
            sessions.clear()
            pending.clear()
            reviewed.clear()
            sessions[digest(session_id)] = {"expires": now() + 3600}
            response = RedirectResponse("/", 303)
            response.set_cookie(
                cookie,
                session_id,
                httponly=True,
                samesite="lax" if complete and not personal_service else "strict",
                max_age=3600,
            )
            return response
        session = owner_session(request)
        if not session:
            return Response(status_code=401)
        tab = f.get("tab", "hosts")
        if restricted:
            # A posted tab is only a presentation hint. Check the actual
            # operation even if an old form is submitted under another tab.
            if (
                tab in memory_tabs
                or op
                not in (
                    "logout",
                    "revoke",
                    "review_access",
                    "write_rights",
                    "grant",
                    "service",
                    "renew",
                    "status",
                    "project",
                    "stage",
                    "decision",
                    "project_export",
                    "decide",
                )
                or (op == "grant" and f.get("kind") not in ("project", "service"))
            ):
                return retired()
            if freeze and op in ("service", "renew"):
                return PlainTextResponse(
                    "旧管理台已暂停发起委托授权。请在服务方核对原授权。",
                    status_code=409,
                )
        if tab not in tabs:
            return Response(status_code=400)
        if personal_service:
            if op not in (
                "logout",
                "connect",
                "revoke",
                "grant",
                "service",
                "status",
            ) and not (
                complete
                and (
                    op == "decide"
                    or (op == "review_access" and personal_service == "kb")
                )
            ):
                return Response(status_code=403)
            if op in ("connect", "service") and f.get("audience") != personal_service:
                return Response(status_code=403)
            if op == "connect" and not (
                f.get("client") and personal_subject and issuer
            ):
                return Response(status_code=400)
            if op == "grant" and f.get("kind") != "service":
                return Response(status_code=403)
        elif (
            issuer
            and op in ("connect", "service")
            and f.get("audience") in services.PERSONAL
        ):
            return Response(status_code=403)
        try:
            if op == "logout":
                sessions.clear()
                pending.clear()
                return RedirectResponse("/", 303)
            if op == "connect":
                require(not hub.continuous, "use_browser_authorization", 400)
                oauth = None
                if complete:
                    require(
                        f.get("client")
                        and (
                            personal_service
                            or (f.get("subject") and f.get("audience") == "hub")
                        ),
                        "oauth_required",
                        400,
                    )
                if personal_service:
                    oauth = (issuer, personal_subject, f["client"])
                elif f.get("client") or f.get("subject"):
                    require(issuer, "oauth_not_configured", 400)
                    oauth = (issuer, f["subject"], f["client"])
                _, token = hub.connect(
                    owner,
                    f["name"],
                    audience=f["audience"],
                    ttl=int(f["days"]) * 86400,
                    oauth=oauth,
                )
                return render(tab, token=token, notice="已登记连接。请单独选择权限。")
            if op == "revoke":
                hub.revoke(owner, f["host"])
            elif op == "review_access" and complete:
                await run_in_threadpool(review_access.submit, hub, owner, f, endpoints)
                return render("hosts", notice="已更新知识库草案的对话确认设置。")
            elif op == "write_rights" and complete and not personal_service:
                await run_in_threadpool(
                    review_access.set_write_rights,
                    hub,
                    owner,
                    f["host"],
                    request=f.get("request") == "yes",
                    receipt=f.get("receipt") == "yes",
                    expected=f.get("revision", ""),
                )
                return render("hosts", notice="已更新此连接的申请和回执权限。")
            elif op == "grant":
                await run_in_threadpool(
                    hub.grant,
                    owner,
                    f["host"],
                    f["kind"],
                    f["target"],
                    f.getlist("rights"),
                    inherit=f.get("inherit") == "yes",
                )
            elif op in ("save", "delete", "restore"):
                memory.manage(
                    hub,
                    owner,
                    operation=op,
                    mid=f.get("mid"),
                    version=int(f.get("version", "0")),
                    collection=f.get("collection"),
                    topic=f.get("topic"),
                    value=f.get("value"),
                    restore=int(f.get("restore", "0")),
                    confirmed=f.get("confirm") == "yes",
                    preview=f.get("preview", "") if op == "delete" else None,
                )
            elif op == "filter" and tab in ("memory", "transfer"):
                return render(tab, query=f.get("query", "").strip())
            elif op == "export":
                selected = f.getlist("mid")
                require(0 < len(selected) <= 500, "invalid_selection", 400)
                with hub.db() as db:
                    ids = [item.partition(".")[0] for item in selected]
                    for mid in ids:
                        current = memory.owned(db, owner, mid)
                        require(
                            memory.impact(db, hub, current)["token"] in selected,
                            "version_conflict",
                            409,
                        )
                    result = memory.export_rows(
                        db, owner, ids, f.get("format", "pop.memory/1")
                    )
                    require(
                        len(json.dumps(result, ensure_ascii=False).encode())
                        <= 1_000_000,
                        "file_too_large",
                        400,
                    )
                return download(result, "memories")
            elif op and (op in ("preview", "import") or op.startswith("tr_")):
                from . import transfer

                raw = f.get("bundle", "")
                if (
                    op == "preview"
                    and f.get("file")
                    and getattr(f["file"], "filename", "")
                ):
                    raw = (await f["file"].read(1000001)).decode("utf-8-sig")
                require(
                    isinstance(raw, str) and len(raw.encode()) <= 1000000,
                    "file_too_large",
                    400,
                )
                result = await run_in_threadpool(
                    transfer.action, hub, owner, op, f, raw
                )
                return await run_in_threadpool(render, "transfer", **result)
            elif op and op.startswith("mr_"):
                from . import memory_review

                result = await run_in_threadpool(
                    memory_review.action, hub, owner, op, f
                )
                return await run_in_threadpool(render, "memory", **result)
            elif op and op.startswith("ai_"):
                from . import semantic_admin

                result = await run_in_threadpool(
                    semantic_admin.action, hub, owner, op, f
                )
                if op == "ai_preview":
                    return await run_in_threadpool(render, "organize", **result)
                # Refreshing progress must never resubmit an approval or paid retry.
                session["notice"] = result["notice"]
                return RedirectResponse("/?tab=organize", 303)
            elif op in ("service", "renew"):
                require(not demo)
                existing = None
                if op == "renew":
                    require(complete and not personal_service)
                    with hub.db() as db:
                        row = db.execute(
                            "SELECT * FROM services WHERE owner=? AND id=? AND status IN ('active','needs_reauth')",
                            (owner, f["sid"]),
                        ).fetchone()
                    require(row)
                    existing = row["id"]
                    ep = services.endpoint_for(
                        endpoints, row["provider"], row["resource"]
                    )
                    require(ep.delegation and ep.fingerprint == row["contract"])
                    actions = json.loads(row["actions"])
                    label = row["label"]
                else:
                    ep = services.endpoint_for(endpoints, f["provider"], f["resource"])
                    actions = sorted(set(f.getlist("actions")))
                    label = clean(f["label"])
                if ep.delegation:
                    require(
                        complete
                        and not personal_service
                        and actions
                        and set(actions) <= ep.schemas.keys()
                    )
                    requested = [services.action_scope(a) for a in actions]
                    if hub.relay:
                        from .renewal import ConsentFlow

                        flow = ConsentFlow(
                            hub.relay.client(ep),
                            origin + "/oauth/callback",
                            requested,
                            hub.relay.state(row) if existing else None,
                        )
                    else:
                        flow = Login.begin(
                            ep.delegation["issuer"],
                            ep.delegation["client_id"],
                            ep.url,
                            origin + "/oauth/callback",
                            requested,
                        )
                    pending.clear()
                    pending[flow.state] = (flow, ep, label, actions, existing)
                    return render(
                        "services",
                        login_url=flow.url(),
                        notice="请在五分钟内登录个人服务账号并核对所选权限。",
                    )
                require(op == "service")
                services.connect(
                    hub,
                    endpoints,
                    owner,
                    f["provider"],
                    f["label"],
                    f["resource"],
                    f.getlist("actions"),
                    f["credential"],
                    audience=f.get("audience", "hub"),
                )
            elif op == "status":
                if hub.relay and f["state"] == "removed":
                    with hub.db() as db:
                        row = db.execute(
                            "SELECT * FROM services WHERE owner=? AND id=? AND status!='removed'",
                            (owner, f["sid"]),
                        ).fetchone()
                        require(row)
                    services.service_status(hub, owner, row["id"], "removed")
                    ep = endpoints.get((row["provider"], row["resource"]))
                    if ep and ep.delegation:
                        done = await run_in_threadpool(hub.relay.revoke, row, ep)
                        return render(
                            tab,
                            notice="本地和服务方均已撤销。"
                            if done
                            else "本地已阻断。服务方撤销未核验，请在服务方控制台撤销。",
                        )
                    return render(tab, notice="本地已阻断。服务方撤销未核验。")
                services.service_status(hub, owner, f["sid"], f["state"])
            elif op == "project":
                projects.create(
                    hub,
                    owner,
                    f["title"],
                    f["goal"],
                    f["stage"],
                    git_reviews=f.get("reviews") == "git",
                )
            elif op == "stage":
                projects.update(hub, owner, f["project"], f["goal"], f["stage"])
            elif op == "decision":
                projects.approve(
                    hub,
                    owner,
                    f["project"],
                    f["record"],
                    f["topic"],
                    f["stage"],
                    f["version"],
                    expires=int(f["expires"]) if f.get("expires") else None,
                    supersedes=f.get("supersedes") or None,
                )
            elif op == "project_export":
                return download(
                    projects.export_project(hub, owner, f["project"]), "project"
                )
            elif op == "decide":
                if complete and personal_service == "kb" and f["choice"] != "reject":
                    tid = f["task"]
                    if hub.continuous:
                        await run_in_threadpool(
                            hub.continuous.check_pending, owner, tid
                        )
                    with hub.db() as db:
                        row = db.execute(
                            "SELECT * FROM requests WHERE id=? AND owner=? AND state='pending'",
                            (tid, owner),
                        ).fetchone()
                        require(row, "no_pending_task", 409)
                        if hub.continuous:
                            hub.requesting_host(db, row["host"], owner)
                        if row["action"] == "kb.publish":
                            account = db.execute(
                                "SELECT * FROM services WHERE owner=? AND id=? AND status='active'",
                                (owner, row["service"]),
                            ).fetchone()
                            require(
                                account
                                and "kb.read_draft" in json.loads(account["actions"]),
                                "owner_draft_read_required",
                            )
                            ep = services.endpoint_for(
                                endpoints, "kb", account["resource"]
                            )
                            require(ep.fingerprint == account["contract"])
                            args = json.loads(
                                hub.open_secret(owner, tid, row["payload"])
                            )
                    if row["action"] == "kb.publish":
                        if f["choice"] == "preview":
                            draft = await services.invoke(
                                hub,
                                account,
                                ep,
                                "kb.read_draft",
                                {"draft_id": args["draft_id"]},
                                client,
                            )
                            require(
                                draft.get("status") == "ready"
                                and isinstance(draft.get("preview"), dict)
                                and all(
                                    draft.get(k) == args[k]
                                    for k in ("draft_id", "revision", "review_digest")
                                ),
                                "draft_changed",
                                409,
                            )
                            reviewed.add(tid)
                            return render(
                                "audit",
                                review_id=tid,
                                review_text=json.dumps(
                                    draft["preview"], ensure_ascii=False, indent=2
                                ),
                            )
                        require(tid in reviewed, "preview_draft_first", 409)
                        reviewed.remove(tid)
                upload = None
                if f.get("upload") and getattr(f["upload"], "filename", None):
                    upload = await f["upload"].read(20 * 1024 * 1024 + 1)
                state = await services.decide(
                    hub,
                    owner,
                    endpoints,
                    f["task"],
                    f["choice"] == "confirm",
                    client,
                    upload=upload,
                )
                return render(tab, notice="任务状态 · " + state)
            else:
                raise Fault("invalid_action", 400)
        except (KeyError, TypeError, ValueError, Fault) as exc:
            error = exc.code if isinstance(exc, Fault) else "请核对输入格式"
            if op in ("review_access", "write_rights"):
                error = {
                    "confirm_no_fee": "请先核实本版知识库草案无额外费用。",
                    "invalid_review_reference": "请从平台原连接复制完整的连接编号。",
                    "review_reference_in_use": "此编号已关联其他委托、服务或待审任务。请核对原连接。",
                    "review_unavailable": "请核对原连接、申请与回执权限及草案操作授权。",
                    "policy_changed": "设置已变更，请核对当前权限后再提交。",
                }.get(error, error)
            return render(tab, error=error)
        return RedirectResponse("/?tab=" + tab, 303)

    return app
