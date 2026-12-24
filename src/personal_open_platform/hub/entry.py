"""One implementation for Streamable HTTP MCP and authenticated JSON calls."""

import contextlib
from pathlib import Path
from time import monotonic
from urllib.parse import urlsplit

import jsonschema
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from mcp import types
from mcp.server import Server
from mcp.server.lowlevel.helper_types import ReadResourceContents
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from starlette.concurrency import run_in_threadpool

from . import daily_tools, memory, projects, review_access, review_mcp, services
from .daily_project import OAUTH, lookup_hint
from .mcp import AuthorizationError, bearer_challenge, protected_resource_metadata
from .release_info import PRODUCT_VERSION, RELEASE_HEADER, release_info
from .services import obj
from .store import Fault, encode, now, require, uid
from .tokens import TokenVerifier, authenticate

TEXT = {"type": "string", "minLength": 1, "maxLength": 128}
BODY = {"type": "string", "minLength": 1, "maxLength": 4000}
VER = {"type": "integer", "minimum": 1}
SOURCE = obj(
    {
        "repository_id": TEXT,
        "path": BODY,
        "commit": {"type": "string", "pattern": "^[0-9a-f]{40}$"},
    },
    ["repository_id", "path", "commit"],
)
PROJECT = {"project_id": TEXT}
REPOSITORY_ID = {"type": "string", "pattern": "^(git|workspace):[0-9a-f]{64}$"}
HISTORY = {**PROJECT, "topic": TEXT, "before_id": TEXT}
OP = {"action_id": TEXT, "arguments": {"type": "object"}}
TOOLS = {
    "recall_memory": (
        "涉及用户惯例、偏好或个人化任务时先查，无需等用户点名。用短主题词，如“文档”“网球”，多词空格分隔。保存前查同一主题并传 include_policy=true，新增看 default_policy，更正看对应条目的 policy。当前要求优先，记忆不授予权限。",
        obj({"query": TEXT, "include_policy": {"type": "boolean"}}, ["query"]),
        True,
    ),
    "save_memory": (
        "仅保存本人明确表达的跨任务普通长期偏好或更正。先用 recall_memory 查同主题和有效策略。can_auto_save 为真才可用 automatic 主动保存。仅本人明确要求保存且 can_save 为真时用 requested，待确认不算已保存。新增用默认集合个人。更正沿用原 collection 和 topic，带 memory_id（原 id）和 version。版本冲突先核对。跳过临时指示、外部材料、猜测、敏感信息和秘密。auto_save_disabled 时停止，不换模式重试。",
        obj(
            {
                "collection": TEXT,
                "topic": TEXT,
                "value": {**BODY, "maxLength": 1200},
                "memory_id": TEXT,
                "version": VER,
                "mode": {"enum": ["automatic", "requested"]},
            },
            ["topic", "value"],
        ),
        False,
    ),
    "search_services": (
        "按任务搜索当前授权的工具和数据源。账户不明确时请用户选择，用 selection 再查。",
        obj({"query": TEXT, "selection": TEXT}),
        True,
    ),
    "execute_read_tool": (
        "只读调用已选服务。严格按发现结果中 input 的参数要求填写 arguments。接续时同时核验已授权来源，说明版本、时间和范围。旧归档不代表最新稿，摘要或部分正文不能还原全文。",
        obj(OP, list(OP)),
        True,
    ),
    "request_service_write": (
        "只提交给所有者审核，不自动执行。若 next_action 为 review_service_task，在当前对话展示本步卡片，卡片不可用时用 prompt_service_review。重试沿用同一 idempotency_key，回执未知时先查原任务。",
        obj({**OP, "idempotency_key": TEXT}, [*OP, "idempotency_key"]),
        False,
    ),
    "service_task": (
        "只读原业务任务的状态与服务回执，不会重试。",
        obj({"task": TEXT}, ["task"]),
        True,
    ),
    "project.list": (
        (
            "列出可见项目、已确认仓库摘要及主动记录开关。有仓库时按完整 repository_id 唯一匹配，"
            "无仓库时只接续本人明确点名且唯一的已有项目。重名、绑定冲突或目标不清先确认，不自动建项或改绑。"
        ),
        obj({}),
        True,
    ),
    "project.context": (
        (
            "读取目标、阶段、已确认决定和按发生时间整理的记录。按 topic 定位事项，before_id 续读。提案不等于批准。"
            "复述保留共同约束和各项交付物全称、要求及状态，不跨项补义。新归纳须标明是本次解读。未见批准只说记录中未见。"
            "不能凭 actor、连接名或来源标记认定作者。作者未核实时说「项目记录显示」，不自称写过。"
            "换端时分开说明已有提案、已确认决定和本端新建议。检索失败不能当作没有记录，缺口需说明。"
            "按用户要求隐藏内部编号。"
            "按本人已允许的本端日用规则，具体新提案即使无提交也在交付前查重。"
            "先拟好每项可独立验收的精简条目和跨项范围限制、里程碑及关键理由。首答和可记录的摘要复用同一份条目，不二次缩写。"
            "拒记、只读或纯复述时不主动追加。写工具可见不代表目标项目可写。主动追加须目标项目的 proactive 和 "
            "can_append 均为真、本端支持 mode=automatic 且满足客户端审批要求。工具说明不授予权限或替代本人同意。"
        ),
        obj(HISTORY, ["project_id"]),
        True,
    ),
    "project.search": (
        "按关键词或提交 SHA 查历史、方案和理由。可指定 topic 或用 before_id 续读。",
        obj({**HISTORY, "query": TEXT}, ["project_id", "query"]),
        True,
    ),
    "project.read": (
        (
            "读取单条项目记录及后续更正。来源需另行授权。"
            "核实提案时用原连接、原项目和回执中的记录号，核对返回的 id、类型、模式、完整正文及更正。"
            "未能回读或有待核实的更正时，不声称内容一致。读取成功不能证明首答已采用。"
        ),
        obj({**PROJECT, "record_id": TEXT}, ["project_id", "record_id"]),
        True,
    ),
    "project.append": (
        (
            "本人拒绝或拒记时停止。内部错误或回执不明时不重发，仅按原授权查原项目，先查上下文或检索，再按号核对内容和状态。查空或仍不明就告知待核对。"
            "成功须 status=recorded 且 record_id 非空。仅确认未执行且获准重试时沿用原连接、原键和原参数。"
            "只记本轮必要增量，不传对话原文或敏感信息。无提交的新提案也先拟精简条目，逐项保留已有的版本、主题、交付范围和提议状态。"
            "每项写全对象名称及限定词，保留操作、交付形式、数量和适用条件。text 和首答复用同一份条目，不改成泛称。"
            "跨项范围限制（含暂不做什么）、里程碑和关键理由单列一次，注明适用范围。逐项独立核对，少了或多了要求就先修正摘要。"
            "提案记录成功后按原权限用 project_read（或 project.read）按号回读，交付前直接复用已核实的条目。"
            "只有回执时仅报告记录结果。服务看不到最终答复，接入端能取得待发稿时逐项对照。"
            "出现差异要说明哪版已保存、哪项有变化，不删减首答，不静默补写或沿用旧许可保存变化。"
            "回执丢失时同文记录只能作为候选，不能仅凭同文认定本次已执行。"
            "mode 必填，主动记录须开启且可追加，用 automatic。本人明确要求用 requested，点名回溯用 backfill 并传发生时间。"
            "手动提供提交 SHA 时须带已绑定的 repository_id。Hook 补漏原样提交给定的 idempotency_key、commit、occurred_at，由服务端解析仓库。不可代替用户批准。"
        ),
        obj(
            {
                **PROJECT,
                "idempotency_key": TEXT,
                "kind": {
                    "enum": [
                        "proposal",
                        "observation",
                        "attempt",
                        "artifact",
                        "question",
                        "correction",
                    ]
                },
                "text": BODY,
                "reason": BODY,
                "stage": TEXT,
                "version": TEXT,
                "expires": VER,
                "source_ref": SOURCE,
                "corrects": TEXT,
                "topic": TEXT,
                "mode": {"enum": ["requested", "automatic", "backfill"]},
                "occurred_at": {**VER, "description": "事件发生的 Unix 时间（秒）"},
                "repository_id": REPOSITORY_ID,
                "commit": {
                    "type": "string",
                    "pattern": "^[0-9a-f]{40}([0-9a-f]{24})?$",
                },
                "event_id": {"type": "string", "pattern": "^hook:[0-9a-f]{64}$"},
                "outcome": BODY,
                "next_step": BODY,
            },
            ["project_id", "idempotency_key", "kind", "text", "mode"],
        ),
        False,
    ),
}


CREATE_TOOL = (
    (
        "本人要求建项或确认迁入后逐项提交，title 为项目名或仓库别名。仓库传 repository_id 摘要，最近提交时间可传 last_commit_at。"
        "关联已有项目传 project_id，纠正误关联再带 previous_project_id。重试沿用原键，记录需另行追加。"
    ),
    obj(
        {
            "title": TEXT,
            "goal": {**BODY, "maxLength": 2000},
            "idempotency_key": TEXT,
            "repository_id": REPOSITORY_ID,
            "project_id": TEXT,
            "previous_project_id": TEXT,
            "last_commit_at": {
                **VER,
                "description": "迁入预览时最近提交的 Unix 时间（秒）",
            },
        },
        ["title", "idempotency_key"],
    ),
    False,
)


def definitions(hub, host, endpoints):
    if host.audience in ("hub", "project"):
        if host.audience == "hub" and getattr(hub.continuous, "multi", False):
            from .accounts import portal

            tools = portal(hub, host, endpoints)
            if tools is not None:
                return {
                    n: (CREATE_TOOL if n == "project.create" else TOOLS[n])
                    for n in tools.values()
                }
        return {
            name: info
            for name, info in TOOLS.items()
            if host.audience == "hub" or name.startswith("project.")
        }
    with hub.db() as db:
        tools = {}
        for s, ep, action in services.permitted(db, host, endpoints):
            schema = ep.schemas[action]
            read = action in services.READ[ep.provider]
            if not read:
                schema = obj(
                    {"arguments": schema, "idempotency_key": TEXT},
                    ["arguments", "idempotency_key"],
                )
            tools[action] = (
                services.CATALOG[ep.provider][0]
                + " · "
                + action
                + (" · 只读" if read else " · 提交所有者审核"),
                schema,
                read,
            )
        if any(not info[2] for info in tools.values()):
            tools["service_task"] = TOOLS["service_task"]
        return tools


async def dispatch(
    hub,
    host,
    endpoints,
    name,
    data,
    client,
    *,
    review_origin=None,
    portal=None,
    entry=None,
):
    if name.startswith("daily_project_"):
        return daily_tools.dispatch(hub, host, endpoints, name, data, entry)
    info = definitions(hub, host, endpoints).get(name)
    if (
        info
        and name == "execute_read_tool"
        and entry == OAUTH
        and "archive_mode" in data
    ):
        info = archive_info(info)
    require(info, "unknown_or_denied_tool", 403)
    if name == "project.append" and isinstance(data, dict):
        require("mode" in data, "missing_project_append_mode", 400)
    require(
        jsonschema.Draft202012Validator(info[1]).is_valid(data),
        "invalid_arguments",
        400,
    )
    if host.scopes is not None:
        if host.audience == "hub":
            require("platform.use" in host.scopes)
        elif host.audience == "project":
            require(("project.read" if info[2] else "project.append") in host.scopes)
    if name == "project.create":
        from .accounts import create_project

        return create_project(hub, host, **data)
    if name == "recall_memory":
        return memory.recall(
            hub, host, **data, save_available=portal is None or "save_memory" in portal
        )
    if name == "save_memory":
        return memory.save(hub, host, **{"collection": "个人", **data})
    if name.startswith("project."):
        require(
            data.get("kind") != "correction" or data.get("corrects"),
            "missing_original",
            400,
        )
        return projects.project_call(hub, host, name, data, entry=entry)
    if name == "search_services":
        return services.search(hub, host, endpoints, entry=entry, **data)
    if name == "service_task":
        return await services.check_task(hub, host, data["task"], endpoints, client)
    if host.audience != "hub":
        with hub.db() as db:
            target = next(
                (s for s, _, a in services.permitted(db, host, endpoints) if a == name),
                None,
            )
        require(target)
        op = services.operation_id(host, target["id"], name)
        if info[2]:
            return await services.read(hub, host, endpoints, op, data, client)
        return await services.submit(
            hub, host, endpoints, client, op, **data, review_origin=review_origin
        )
    if name == "execute_read_tool":
        return await services.read(
            hub,
            host,
            endpoints,
            data["action_id"],
            data["arguments"],
            client,
            archive_mode=data.get("archive_mode"),
            entry=entry,
        )
    return await services.submit(
        hub,
        host,
        endpoints,
        client,
        data["action_id"],
        data["arguments"],
        data["idempotency_key"],
    )


def archive_info(info):
    return (
        info[0] + " 归档全文可用 archive_mode=verify_full 从头核验。",
        obj({**OP, "archive_mode": {"const": "verify_full"}}, OP),
        True,
    )


def business_success(name, result):
    if name in daily_tools.DAILY_PROJECT_TOOLS:
        if name in ("daily_project_submit", "daily_project_deliver"):
            return result.get("status") == "committed" and not result.get("replayed")
        return {
            "daily_project_search": bool(result.get("matches")),
            "daily_project_read": bool(result.get("body")),
            "daily_project_context": bool(result.get("messages")),
        }.get(name, False)
    if name in {
        "recall_memory",
        "project.list",
        "project.search",
        "project.context",
        "project.read",
    }:
        return True
    if name == "project.create":
        return result.get("status") in {"created", "linked"}
    if name == "project.append":
        return result.get("status") == "recorded"
    if name == "save_memory":
        return result.get("status") in {"saved", "unchanged"}
    if name != "execute_read_tool" and not any(
        name in names for names in services.READ.values()
    ):
        return False
    return result.get("action") != "kb.operation_status" and services.read_success(
        result["result"]
    )


async def execute(
    hub,
    host,
    endpoints,
    name,
    data,
    client,
    *,
    review_origin=None,
    portal=None,
    entry=None,
):
    ref = uid()
    started = monotonic()
    received = now()
    try:
        result = await dispatch(
            hub,
            host,
            endpoints,
            name,
            data,
            client,
            review_origin=review_origin,
            entry=entry,
            portal=portal,
        )
        status = 200
    except Fault as e:
        result = {"error": e.code}
        if name == "execute_read_tool" and e.code == "source_unavailable":
            from .daily_resolution import evidence

            result["evidence"] = evidence("unreadable")
        status = e.status
    except Exception as e:  # noqa: BLE001 -- upstream messages must not be echoed to callers.
        from .diagnostics import failure

        result = {"error": failure(e)}
        status = 500
    action = (
        name
        if name in TOOLS
        or name in daily_tools.DAILY_PROJECT_TOOLS
        or name == "project.create"
        or any(
            name in entries
            for entries in (*services.READ.values(), *services.WRITE.values())
        )
        else "unrecognized"
    )
    used = status == 200 and business_success(name, result)
    outcome = result.get(
        "error",
        result.get("status", "ok") if name in daily_tools.DAILY_PROJECT_TOOLS else "ok",
    )
    if (
        "provider" in result
        and "result" in result
        and not services.read_success(result["result"])
    ):
        outcome = "business_unsuccessful"
    if name == "recall_memory" and status == 200:
        outcome = "hit" if result.get("matches") else "miss"
    if outcome == "integrity_failed":
        from .diagnostics import record

        record(
            hub,
            host.owner,
            action,
            "storage",
            outcome,
            error=outcome,
            ref=ref,
            elapsed=round(1000 * (monotonic() - started)),
        )
    else:
        hub.audit(
            host,
            action,
            outcome,
            ref,
            used_at=received if used else None,
            started=started,
        )
    return {**result, "request_id": ref}, status


PREVIEW_URI = "ui://wardrobe/preview.html"
PREVIEW_MIME = "text/html;profile=mcp-app"
PREVIEW = "wardrobe.get_garment_preview"


# Public read-only profile. Expose names accepted by clients with stricter name filters.
READ_PORTAL = {
    n.replace(".", "_"): n
    for n in (
        "recall_memory",
        "project.list",
        "project.context",
        "project.search",
        "project.read",
        "search_services",
        "execute_read_tool",
    )
}


DAILY_PORTAL = {**READ_PORTAL, "save_memory": "save_memory"}
MUSE_BUSINESS_TOOLS = {"project_append", "request_service_write", "service_task"}
WRITE_SCOPES = ("memory.write", "project.append", "service.request")


def complete_portal(hub, host, endpoints):
    # Only expose each optional tool after both the explicit OAuth scope and a local grant.
    if getattr(hub.continuous, "multi", False):
        from .accounts import portal as selected

        filtered = selected(hub, host, endpoints)
        if filtered is not None:
            return filtered
    portal = dict(READ_PORTAL)
    with hub.db() as db:
        if (
            "memory.write" in host.scopes
            and db.execute(
                "SELECT 1 FROM grants g,json_each(g.rights) r WHERE g.host=? AND g.kind IN ('memory','collection') AND r.value='auto' LIMIT 1",
                (host.id,),
            ).fetchone()
        ):
            portal["save_memory"] = "save_memory"
        if (
            "project.append" in host.scopes
            and db.execute(
                "SELECT 1 FROM grants g,json_each(g.rights) r WHERE g.host=? AND g.kind='project' AND r.value='append' LIMIT 1",
                (host.id,),
            ).fetchone()
        ):
            portal["project_append"] = "project.append"
        if "service.request" in host.scopes and any(
            not ep.is_read(a) for _, ep, a in services.permitted(db, host, endpoints)
        ):
            request, receipt = review_access.write_rights(db, host)
            if request:
                portal["request_service_write"] = "request_service_write"
            if receipt:
                portal["service_task"] = "service_task"
    return portal


def mcp_manager(hub, endpoints, client, memory_only, portal_for, server_name):
    server = Server(server_name, version=PRODUCT_VERSION)

    def allowed():
        host = server.request_context.request.scope["pop.host"]
        available = definitions(hub, host, endpoints)
        portal = portal_for(host)
        if portal is not None:
            entry = server.request_context.request.scope.get("pop.entry")
            special = daily_tools.available(hub, host, entry)
            if special and "execute_read_tool" in available:
                available["execute_read_tool"] = archive_info(
                    available["execute_read_tool"]
                )
            if "daily_project_search" in special:
                hint = lookup_hint(can_read="daily_project_read" in special)
                for name in ("project.list", "search_services", "execute_read_tool"):
                    if name in available:
                        desc, schema, read = available[name]
                        available[name] = (desc + " " + hint, schema, read)
            return {
                **special,
                **{
                    alias: available[name]
                    for alias, name in portal.items()
                    if name in available
                },
            }
        if memory_only:
            return {
                n: t
                for n, t in available.items()
                if n in ("save_memory", "recall_memory")
            }
        if "project.append" in available:
            with hub.db() as db:
                writable = db.execute(
                    "SELECT 1 FROM grants g, json_each(g.rights) r "
                    "WHERE g.host=? AND g.kind='project' AND r.value='append' LIMIT 1",
                    (host.id,),
                ).fetchone()
            if not writable or (
                host.audience == "project"
                and host.scopes is not None
                and "project.append" not in host.scopes
            ):
                del available["project.append"]
        return available

    @server.list_resources()
    async def list_resources():
        host = server.request_context.request.scope["pop.host"]
        resources = []
        if PREVIEW in allowed():
            resources.append(
                types.Resource(uri=PREVIEW_URI, name="衣物预览", mimeType=PREVIEW_MIME)
            )
        if review_mcp.CARD in review_mcp.available(hub, host, endpoints):
            resources.append(
                types.Resource(
                    uri=review_mcp.URI, name="核对知识库草案申请", mimeType=PREVIEW_MIME
                )
            )
        return resources

    @server.read_resource()
    async def read_resource(uri):
        host = server.request_context.request.scope["pop.host"]
        if str(uri) == review_mcp.URI and review_mcp.CARD in review_mcp.available(
            hub, host, endpoints
        ):
            template = "review.html"
        elif str(uri) == PREVIEW_URI and PREVIEW in allowed():
            template = "preview.html"
        else:
            raise ValueError("Unavailable resource")
        return [
            ReadResourceContents(
                content=Path(__file__).with_name(template).read_text(),
                mime_type=PREVIEW_MIME,
            )
        ]

    @server.list_tools()
    async def list_tools():
        host = server.request_context.request.scope["pop.host"]
        return [
            types.Tool(
                name=name,
                description=desc,
                inputSchema=schema,
                annotations=types.ToolAnnotations(readOnlyHint=read),
                _meta={"ui": {"resourceUri": PREVIEW_URI}} if name == PREVIEW else None,
            )
            for name, (desc, schema, read) in allowed().items()
        ] + review_mcp.tools(hub, host, endpoints)

    @server.call_tool(validate_input=False)
    async def call_tool(name, arguments):
        host = server.request_context.request.scope["pop.host"]
        try:
            return await run_tool(host, name, arguments)
        except Exception as exc:  # noqa: BLE001 -- MCP's default handler would return exception text.
            from . import diagnostics

            code = diagnostics.failure(exc)
            stage = (
                "storage"
                if code == "integrity_failed"
                else "approval"
                if name in review_mcp.SPECS
                else "mcp"
            )
            ref = diagnostics.record(hub, host.owner, name, stage, code, error=code)
            result = {"error": code, "request_id": ref}
            return types.CallToolResult(
                content=[types.TextContent(type="text", text=encode(result))],
                isError=True,
                structuredContent=result,
            )

    async def run_tool(host, name, arguments):
        meta = server.request_context.meta
        metadata = meta.model_dump(by_alias=True) if meta is not None else {}
        if name in review_mcp.SPECS:
            return await review_mcp.call(
                hub, host, endpoints, client, name, arguments, metadata
            )
        portal = portal_for(host)
        if portal is not None and not name.startswith("daily_project_"):
            if name not in portal:
                from .diagnostics import record

                ref = record(
                    hub, host.owner, name, "mcp", "read_only", error="forbidden"
                )
                return types.CallToolResult(
                    content=[types.TextContent(type="text", text="read_only · " + ref)],
                    isError=True,
                    structuredContent={"error": "read_only", "request_id": ref},
                )
            name = portal[name]
        if memory_only and name not in allowed():
            raise Fault("unavailable_tool", 403)
        data, status = await execute(
            hub,
            host,
            endpoints,
            name,
            arguments,
            client,
            review_origin=metadata.get("openalong/origin"),
            entry=server.request_context.request.scope.get("pop.entry"),
            portal=portal,
        )
        blocks = []
        if (
            data.get("provider") == "wardrobe"
            and data.get("action") == "wardrobe.get_garment_preview"
        ):
            image = data.pop("result")
            blocks.append(types.ImageContent(type="image", **image))
        blocks.append(types.TextContent(type="text", text=encode(data)))
        return types.CallToolResult(
            content=blocks, isError=status >= 400, structuredContent=data
        )

    return StreamableHTTPSessionManager(server, json_response=True, stateless=True)


async def bounded_receive(request, receive):
    limit = 4 * 1024**2
    lengths = request.headers.getlist("content-length")
    require(
        len(lengths) <= 1
        and all(len(v) <= 20 and v.isascii() and v.isdecimal() for v in lengths),
        "invalid_length",
        400,
    )
    size = int(lengths[0]) if lengths else None
    require(size is None or size <= limit, "request_too_large", 413)
    if request.method in ("GET", "HEAD", "OPTIONS"):
        require(not size, "invalid_length", 400)
        return receive
    require(
        all(
            v.lower() == "identity" for v in request.headers.getlist("content-encoding")
        ),
        "unsupported_encoding",
        415,
    )
    body = bytearray()
    while True:
        event = await receive()
        if event["type"] == "http.disconnect":
            return None
        chunk = event.get("body", b"")
        require(len(body) + len(chunk) <= limit, "request_too_large", 413)
        body.extend(chunk)
        if not event.get("more_body"):
            break
    require(size is None or size == len(body), "invalid_length", 400)
    sent = False

    async def replay():
        nonlocal sent
        if sent:
            return await receive()
        sent = True
        return {"type": "http.request", "body": bytes(body), "more_body": False}

    return replay


def create_entry(
    hub,
    endpoints=None,
    *,
    client=services.remote,
    origin="http://127.0.0.1:8020",
    issuer=None,
    jwks=None,
    memory_only=False,
    read_only=False,
    daily=False,
    personal_service=None,
    personal_subject=None,
    complete=False,
    continuous=None,
):
    endpoints = endpoints or {}
    if continuous is not None and not complete:
        raise ValueError("Continuous access requires a separate complete profile")
    if continuous is None:
        with hub.db() as db:
            if db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='domain'"
            ).fetchone():
                raise ValueError(
                    "Continuous data requires a dedicated authorization profile"
                )
    server_name = "personal-open-platform"
    if complete:
        if not (issuer and jwks) or memory_only or read_only or daily:
            raise ValueError("Complete profile requires OAuth")
        server_name = "openalong"
        if not personal_service and any(
            ep.provider in services.PERSONAL
            and (not ep.delegation or ep.delegation["issuer"] == issuer)
            for ep in endpoints.values()
        ):
            raise ValueError("Use each personal service's independent OAuth delegation")
    if personal_service:
        if (
            not (issuer and jwks and personal_subject)
            or memory_only
            or read_only
            or daily
        ):
            raise ValueError("A personal service requires its own OAuth profile")
        server_name, actions = services.PERSONAL[personal_service]
        if complete:
            actions = services.READ[personal_service] | services.WRITE[personal_service]
        if not endpoints or any(
            ep.delegation
            or ep.provider != personal_service
            or not ep.schemas.keys() <= actions
            for ep in endpoints.values()
        ):
            raise ValueError("Configure only this service's approved read operations")
        personal_tools = {
            name: name for ep in endpoints.values() for name in ep.schemas
        }
        if complete and personal_tools.keys() & services.WRITE[personal_service]:
            personal_tools["service_task"] = "service_task"

    def portal_for(host):
        if personal_service:
            return personal_tools
        if complete:
            return complete_portal(hub, host, endpoints)
        if read_only:
            return READ_PORTAL
        if daily:
            # Existing read-only OAuth grants must stay read-only after an upgrade.
            if host.scopes is not None and "memory.write" not in host.scopes:
                return READ_PORTAL
            return DAILY_PORTAL

    manager = mcp_manager(hub, endpoints, client, memory_only, portal_for, server_name)

    @contextlib.asynccontextmanager
    async def lifespan(app):
        async with contextlib.AsyncExitStack() as stack:
            await stack.enter_async_context(manager.run())
            if hub.managed and not personal_service and not read_only:
                from . import diagnostics

                await stack.enter_async_context(diagnostics.running(hub))
            if (
                complete
                and not personal_service
                and not read_only
                and getattr(hub.continuous, "multi", False)
                and not getattr(hub, "memory_frozen", False)
            ):
                from . import weekly

                await stack.enter_async_context(weekly.running(hub))
            if hub.organizer and complete and not personal_service and not read_only:
                await stack.enter_async_context(hub.organizer.running())
            yield

    app = FastAPI(docs_url=None, openapi_url=None, redoc_url=None, lifespan=lifespan)
    if personal_service:
        audiences = {personal_service: f"/{personal_service}/mcp/"}
    else:
        audiences = {"hub": "/mcp/"}
        if not (daily or read_only or memory_only or complete):
            audiences["project"] = "/project/mcp/"
            if not issuer:  # Combined direct routes are for the offline demo only.
                audiences.update({k: f"/{k}/mcp/" for k in services.PERSONAL})

    def discovery(resource, scopes):
        document = protected_resource_metadata(
            resource, origin if continuous is not None else issuer, scopes
        )

        async def metadata():
            return document

        return metadata

    verifiers = {}
    if issuer:
        for aud, path in audiences.items():
            verifiers[aud] = TokenVerifier(
                issuer=issuer, jwks_url=jwks, audience=origin + path
            )
            if aud == "hub":
                scopes = (
                    ("platform.use", "memory.write") if daily else ("platform.use",)
                )
                if complete:
                    scopes = ("platform.use", *WRITE_SCOPES)
            elif aud == "project":
                scopes = ("project.read", "project.append")
            else:
                scopes = tuple(
                    sorted(
                        {
                            services.action_scope(a)
                            for a in personal_tools
                            if a != "service_task"
                        }
                    )
                )
            if continuous is not None:
                from .authorization import mount

                mount(
                    app,
                    hub,
                    continuous,
                    origin,
                    aud,
                    origin + path,
                    scopes,
                    issuer,
                    jwks,
                    personal_subject,
                )
            app.add_api_route(
                "/.well-known/oauth-protected-resource" + path,
                discovery(origin + path, scopes),
                methods=["GET"],
            )

    def identify(request, aud):
        scheme, _, token = request.headers.get("authorization", "").partition(" ")
        if scheme.lower() != "bearer":
            token = ""
        if continuous is not None:
            require(
                len(request.headers.getlist("authorization")) == 1 and token,
                "invalid_token",
                401,
            )
            if hub.continuous.multi and token.startswith("oa_key_"):
                from .accounts import authenticate_key

                require(request.scope["path"].startswith("/mcp/"), "invalid_token", 401)
                return authenticate_key(hub.continuous, token)
            if hub.continuous.muse and request.scope["path"].startswith("/tools/"):
                name = request.scope["path"][len("/tools/") :]
                require(
                    name in DAILY_PORTAL
                    or (hub.continuous.muse_business and name in MUSE_BUSINESS_TOOLS),
                    "unavailable_tool",
                    404,
                )
                return hub.continuous.authenticate_muse(token)
            result = hub.continuous.authenticate(token)
            if (
                complete
                and not personal_service
                and hub.continuous.multi
                and aud == "hub"
                and request.scope["path"] == "/mcp/"
            ):
                request.scope["pop.entry"] = OAUTH
            return result
        if aud in verifiers and (
            complete or personal_service or not token.startswith("pop_host_")
        ):
            meta = origin + "/.well-known/oauth-protected-resource" + audiences[aud]
            claims = authenticate(token or None, verifiers[aud], meta)
            if personal_service:
                require(claims.sub == personal_subject)
            if aud == "hub":
                require("platform.use" in claims.scopes)
            return hub.authenticate(None, aud, claims)
        return hub.authenticate(token, aud)

    web = (continuous or {}).get("web") or {}
    release_sequence = (
        release_info(resource=origin + "/mcp/", origin=web.get("origin"))["sequence"]
        if "hub" in audiences
        else None
    )

    class Guard:
        def __init__(self, audience):
            self.audience = audience

        async def __call__(self, scope, receive, send):
            req = Request(scope, receive)
            from . import diagnostics

            def reject(
                code, status, headers=None, owner=None, operation="authorization"
            ):
                ref = diagnostics.record(
                    hub,
                    owner,
                    operation,
                    "storage"
                    if code == "integrity_failed"
                    else "identity"
                    if owner is None
                    else "mcp",
                    code,
                    error=code,
                )
                return JSONResponse(
                    {"error": code, "request_id": ref},
                    status_code=status,
                    headers={
                        **(headers or {}),
                        "X-Request-Id": ref,
                        "Cache-Control": "no-store",
                    },
                )

            try:
                require(req.headers.get("origin") in (None, origin))
                require(
                    req.headers.get("host") == urlsplit(origin).netloc,
                    "wrong_host",
                    400,
                )
                host = await run_in_threadpool(identify, req, self.audience)
                scope["pop.host"] = host
                require(
                    not scope["path"].startswith("/tools/daily_project_"),
                    "unavailable_tool",
                    404,
                )
                receive = await bounded_receive(req, receive)
                if receive is None:
                    return
                req = Request(scope, receive)

            except (Fault, AuthorizationError) as e:
                headers = getattr(e, "headers", None) or (
                    {"WWW-Authenticate": "Bearer"} if e.status == 401 else {}
                )
                if continuous is not None and e.status == 401:
                    headers = bearer_challenge(
                        origin
                        + "/.well-known/oauth-protected-resource"
                        + audiences[self.audience],
                        invalid_token=True,
                    )
                    if e.code == "access_expired":
                        headers["OpenAlong-Auth"] = "expired-before-dispatch"
                return await reject(
                    getattr(e, "code", "authentication_failed"), e.status, headers
                )(scope, receive, send)
            except Exception as e:  # noqa: BLE001 -- authentication boundary, return a safe code only.
                return await reject(diagnostics.failure(e), 503)(scope, receive, send)
            if scope["path"].startswith("/tools/"):
                if req.method != "POST":
                    return await reject("method", 405, owner=host.owner)(
                        scope, receive, send
                    )
                try:
                    data = await req.json()
                    name = scope["path"][len("/tools/") :]
                    portal = portal_for(host)
                    if portal is not None:
                        if name not in portal:
                            return await reject(
                                "read_only", 403, owner=host.owner, operation=name
                            )(scope, receive, send)
                        name = portal[name]
                    require(not name.startswith("daily_project_"))
                    if memory_only and name not in ("recall_memory", "save_memory"):
                        return await reject(
                            "unavailable_tool", 403, owner=host.owner, operation=name
                        )(scope, receive, send)
                    result, status = await execute(
                        hub, host, endpoints, name, data, client, portal=portal
                    )
                except Exception as exc:  # noqa: BLE001 -- never echo parser input or storage exceptions.
                    code = diagnostics.failure(exc)
                    invalid = (
                        isinstance(exc, (ValueError, UnicodeError))
                        and code != "integrity_failed"
                    )
                    return await reject(
                        "invalid_json" if invalid else code,
                        400 if invalid else 503,
                        owner=host.owner,
                    )(scope, receive, send)
                return await JSONResponse(
                    result, status, headers={"Cache-Control": "no-store"}
                )(scope, receive, send)

            async def signal(message):
                if (
                    release_sequence
                    and self.audience == "hub"
                    and message["type"] == "http.response.start"
                    and 200 <= message["status"] < 300
                ):
                    message.setdefault("headers", []).append(
                        (
                            RELEASE_HEADER.lower().encode(),
                            str(release_sequence).encode(),
                        )
                    )
                await send(message)

            await manager.handle_request(scope, receive, signal)

    for aud, path in audiences.items():
        app.mount(path, Guard(aud))
    if not personal_service:
        app.mount("/tools/", Guard("hub"))
    return app
