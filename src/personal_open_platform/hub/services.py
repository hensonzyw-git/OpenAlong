"""Bound MCP clients. Only reviewed actions on an operator-pinned resource can run."""

import asyncio
import base64
import hashlib
import io
import json
import re
from dataclasses import dataclass
from dataclasses import field as schema_field
from urllib.parse import urljoin
from uuid import UUID

import httpx
import jsonschema
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from PIL import Image

from .mcp import trusted_url
from .store import Fault, active, clean, digest, encode, now, permissions, require, uid

# Default independent MCP processes retain the initial read-only allowlist.
PERSONAL = {
    "kb": ("personal-knowledge", {"kb.search", "kb.read_page"}),
    "wardrobe": ("personal-wardrobe", {"wardrobe.search_garments"}),
    "finance": ("personal-ledger", {"finance.query_expenses"}),
}

CATALOG = {
    "github": (
        "GitHub Issues",
        "GitHub",
        "读取指定私有仓库的 Issue 标题、状态和来源",
        "GitHub 官方托管 MCP",
        "https://github.com/github/github-mcp-server/blob/main/docs/remote-server.md",
    ),
    "kb": (
        "知识库",
        "Service Provider",
        "搜索、续读、采集、整理与发布知识条目",
        "已绑定的知识库服务",
        "",
    ),
    "wardrobe": (
        "个人衣橱",
        "Wardrobe Provider",
        "查衣看图、推荐、反馈、入衣与维护",
        "已绑定的衣橱服务",
        "",
    ),
    "finance": (
        "记账",
        "Service Provider",
        "查询、记录收支、分类修正与家庭基金",
        "已绑定的账本服务",
        "",
    ),
}
READ = {
    "github": {"issue_read"},
    "kb": {
        "kb.search",
        "kb.read_page",
        "kb.read_source",
        "kb.list_sources",
        "kb.read_draft",
        "kb.operation_status",
    },
    "finance": {"finance.query_expenses"},
    "wardrobe": {
        "wardrobe." + n
        for n in [
            "get_season",
            "search_garments",
            "get_garment_preview",
            "search_history",
            "get_feedback",
            "list_garments",
            "get_garment",
            "get_product_evidence",
            "get_change",
            "get_recommendation",
            "list_history",
            "list_annotation_review",
            "get_product_draft",
        ]
    },
}
WRITE = {
    "github": set(),
    "kb": {"kb." + n for n in ["capture", "propose_update", "publish", "discard"]},
    "finance": {
        "finance." + n
        for n in [
            "log_expense",
            "log_income",
            "update_expense_category",
            "update_family_fund",
        ]
    },
    "wardrobe": {
        "wardrobe." + n
        for n in [
            "set_season",
            "prepare_asset_upload",
            "add_garment",
            "propose_change",
            "recommend_outfits",
            "add_feedback",
            "suggest_annotations",
            "lookup_product",
            "prepare_product_draft",
            "propose_product_publication",
        ]
    },
}


def obj(fields, required=()):
    return {
        "type": "object",
        "properties": fields,
        "required": list(required),
        "additionalProperties": False,
    }


ISSUE = obj({"issue_number": {"type": "integer", "minimum": 1}}, ["issue_number"])
GITHUB = "https://api.githubcopilot.com/mcp/x/issues/readonly"


@dataclass
class Endpoint:
    provider: str
    resource: str
    url: str
    schemas: dict = schema_field(default_factory=dict)
    fees: str = "按服务方说明核对"
    version: str = "1"
    enabled: bool = True
    # Reviewed extension manifests are read-only and return named scalar fields.
    listing: dict | None = None
    outputs: dict = schema_field(default_factory=dict)
    # A delegated endpoint is an independent personal MCP, never its internal backend.
    delegation: dict | None = None
    data_adapter: bool = False
    copy_policy: str = "reference_only"

    def __post_init__(self):
        trusted_url(self.url, allow_loopback_http=True)
        require(
            self.copy_policy == "reference_only"
            or (
                self.copy_policy == "daily_project_copy_v1"
                and self.provider == "kb"
                and "kb.read_page" in self.schemas
                and (self.delegation or self.data_adapter)
                and "offset" in self.schemas["kb.read_page"].get("properties", {})
                and not self.listing
            ),
            "invalid_copy_policy",
            400,
        )
        if self.data_adapter:
            require(
                not self.delegation
                and self.provider in {"kb", "finance"}
                and re.fullmatch(r"http://127\.0\.0\.1:[0-9]+/call", self.url),
                "invalid_provider_adapter",
                400,
            )
        if self.delegation is not None:
            require(
                self.provider in PERSONAL
                and set(self.delegation) == {"issuer", "client_id", "subject"},
                "invalid_delegation",
                400,
            )
            trusted_url(self.delegation["issuer"])
            clean(self.delegation["subject"], 500)
            clean(self.delegation["client_id"], 500)
            require(
                self.url.endswith(f"/{self.provider}/mcp/"), "invalid_delegation", 400
            )
        if self.provider not in CATALOG:
            require(
                re.fullmatch(r"ext\.[a-z][a-z0-9_-]{0,47}", self.provider)
                and isinstance(self.listing, dict)
                and self.schemas
                and self.schemas.keys() == self.outputs.keys(),
                "unreviewed_extension",
                400,
            )
            for label in ["title", "author", "description", "destination", "docs"]:
                clean(self.listing.get(label), 400)
            trusted_url(self.listing["docs"])
            for action, schema in self.schemas.items():
                fields = self.outputs[action]
                require(
                    re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_.-]{0,63}", action)
                    and isinstance(fields, list)
                    and fields
                    and all(
                        isinstance(k, str)
                        and k
                        and k.casefold()
                        not in {
                            "token",
                            "authorization",
                            "credential",
                            "idempotency_key",
                            "_meta",
                            "secret",
                            "headers",
                        }
                        for k in fields
                    )
                    and schema.get("type") == "object"
                    and schema.get("additionalProperties") is False
                    and all(
                        p.get("type") in ("string", "boolean", "integer", "number")
                        for p in schema.get("properties", {}).values()
                    ),
                    "invalid_extension_contract",
                    400,
                )
        require(self.provider != "github" or self.url == GITHUB, "wrong_endpoint", 400)
        clean(self.resource, 240)
        require(
            self.schemas
            and (
                self.provider not in CATALOG
                or self.schemas.keys() <= READ[self.provider] | WRITE[self.provider]
            ),
            "unreviewed_action",
            400,
        )
        for schema in self.schemas.values():
            require('"$ref"' not in encode(schema), "external_schema_reference", 400)
            jsonschema.Draft202012Validator.check_schema(schema)

    @property
    def details(self):
        if self.provider in CATALOG:
            return CATALOG[self.provider]
        return tuple(
            self.listing[k]
            for k in ("title", "author", "description", "destination", "docs")
        )

    def is_read(self, action):
        return action in READ.get(self.provider, self.schemas)

    @property
    def fingerprint(self):
        return digest(
            encode(
                [
                    self.provider,
                    self.url,
                    self.resource,
                    self.version,
                    self.schemas,
                    self.fees,
                    self.outputs,
                    self.listing,
                    *([self.delegation] if self.delegation else []),
                    *(["signed-data-v1"] if self.data_adapter else []),
                    *(
                        [["copy_policy", self.copy_policy]]
                        if self.copy_policy != "reference_only"
                        else []
                    ),
                ]
            )
        )


def endpoint_for(endpoints, provider, resource):
    if provider == "github":
        require(
            re.fullmatch(r"[a-zA-Z0-9-]+/[a-zA-Z0-9_.-]+", resource)
            and resource.split("/")[1] not in (".", ".."),
            "invalid_repository",
            400,
        )
        return Endpoint(
            "github",
            resource,
            GITHUB,
            {"issue_read": ISSUE},
            "只读，遵循 GitHub 账户方案",
        )
    endpoint = endpoints.get((provider, resource))
    require(endpoint and endpoint.enabled, "service_unavailable", 409)
    return endpoint


def connect(
    hub,
    endpoints,
    owner,
    provider,
    label,
    resource,
    actions,
    credential,
    *,
    audience="hub",
    web_token=None,
):
    endpoint = endpoint_for(endpoints, provider, resource)
    require(
        actions and set(actions) <= endpoint.schemas.keys(), "unavailable_action", 400
    )
    require(
        not credential.startswith("pop_") and not any(c.isspace() for c in credential),
        "invalid_credential",
        400,
    )
    require(
        audience == "hub"
        or (audience == provider and provider in {"kb", "finance", "wardrobe"}),
        "invalid_audience",
        400,
    )
    sid = uid()
    protected = hub.seal(owner, sid, clean(credential, 8192))
    with hub.db(True) as db:
        if web_token is not None:
            from .accounts import session

            require(session(db, web_token)["owner"] == owner)
        db.execute(
            "INSERT INTO services VALUES(?,?,?,?,?,?,?,?,?,?,?,NULL)",
            (
                sid,
                owner,
                provider,
                clean(label),
                resource,
                encode(sorted(set(actions))),
                protected,
                "active",
                now(),
                endpoint.fingerprint,
                audience,
            ),
        )
        if web_token is not None and audience == "hub":
            from . import account_policy

            if account_policy.settings(db, owner):
                account_policy.put(db, owner, "service", sid, set(actions))
    return sid


def service_status(hub, owner, sid, state):
    require(state in ("disabled", "removed", "active"), "invalid_status", 400)
    with hub.db(True) as db:
        change_status(db, owner, sid, state)


def change_status(db, owner, sid, state):
    require(state in ("disabled", "removed", "active"))
    require(
        db.execute(
            """UPDATE services SET status=?,credential=CASE WHEN ?='removed' THEN NULL ELSE credential END
                             WHERE owner=? AND id=? AND (status IN ('active','disabled') OR (status='needs_reauth' AND ?='removed'))""",
            (state, state, owner, sid, state),
        ).rowcount
    )
    if db.execute(
        "SELECT 1 FROM services WHERE id=? AND provider='custom'", (sid,)
    ).fetchone():
        db.execute("UPDATE remotes SET version=version+1 WHERE service=?", (sid,))
    if state != "active":
        db.execute(
            "UPDATE requests SET state='cancelled',payload=NULL WHERE service=? AND state='pending'",
            (sid,),
        )
    if state == "removed":
        db.execute("DELETE FROM wiki_refs WHERE service=?", (sid,))
        db.execute("DELETE FROM grants WHERE kind='service' AND target=?", (sid,))


def operation_id(host, sid, action, ep=None):
    if ep and ep.provider == "custom":
        action = [action, ep.checks[action]["id"]]
    return digest(encode([host.id, sid, action]))[:32]


def permitted(db, host, endpoints):
    from .accounts import restrictions

    active(db, host)
    tools = restrictions(db, host)
    for s in db.execute(
        "SELECT * FROM services WHERE owner=? AND status='active'", (host.owner,)
    ):
        if host.audience != s["audience"]:
            continue
        grants = permissions(db, host, "service", s["id"])
        if not grants:
            continue
        try:
            if s["provider"] == "custom":
                from .remote_mcp import Endpoint as Custom

                ep = Custom(db, s)
            else:
                ep = endpoint_for(endpoints, s["provider"], s["resource"])
        except Fault:
            continue
        if s["contract"] != ep.fingerprint:
            continue
        for a in sorted(set(json.loads(s["actions"])) & grants & ep.schemas.keys()):
            if tools is not None:
                if ep.is_read(a):
                    if not {"search_services", "execute_read_tool"} <= tools:
                        continue
                elif (
                    "service_task" not in tools
                    and not {"search_services", "request_service_write"} <= tools
                ):
                    continue
            if (
                host.scopes is not None
                and host.audience != "hub"
                and action_scope(a) not in host.scopes
            ):
                continue
            if (
                ep.delegation
                and not ep.is_read(a)
                and host.scopes is not None
                and "service.request" not in host.scopes
            ):
                continue
            yield s, ep, a


def action_scope(action):
    return {
        "kb.search": "kb.wiki.read",
        "kb.read_page": "kb.wiki.read",
        "finance.query_expenses": "finance.expense.read",
        "wardrobe.search_garments": "wardrobe.catalog.read",
        "wardrobe.get_garment_preview": "wardrobe.media.read",
    }.get(action, action)


def search(hub, host, endpoints, query="", selection=None, *, entry=None):
    with hub.db() as db:
        from .daily_project import lookup_capability
        from .review_access import write_rights

        can_request, _ = write_rights(db, host)
        found = []
        for s, ep, a in permitted(db, host, endpoints):
            if not can_request and not ep.is_read(a):
                continue
            if selection and selection != s["id"]:
                continue
            keywords = " ".join(
                [s["label"], ep.provider, ep.resource, a, *ep.details[:3]]
            ).casefold()
            if query and not any(word in keywords for word in query.casefold().split()):
                continue
            found.append(
                {
                    "selection": s["id"],
                    "account": s["label"],
                    "provider": ep.provider,
                    "resource": ep.resource,
                    "action": a,
                    "action_id": operation_id(host, s["id"], a, ep),
                    "input": ep.schemas[a],
                    "effect": "read" if ep.is_read(a) else "owner_confirmation",
                    "fees": ep.fees,
                    "last_read": s["verified"],
                    **(
                        {
                            "external_description": ep.descriptions[a],
                            "alias": ep.details[0],
                            "identity_verified": False,
                        }
                        if ep.provider == "custom"
                        else {}
                    ),
                }
            )
        capability = lookup_capability(db, hub, host, entry)
        if len({r["selection"] for r in found}) > 1:
            return {
                **capability,
                "status": "choose_account",
                "options": list(
                    {
                        r["selection"]: {
                            k: r[k]
                            for k in ("selection", "account", "provider", "resource")
                        }
                        for r in found
                    }.values()
                ),
            }
        if not found:
            return {
                **capability,
                "status": "no_match",
                "operations": [],
                "hint": "当前端没有匹配的可用操作。请在控制台核对服务账号与客户端授权。",
            }
        return {**capability, "status": "available", "operations": found}


def resolve(db, host, endpoints, identifier, params, write=False):
    for s, ep, a in permitted(db, host, endpoints):
        if operation_id(host, s["id"], a, ep) != identifier:
            continue
        require(ep.is_read(a) != write)
        if write:
            from .review_access import write_rights

            require(write_rights(db, host)[0])
        require(
            isinstance(params, dict)
            and not params.keys()
            & {
                "owner",
                "owner_id",
                "user_id",
                "client_id",
                "headers",
                "endpoint",
                "token",
                "authorization",
                "credential",
                "idempotency_key",
                "_meta",
                "ledger_id",
                "repository",
                "repo",
            },
            "invalid_arguments",
            400,
        )
        require(
            jsonschema.Draft202012Validator(ep.schemas[a]).is_valid(params),
            "invalid_arguments",
            400,
        )
        return s, ep, a
    raise Fault("operation_unavailable")


def github_fields(resource, number, data):
    url = data.get("html_url", data.get("url", ""))
    path = f"/{resource}/issues/{number}"
    require(
        isinstance(url, str)
        and url.casefold()
        in (
            "https://github.com" + path.casefold(),
            "https://api.github.com/repos" + path.casefold(),
        )
        and data.get("number") == number
        and isinstance(data.get("title"), str)
        and data.get("state") in ("open", "closed")
        and "pull_request" not in data,
        "unexpected_result",
        502,
    )
    return {
        "number": number,
        "title": data["title"],
        "state": data["state"],
        "url": "https://github.com" + path,
    }


async def remote(
    ep, secret, action, params, *, task_id=None, upload=None, review_origin=None
):
    # A new client keeps account credentials and server session identifiers separate.
    async with httpx.AsyncClient(
        headers={
            "Authorization": "Bearer " + secret,
            **({"Idempotency-Key": task_id} if task_id else {}),
        },
        timeout=28,
        follow_redirects=False,
        trust_env=False,
    ) as client:
        if ep.data_adapter:
            reply = await client.post(
                ep.url, json={"action": action, "arguments": params}
            )
            if task_id and reply.status_code == 400:
                # These are the adapter's two explicit pre-dispatch rejections.
                denied = reply.json()
                if denied in (
                    {"error": "invalid_action_or_input"},
                    {"error": "check_task_identity"},
                ):
                    return {"status": "failed", **denied}
            reply.raise_for_status()
            return reply.json()
        if (
            not ep.delegation
            and ep.provider == "wardrobe"
            and action == "wardrobe.get_garment_preview"
            and params["preview_ref"].startswith("asset:")
        ):
            asset = UUID(params["preview_ref"][6:])
            response = await client.get(urljoin(ep.url, f"/v1/assets/{asset}/preview"))
            response.raise_for_status()
            return {
                "data": base64.b64encode(response.content).decode(),
                "mimeType": response.headers.get("content-type"),
            }
        async with (
            streamable_http_client(ep.url, http_client=client) as (rx, tx, _),
            ClientSession(rx, tx) as session,
        ):
            await session.initialize()
            if review_origin is None:
                result = await session.call_tool(action, params)
            else:
                result = await session.call_tool(
                    action, params, meta={"openalong/origin": review_origin}
                )
        if upload is not None and not result.isError:
            # Never let a tool result choose where the file or credential is sent.
            ticket = result.structuredContent["data"]
            path = f"/v1/asset-uploads/{UUID(ticket['upload_id'])}/content"
            require(ticket["upload_url"] == path, "unexpected_result", 502)
            reply = await client.put(
                urljoin(ep.url, path),
                content=upload,
                headers={"X-Wardrobe-Upload-Token": ticket["upload_token"]},
            )
            reply.raise_for_status()
            return reply.json()
    if result.isError:
        if ep.delegation and action in {"prepare_kb_review", "submit_kb_review"}:
            raise Fault("review_rejected", 409)
        raise Fault("provider_rejected", 502)
    if ep.delegation and action == "wardrobe.get_garment_preview":
        images = [item for item in result.content if item.type == "image"]
        require(len(images) == 1, "unexpected_result", 502)
        return {"mimeType": images[0].mimeType, "data": images[0].data}
    if result.structuredContent is not None:
        if (
            ep.delegation
            and action == "prepare_kb_review"
            and result.meta
            and "proof" in result.meta
        ):
            return {**result.structuredContent, "proof": result.meta["proof"]}
        return result.structuredContent
    if (
        action == "wardrobe.get_garment_preview"
        and len(result.content) == 1
        and result.content[0].type == "image"
    ):
        return {"mimeType": result.content[0].mimeType, "data": result.content[0].data}
    require(
        len(result.content) == 1 and result.content[0].type == "text",
        "unexpected_result",
        502,
    )
    return json.loads(result.content[0].text)


def failure_status(exc):
    if isinstance(exc, BaseExceptionGroup):
        return failure_status(exc.exceptions[0])
    if isinstance(exc, httpx.HTTPStatusError):
        if exc.response.status_code == 403:
            return "provider_forbidden"
        if exc.response.status_code == 401:
            from .renewal import rejected_before_execution

            if rejected_before_execution(exc.response):
                return "access_expired"
            return "service_reauthorization_required"
    return "provider_unavailable"


async def invoke(
    hub,
    s,
    ep,
    action,
    params,
    client,
    *,
    task_id=None,
    upload=None,
    recheck=None,
    review_origin=None,
):
    relay = hub.relay if ep.delegation else None
    secret = None if relay else hub.open_secret(s["owner"], s["id"], s["credential"])
    args = dict(params)
    if ep.provider == "github":
        owner, repo = ep.resource.split("/")
        args.update(owner=owner, repo=repo, method="get")
    try:
        async with asyncio.timeout(30):
            if ep.delegation and task_id:
                args = {"arguments": args, "idempotency_key": task_id}
            elif (
                task_id
                and ep.provider == "wardrobe"
                and action != "wardrobe.lookup_product"
            ):
                if action == "wardrobe.propose_product_publication":
                    args["key"] = task_id
                else:
                    args = {"payload": args, "key": task_id}
            for attempt in range(2):
                if relay:
                    secret = await asyncio.to_thread(
                        relay.access, s, ep, secret, recheck
                    )
                    if recheck:
                        recheck()
                try:
                    data = await client(
                        ep,
                        secret,
                        action,
                        args,
                        **({"task_id": task_id} if task_id else {}),
                        **({"upload": upload} if upload is not None else {}),
                        **(
                            {"review_origin": review_origin}
                            if review_origin is not None
                            else {}
                        ),
                    )
                    break
                except (httpx.HTTPStatusError, ExceptionGroup) as exc:
                    if not (
                        relay
                        and not attempt
                        and not task_id
                        and ep.is_read(action)
                        and failure_status(exc) == "access_expired"
                    ):
                        raise
        require(
            isinstance(data, dict) and secret not in encode(data),
            "unexpected_result",
            502,
        )
        if ep.delegation and action not in {
            "service_task",
            "prepare_kb_review",
            "submit_kb_review",
        }:
            if task_id:
                require(
                    isinstance(data.get("task"), str)
                    and data.get("status") == "pending",
                    "unexpected_result",
                    502,
                )
                return {"task": data["task"], "status": "pending"}
            if action != "wardrobe.get_garment_preview":
                require(
                    data.get("action") == action
                    and data.get("provider") == ep.provider
                    and data.get("resource") == ep.resource
                    and isinstance(data.get("result"), dict),
                    "unexpected_result",
                    502,
                )
                return data["result"]
        if ep.provider == "github":
            return github_fields(ep.resource, args["issue_number"], data)
        if ep.provider not in CATALOG:
            fields = ep.outputs[action]
            require(
                all(
                    k in data and type(data[k]) in (str, int, bool, float)
                    for k in fields
                ),
                "unexpected_result",
                502,
            )
            return {k: data[k] for k in fields}
        if ep.provider == "wardrobe" and action == "wardrobe.get_garment_preview":
            raw = base64.b64decode(data["data"], validate=True)
            require(
                data["mimeType"] == "image/jpeg"
                and raw.startswith(b"\xff\xd8")
                and 0 < len(raw) <= 153600,
                "unexpected_result",
                502,
            )
            with Image.open(io.BytesIO(raw), formats=["JPEG"]) as image:
                require(max(image.size) <= 768, "unexpected_result", 502)
                image.load()
            return {"mimeType": "image/jpeg", "data": data["data"]}
        return data
    except Fault:
        raise
    except (
        ExceptionGroup,
        httpx.HTTPError,
        TimeoutError,
        OSError,
        ValueError,
        KeyError,
        TypeError,
        Image.DecompressionBombError,
    ) as exc:
        code = failure_status(exc)
        if code == "service_reauthorization_required" and not relay:
            with hub.db(True) as db:
                db.execute(
                    "UPDATE services SET status='needs_reauth' WHERE id=? AND status='active'",
                    (s["id"],),
                )
        raise Fault(code, 403 if code == "provider_forbidden" else 502) from None


def scoped_output(hub, host, sid, data):
    return _filter_result(hub, host.owner, host.id, sid, data)


def _filter_result(hub, owner, binding, sid, data):
    if isinstance(data, list):
        return [_filter_result(hub, owner, binding, sid, item) for item in data]
    if not isinstance(data, dict):
        return data
    result = {}
    for key, value in data.items():
        if key.casefold() in {
            "token",
            "access_token",
            "refresh_token",
            "authorization",
            "credential",
            "headers",
            "api_key",
            "secret",
            "upload_token",
            "_meta",
        }:
            continue
        if key == "image_references" and isinstance(value, list):
            value = [
                {"preview_ref": "asset:" + item["asset_id"]}
                if isinstance(item.get("asset_id"), str)
                else {"preview_ref": item["preview_ref"]}
                for item in value
                if isinstance(item, dict)
                and (
                    isinstance(item.get("asset_id"), str)
                    or isinstance(item.get("preview_ref"), str)
                )
            ]
        field = "cursor" if key == "next_cursor" else key
        if field in ("page_ref", "cursor", "preview_ref") and isinstance(value, str):
            packed = hub.seal(owner, encode([binding, sid, field]), value)
            result[key] = base64.urlsafe_b64encode(packed).decode()
        else:
            result[key] = _filter_result(hub, owner, binding, sid, value)
    return result


def scoped_input(hub, host, sid, arguments):
    params = dict(arguments)
    for field in ("cursor", "page_ref", "preview_ref"):
        if field not in params:
            continue
        try:
            packed = base64.b64decode(params[field], altchars=b"-_", validate=True)
            params[field] = hub.open_secret(
                host.owner, encode([host.id, sid, field]), packed
            )
        except (ValueError, TypeError, Fault):
            raise Fault("invalid_reference") from None
    return params


def read_success(result):
    return (
        bool(result)
        and isinstance(result.get("status"), (type(None), str))
        and not result.get("error")
        and result.get("ok") is not False
        and result.get("success") is not False
        and result.get("status")
        in {
            None,
            "ok",
            "success",
            "succeeded",
            "matched",
            "ready",
            "available",
            "empty",
            "no_match",
            "found",
            "completed",
            "done",
        }
    )


async def read(
    hub,
    host,
    endpoints,
    identifier,
    arguments,
    client=remote,
    *,
    archive_mode=None,
    entry=None,
):
    from . import daily_archive, daily_resolution

    if archive_mode is not None:
        require(archive_mode == "verify_full")
        return await daily_archive.verify(
            hub, host, endpoints, identifier, arguments, client, entry
        )
    with hub.db() as db:
        s, ep, action = resolve(db, host, endpoints, identifier, arguments)
    if ep.provider == "custom":
        return await asyncio.to_thread(
            hub.remote.read, host, identifier, arguments, s["id"], action
        )
    args = scoped_input(hub, host, s["id"], arguments)
    locator = None
    if ep.data_adapter and action == "kb.read_page" and "source_ref" in args:
        locator = args.pop("source_ref")
        ref = encode([s["id"], locator])
        with hub.db() as db:
            row = db.execute(
                "SELECT handle FROM wiki_refs WHERE ref=?", (digest(ref),)
            ).fetchone()
        require(row, "source_unavailable", 404)
        args["page_ref"] = hub.open_secret(host.owner, ref, row["handle"])

    def recheck():
        with hub.db() as db:
            resolve(db, host, endpoints, identifier, arguments)

    result = await invoke(hub, s, ep, action, args, client, recheck=recheck)
    if locator is not None:
        require(
            all(result.get(k) == locator[k] for k in ("commit", "path")),
            "source_unavailable",
            502,
        )
    with hub.db(True) as db:
        resolve(db, host, endpoints, identifier, arguments)
        if ep.data_adapter and action == "kb.search":
            for hit in result.get("hits", []):
                locator = {
                    "repository_id": ep.resource,
                    "path": hit["path"],
                    "commit": hit["commit"],
                }
                ref = encode([s["id"], locator])
                db.execute(
                    "INSERT OR REPLACE INTO wiki_refs VALUES(?,?,?)",
                    (digest(ref), s["id"], hub.seal(host.owner, ref, hit["page_ref"])),
                )
                hit["source_ref"] = locator
        if read_success(result):
            db.execute("UPDATE services SET verified=? WHERE id=?", (now(), s["id"]))
    return {
        "provider": ep.provider,
        "account": s["label"],
        "resource": ep.resource,
        "action": action,
        "result": scoped_output(hub, host, s["id"], result),
        **(
            {"evidence": daily_resolution.archive(action, arguments, result)}
            if action in ("kb.search", "kb.read_page")
            else {}
        ),
    }


def request_write(
    hub, host, endpoints, identifier, arguments, idempotency_key, *, review_origin=None
):
    idem = clean(idempotency_key)
    with hub.db(True) as db:
        s, ep, action = resolve(db, host, endpoints, identifier, arguments, True)
        body = encode(arguments)
        fingerprint = digest(encode([action, arguments]))
        old = db.execute(
            "SELECT * FROM requests WHERE host=? AND service=? AND idem=?",
            (host.id, s["id"], idem),
        ).fetchone()
        if old:
            require(old["fingerprint"] == fingerprint, "idempotency_conflict", 409)
            if review_origin is not None:
                from .review import accept_origin

                accept_origin(
                    db, host, s, ep, action, old["id"], review_origin, existing=True
                )
            return {"task": old["id"], "status": old["state"]}
        rid = uid()
        db.execute(
            "INSERT INTO requests VALUES(?,?,?,?,?,?,?,?,?,?,NULL)",
            (
                rid,
                host.owner,
                host.id,
                s["id"],
                action,
                idem,
                fingerprint,
                hub.seal(host.owner, rid, body),
                "pending",
                now(),
            ),
        )
        if review_origin is not None:
            from .review import accept_origin

            accept_origin(db, host, s, ep, action, rid, review_origin)
        return {
            "task": rid,
            "status": "pending",
            "fees": ep.fees,
            "account": s["label"],
            "resource": ep.resource,
        }


def task(hub, host, task_id, endpoints=None):
    with hub.db() as db:
        active(db, host)
        from .review_access import write_rights

        require(write_rights(db, host)[1])
        row = db.execute(
            "SELECT * FROM requests WHERE id=? AND host=? AND owner=?",
            (task_id, host.id, host.owner),
        ).fetchone()
        require(
            row and row["action"] in permissions(db, host, "service", row["service"])
        )
        require(
            any(
                s["id"] == row["service"] and action == row["action"]
                for s, _, action in permitted(db, host, endpoints or {})
            )
        )
        result = {"task": task_id, "status": row["state"]}
        if row["receipt"]:
            result["receipt"] = json.loads(
                hub.open_secret(host.owner, task_id, row["receipt"])
            )
        return result


async def submit(
    hub,
    host,
    endpoints,
    client,
    action_id,
    arguments,
    idempotency_key,
    *,
    review_origin=None,
):
    from . import progress, review_access

    result = request_write(
        hub,
        host,
        endpoints,
        action_id,
        arguments,
        idempotency_key,
        review_origin=review_origin,
    )
    with hub.db() as db:
        can_read = review_access.write_rights(db, host)[1]
    if can_read and result["status"] != "pending":
        return await check_task(hub, host, result["task"], endpoints, client)
    return progress.describe(hub, host, endpoints, result, can_read=can_read)


async def check_task(hub, host, task_id, endpoints, client=remote):
    from .progress import describe

    result = task(hub, host, task_id, endpoints)
    if result["status"] != "sent_for_review":
        return describe(hub, host, endpoints, result)
    with hub.db() as db:
        row = db.execute(
            "SELECT service,action FROM requests WHERE id=? AND host=?",
            (task_id, host.id),
        ).fetchone()
        matched = next(
            (
                (s, ep)
                for s, ep, a in permitted(db, host, endpoints)
                if s["id"] == row["service"] and a == row["action"] and ep.delegation
            ),
            None,
        )
        require(matched)
    service, ep = matched
    try:
        progress = await _query_receipt(
            hub,
            service,
            ep,
            result["receipt"]["task"],
            client,
            lambda: task(hub, host, task_id, endpoints),
        )
        result["receipt"] = scoped_output(hub, host, service["id"], progress)
    except Fault as exc:
        task(hub, host, task_id, endpoints)
        result.pop("receipt")
        result["lookup_error"] = exc.code
    return describe(hub, host, endpoints, result)


async def owner_receipt(hub, owner, token, task_id, endpoints, client=remote):
    """An owner's web session can check an already sent task, never resubmit it."""
    from .accounts import session

    def current():
        with hub.db() as db:
            require(session(db, token)["owner"] == owner)
            row = db.execute(
                """SELECT s.*, q.action, q.receipt FROM requests q
                   JOIN services s ON s.id=q.service AND s.owner=q.owner
                   WHERE q.owner=? AND q.id=? AND q.state='sent_for_review'
                     AND s.status='active' AND s.audience='hub'""",
                (owner, task_id),
            ).fetchone()
            require(row and row["receipt"])
            ep = endpoint_for(endpoints, row["provider"], row["resource"])
            require(
                ep.delegation
                and ep.fingerprint == row["contract"]
                and row["action"] in ep.schemas
                and row["action"] in json.loads(row["actions"])
            )
            return row, ep

    service, ep = current()
    receipt = json.loads(hub.open_secret(owner, task_id, service["receipt"]))
    progress = await _query_receipt(hub, service, ep, receipt["task"], client, current)
    return {
        "task": task_id,
        "status": "sent_for_review",
        "receipt": _filter_result(hub, owner, task_id, service["id"], progress),
    }


async def _query_receipt(hub, service, ep, remote_id, client, recheck):
    progress = await invoke(
        hub,
        service,
        ep,
        "service_task",
        {"task": remote_id},
        client,
        recheck=recheck,
    )
    require(
        progress.get("task") == remote_id
        and progress.get("status")
        in {"pending", "in_progress", "unknown", "cancelled", "provider_receipt"},
        "unexpected_result",
        502,
    )
    # Never resubmit a write while looking up the original receipt.
    recheck()
    return progress


def remember_draft(db, task, params):
    if (
        isinstance(params, dict)
        and type(params.get("expected_revision")) is int
        and 0 <= params["expected_revision"] < 2**63
    ):
        draft = params.get("draft_id")
        db.execute(
            "INSERT OR IGNORE INTO review_drafts VALUES(?,?,?)",
            (
                task,
                digest(draft) if isinstance(draft, str) else None,
                params["expected_revision"],
            ),
        )


async def decide(
    hub,
    owner,
    endpoints,
    task_id,
    approve,
    client=remote,
    *,
    upload=None,
    web_token=None,
    review=None,
):
    if approve and hub.continuous:
        await asyncio.to_thread(hub.continuous.check_pending, owner, task_id)
    with hub.db(True) as db:
        if web_token is not None:
            from .accounts import session

            require(session(db, web_token)["owner"] == owner)
        row = db.execute(
            "SELECT * FROM requests WHERE id=? AND owner=? AND state='pending'",
            (task_id, owner),
        ).fetchone()
        require(row, "no_pending_task", 409)
        if review:
            review.consume(db, row)
        else:
            db.execute("DELETE FROM review_prompts WHERE task=?", (task_id,))
        db.execute(
            "INSERT INTO review_decisions VALUES(?,?,?,?)",
            (
                task_id,
                "approve" if approve else "reject",
                review.channel if review else "owner",
                now(),
            ),
        )
        if not approve:
            db.execute(
                "UPDATE requests SET state='cancelled',payload=NULL WHERE id=?",
                (task_id,),
            )
            return "cancelled"
        host = hub.requesting_host(db, row["host"], owner)
        params = json.loads(hub.open_secret(owner, task_id, row["payload"]))
        if row["action"] == "kb.propose_update":
            remember_draft(db, task_id, params)
        s, ep, a = resolve(
            db,
            host,
            endpoints,
            operation_id(host, row["service"], row["action"]),
            params,
            True,
        )
        if a == "wardrobe.prepare_asset_upload" and not ep.delegation:
            require(
                upload
                and len(upload) <= 20 * 1024 * 1024
                and len(upload) == params.get("size")
                and hashlib.sha256(upload).hexdigest() == params.get("sha256"),
                "select_matching_image",
                400,
            )
        else:
            require(upload is None, "unexpected_file", 400)
        db.execute("UPDATE requests SET state='in_progress' WHERE id=?", (task_id,))

    # Never auto-retry a write when the result is ambiguous. Keep the original operation ID.
    def recheck():
        with hub.db() as db:
            resolve(db, host, endpoints, operation_id(host, s["id"], a), params, True)
            if review:
                review.recheck(db)

    try:
        if review:
            recheck()
        data = await invoke(
            hub,
            s,
            ep,
            a,
            scoped_input(hub, host, row["service"], params),
            client,
            task_id=task_id,
            recheck=recheck,
            upload=upload,
            review_origin=review.origin if review and ep.delegation else None,
        )
        state = "sent_for_review" if ep.delegation else "provider_receipt"
        result = hub.seal(
            owner, task_id, encode(scoped_output(hub, host, row["service"], data))
        )
    except Fault as exc:
        state = "unknown"
        result = hub.seal(owner, task_id, encode({"error": exc.code}))
    with hub.db(True) as db:
        db.execute(
            "UPDATE requests SET state=?,payload=NULL,receipt=? WHERE id=?",
            (state, result, task_id),
        )
    return state
