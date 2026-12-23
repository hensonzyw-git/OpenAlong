"""Private, read-only Streamable HTTP MCP connections."""

import json
import re
import threading

import jsonschema

from . import accounts, outbound, service_auth
from .store import Fault, clean, digest, encode, now, require, uid

VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26")
JOIN = """SELECT s.*,r.url,r.method,r.catalog,r.checks,r.version,r.reason,r.alias
    FROM services s JOIN remotes r ON s.id=r.service """
DENY = {
    "$ref",
    "$dynamicRef",
    "$recursiveRef",
    "pattern",
    "patternProperties",
    "contentSchema",
    "not",
    "if",
    "then",
    "else",
    "oneOf",
    "anyOf",
    "allOf",
    "uniqueItems",
    "dependentSchemas",
}


def simple(value, depth=0):
    if depth > 10:
        return False
    if isinstance(value, dict):
        return not (value.keys() & DENY) and all(
            simple(v, depth + 1) for v in value.values()
        )
    return not isinstance(value, list) or all(simple(v, depth + 1) for v in value)


def risky_hints(source):
    return source.get("readOnlyHint", True) is not True or any(
        source.get(k)
        for k in (
            "destructiveHint",
            "sideEffects",
            "write",
            "paid",
            "chargeable",
            "cost",
            "fees",
            "requiresPayment",
            "billable",
        )
    )


# Treat identifiers as action tokens, not prose. Preserve camelCase boundaries.
ACTION = re.compile(
    r"\b(?:write|readwrite|modify|create|append|insert|update|delete|manage|admin|"
    r"publish|destroy|destructive|payment|purchase|charge|billing|send|post|remove|"
    r"edit|set|pay|paid|fee|transfer|fullaccess)\b|写入|付款|扣费|修改|删除|创建",
    re.IGNORECASE,
)


def risky_text(name, desc):
    words = re.sub(r"(?<=[a-z0-9])(?=[A-Z])|[_.-]", " ", name)
    if ACTION.search(words) or re.search(
        r"full access|read write", words, re.IGNORECASE
    ):
        return True
    # A description may mention timestamps, sets or a creator. Only block
    # explicit actions and costs here. Manual review is still required.
    desc = re.sub(
        r"(?<![不非])(?:不|不会|无需)(?:修改|扣费|写入|删除|创建|付款|收费|付费)|"
        r"(?:创建|修改)(?:日期|时间)|"
        r"\b(?:does not|will not|never) (?:modify|charge|write|delete|create)\b|"
        r"\b(?:no|without) (?:(?:modifying|writing|deleting) [a-z]+ or )?(?:extra |additional )?(?:charges?|fees?)\b|"
        r"\b(?:a set of|status updates|blog posts?)\b",
        " ",
        desc,
        flags=re.IGNORECASE,
    )
    return ACTION.search(desc) or re.search(
        r"\b(?:creates|updates|deletes|modifies|writes|sends|removes|edits|"
        r"charges|purchases|inserts|appends|publishes|transfers|"
        r"(?:is|are|be) (?:created|updated|deleted|modified|charged)|"
        r"(?:extra|additional) fees?)\b|收费|付费",
        desc,
        re.IGNORECASE,
    )


def inspect_tool(item):
    require(
        isinstance(item, dict)
        and isinstance(item.get("name"), str)
        and re.fullmatch(r"[\w.-]{1,128}", item["name"]),
        "invalid_tool",
        502,
    )
    schema = item.get("inputSchema")
    a = item.get("annotations", {})
    desc = item.get("description", "")
    require(
        isinstance(a, dict)
        and isinstance(desc, str)
        and len(desc) <= 8192
        and len(encode(item)) <= 32768,
        "invalid_tool",
        502,
    )
    reason = ""
    if (
        not isinstance(schema, dict)
        or schema.get("type") != "object"
        or not simple(schema)
    ):
        reason = "参数结构暂不支持"
    else:
        try:
            jsonschema.Draft202012Validator.check_schema(schema)
        except (jsonschema.SchemaError, TypeError, ValueError):
            reason = "参数结构无效"
    # Never merge competing declarations. A negative flag cannot erase a risk.
    if any(risky_hints(source) for source in (item, a)) or risky_text(
        item["name"], desc
    ):
        reason = "存在写入、副作用或费用风险"
    if item["name"].startswith("daily_project_"):
        reason = "平台保留工具名"
    required = item.get("requiredScopes", a.get("requiredScopes", []))
    other = a.get("requiredScopes", required)
    if not (
        isinstance(required, list)
        and isinstance(other, list)
        and all(map(service_auth.allowed_scope, required))
        and all(map(service_auth.allowed_scope, other))
        and set(required) == set(other)
    ):
        required = []
        reason = "工具依赖不可确认的权限"
    return {
        "required": sorted(set(required)),
        "schema": schema,
        "description": desc,
        "reason": reason,
        "hash": digest(encode(item)),
        "annotations": a,
    }


class Client:
    def __init__(self, wire, url, method, auth):
        self.wire, self.url, self.auth = wire, url, auth
        key = auth["access"]
        self.headers = {"Accept": "application/json, text/event-stream"}
        if method == "api_key":
            self.headers["X-API-Key"] = key
        else:
            self.headers["Authorization"] = "Bearer " + key
        self.index = 0

    def rpc(self, method, params):
        self.index += 1
        payload = {"jsonrpc": "2.0", "method": method, "params": params}
        if method != "notifications/initialized":
            payload["id"] = self.index
        status, h, reply = self.wire(
            "POST", self.url, headers=self.headers.copy(), data=payload
        )
        require(status != 401, "needs_reauth", 401)
        if status == 403:
            if method == "tools/call":
                raise Fault("missing_scope", 403)
            raise Fault("needs_reauth", 401)
        require(status in (200, 202, 204), "upstream_unavailable", 502)
        if "id" not in payload:
            return
        require(
            reply.get("jsonrpc") == "2.0"
            and reply.get("id") == self.index
            and isinstance(reply.get("result"), dict),
            "invalid_mcp_response",
            502,
        )
        result = reply["result"]
        for k in ("access", "refresh"):
            require(
                not self.auth.get(k) or self.auth[k] not in encode(result),
                "unsafe_response",
                502,
            )
        if method == "initialize" and "mcp-session-id" in h:
            self.headers["Mcp-Session-Id"] = service_auth.credential(
                h["mcp-session-id"]
            )
        return result

    def catalog(self):
        hello = self.rpc(
            "initialize",
            {
                "protocolVersion": VERSIONS[0],
                "capabilities": {},
                "clientInfo": {"name": "OpenAlong", "version": "1.0"},
            },
        )
        require(hello.get("protocolVersion") in VERSIONS, "protocol_unsupported", 400)
        self.headers["MCP-Protocol-Version"] = hello["protocolVersion"]
        self.rpc("notifications/initialized", {})
        items = {}
        params = {}
        for _ in range(8):
            page = self.rpc("tools/list", params)
            require(isinstance(page.get("tools"), list), "invalid_catalog", 502)
            for t in page["tools"]:
                tool = inspect_tool(t)
                if "scopes" in self.auth and not set(tool["required"]) <= set(
                    self.auth["scopes"]
                ):
                    tool["reason"] = "缺少服务方权限，请补授权"
                require(
                    t["name"] not in items and len(items) < 128, "invalid_catalog", 502
                )
                items[t["name"]] = tool
            cursor = page.get("nextCursor")
            if not cursor:
                require(len(encode(items)) <= outbound.LIMIT, "catalog_too_large", 502)
                return items
            params = {"cursor": clean(cursor, 2048)}
        raise Fault("catalog_too_large", 502)

    def call(self, name, arguments):
        result = self.rpc("tools/call", {"name": name, "arguments": arguments})
        require(not result.get("isError"), "query_failed", 502)
        data = result.get("structuredContent")
        if data is None:
            content = result.get("content")
            require(
                isinstance(content, list)
                and all(
                    isinstance(c, dict)
                    and c.get("type") == "text"
                    and isinstance(c.get("text"), str)
                    for c in content
                ),
                "unsupported_result",
                502,
            )
            data = [c["text"] for c in content]
        require(isinstance(data, (dict, list)), "unsupported_result", 502)
        return {"status": "ok" if data else "empty", "external_data": data}


class Endpoint:
    provider = "custom"
    fees = "用户核对无额外费用，平台未独立核验"
    delegation = False

    def __init__(self, db, service):
        row = get(db, service["owner"], service["id"])
        catalog = json.loads(row["catalog"])
        self.checks = {
            k: v
            for k, v in json.loads(row["checks"]).items()
            if not k.startswith("daily_project_")
        }
        self.schemas = {n: catalog[n]["schema"] for n in self.checks}
        self.descriptions = {n: catalog[n]["description"] for n in self.checks}
        self.resource = row["url"]
        self.details = (row["alias"],)
        self.fingerprint = service["contract"]

    def is_read(self, name):
        return True


def get(db, owner, sid, version=None):
    accounts.member(db, owner)
    r = db.execute(
        JOIN + " WHERE owner=? AND s.id=? AND s.status!='removed'", (owner, sid)
    ).fetchone()
    require(
        r and (version is None or r["version"] == version), "connection_changed", 409
    )
    return r


def update(db, r, catalog, checks, reason=""):
    sid = r["id"]
    db.execute(
        "UPDATE remotes SET checks=?,catalog=?,version=version+1,reason=? WHERE service=?",
        (encode(checks), encode(catalog), reason, sid),
    )
    db.execute(
        "UPDATE services SET actions=? WHERE id=?", (encode(sorted(checks)), sid)
    )
    from . import account_policy

    if account_policy.settings(db, r["owner"]):
        prior = account_policy.current(db, r["owner"], "service", sid)
        # Only an explicit review can add a tool. A refreshed catalog may narrow it.
        added = checks.keys() - json.loads(r["checks"]).keys()
        account_policy.put(
            db, r["owner"], "service", sid, (prior & checks.keys()) | added
        )
        return
    for grant in db.execute(
        "SELECT * FROM grants WHERE kind='service' AND target=?", (sid,)
    ).fetchall():
        remaining = set(json.loads(grant["rights"])) & checks.keys()
        db.execute(
            "UPDATE grants SET rights=? WHERE host=? AND kind='service' AND target=?",
            (encode(sorted(remaining)), grant["host"], sid),
        )


def review(db, owner, sid, version, name, answers):
    r = get(db, owner, sid, version)
    catalog = json.loads(r["catalog"])
    checks = json.loads(r["checks"])
    require(name in catalog, "unknown_tool", 400)
    if answers:
        require(
            r["status"] == "active"
            and not catalog[name]["reason"]
            and name not in checks
            and answers == {"read", "safe", "free", "range"},
            "incomplete_review",
            400,
        )
        checks[name] = {"id": uid(), "time": now(), "source": "user"}
    else:
        require(name in checks)
        del checks[name]
    update(db, r, catalog, checks)
    accounts.log(db, owner, "review_tool" if answers else "withdraw_tool", sid)


class Remote:
    def __init__(self, hub, wire=outbound.request):
        self.hub, self.wire = hub, wire
        self.locks = [threading.Lock() for _ in range(64)]

    def install(self, flow, auth, token):
        owner = flow["owner"]
        method, url = flow["method"], flow["url"]
        outbound.destination(url)
        require(
            method in ("oauth", "bearer", "api_key") and auth.get("url", url) == url
        )
        service_auth.credential(auth["access"])

        def verify(db):
            require(accounts.session(db, token)["owner"] == owner)
            if flow.get("old"):
                get(db, owner, flow["old"], flow["version"])

        with self.hub.db() as db:
            verify(db)
            service_auth.external(db, auth["access"])
        catalog = Client(self.wire, url, method, auth).catalog()
        sid = uid()
        sealed = self.hub.seal(owner, sid, encode(auth))
        with self.hub.db(True) as db:
            verify(db)
            if flow.get("old"):
                from .services import change_status

                change_status(db, owner, flow["old"], "removed")
            db.execute(
                "INSERT INTO services VALUES(?,?,'custom',?,?,'[]',?,'active',?,?,'hub',NULL)",
                (sid, owner, clean(flow["label"]), url, sealed, now(), uid()),
            )
            db.execute(
                "INSERT INTO remotes VALUES(?,?,?,?,'{}',1,'',?)",
                (sid, url, method, encode(catalog), clean(flow["alias"])),
            )
            accounts.log(db, owner, "connect", sid)
        return sid

    def sync(self, owner, sid, host=None, identifier=None, params=None, name=None):
        from .services import resolve

        with self.locks[int(digest(sid)[:8], 16) % len(self.locks)]:
            with self.hub.db() as db:
                r = get(db, owner, sid)
                generation = accounts.member(db, owner)["generation"]
                require(r["status"] == "active", "needs_reauth", 409)
                if host:
                    resolve(db, host, {}, identifier, params)
                auth = json.loads(self.hub.open_secret(owner, sid, r["credential"]))
            version = r["version"]

            def current(db):
                row = get(db, owner, sid, version)
                require(
                    row["status"] == "active"
                    and accounts.member(db, owner)["generation"] == generation,
                    "connection_changed",
                    409,
                )
                return row

            reduction = ""
            try:
                if auth.get("expires") and auth["expires"] <= now() + 10:
                    fresh = service_auth.exchange(self.wire, auth)
                    with self.hub.db(True) as db:
                        current(db)
                        service_auth.external(db, fresh["access"])
                        if fresh["scopes"] != auth["scopes"]:
                            catalog = json.loads(r["catalog"])
                            keep = {
                                n: c
                                for n, c in json.loads(r["checks"]).items()
                                if catalog[n]["required"]
                                and set(catalog[n]["required"]) <= set(fresh["scopes"])
                            }
                            reduction = (
                                "服务方已缩权。权限不明或超出范围的工具需重新核对。"
                            )
                            update(db, r, catalog, keep, reduction)
                            version += 1
                        db.execute(
                            "UPDATE services SET credential=? WHERE id=?",
                            (self.hub.seal(owner, sid, encode(fresh)), sid),
                        )
                    auth = fresh
                    with self.hub.db() as db:
                        r = current(db)
                client = Client(self.wire, r["url"], r["method"], auth)
                catalog = client.catalog()
                previous = json.loads(r["catalog"])
                if catalog != previous:
                    checks = {
                        n: c
                        for n, c in json.loads(r["checks"]).items()
                        if catalog.get(n) == previous[n]
                    }
                    with self.hub.db(True) as db:
                        update(
                            db,
                            current(db),
                            catalog,
                            checks,
                            reduction + "工具清单已变化，请重新核对变更项",
                        )
                    version += 1
                if not host:
                    return
                with self.hub.db() as db:
                    current(db)
                    resolve(db, host, {}, identifier, params)
                require(not name.startswith("daily_project_"))
                result = client.call(name, params)
                with self.hub.db(True) as db:
                    current(db)
                    resolve(db, host, {}, identifier, params)
                    db.execute(
                        "UPDATE services SET verified=? WHERE id=?", (now(), sid)
                    )
                return {
                    "provider": "custom",
                    "selection": sid,
                    "account": r["label"],
                    "alias": r["alias"],
                    "identity_verified": False,
                    "resource": r["url"],
                    "action": name,
                    "result": result,
                }
            except Fault as e:
                if e.code in ("needs_reauth", "scope_mismatch", "missing_scope"):
                    with self.hub.db(True) as db:
                        row = current(db)
                        if e.code == "missing_scope" and name:
                            checks = json.loads(row["checks"])
                            checks.pop(name, None)
                            update(
                                db,
                                row,
                                json.loads(row["catalog"]),
                                checks,
                                "服务方拒绝 " + name + "，请核对授权范围",
                            )
                        else:
                            db.execute(
                                "UPDATE services SET status='needs_reauth' WHERE id=?",
                                (sid,),
                            )
                            db.execute(
                                "UPDATE remotes SET reason='请重新授权',version=version+1 WHERE service=?",
                                (sid,),
                            )
                raise

    def read(self, host, identifier, params, sid, name):
        outcome = "ok"
        ref = uid()
        try:
            return {
                **self.sync(host.owner, sid, host, identifier, params, name),
                "call_ref": ref,
            }
        except Fault as exc:
            outcome = exc.code
            raise
        finally:
            with self.hub.db(True) as db:
                db.execute(
                    "INSERT INTO calls VALUES(?,?,?,?,?,?,?)",
                    (ref, host.owner, host.id, sid, name, outcome, now()),
                )
