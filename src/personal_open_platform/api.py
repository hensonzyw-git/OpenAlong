"""Local platform control plane, deliberately outside provider execution authority."""

import hashlib
import hmac
import json
import secrets
import sqlite3
import time
from collections.abc import Callable
from contextlib import closing, contextmanager
from typing import Annotated
from uuid import uuid4

from fastapi import FastAPI, Path, Request
from fastapi.exceptions import RequestValidationError
from fastapi.openapi.utils import get_openapi
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException

from .contracts import (
    AccessDecision,
    AccessRequestCreate,
    AppPut,
    CapabilityPut,
    DeveloperPut,
    KeyIssue,
    KeyRotate,
    ProviderPut,
    ServicePut,
)
from .database import Database
from .hub.release_info import PRODUCT_VERSION
from .settings import Settings

AUDIENCE = "personal-open-platform"
SCHEMA_VERSION = "personal-open-platform/1"
ResourceId = Annotated[str, Path(pattern=r"^[a-z0-9][a-z0-9._-]{0,127}$")]


class PlatformError(Exception):
    def __init__(self, code, message, status=400, *, headers=None):
        super().__init__(code)
        self.code, self.message, self.status = code, message, status
        self.headers = headers or {}


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def digest(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()


def token_hash(value):
    return hashlib.sha256(value.encode()).hexdigest()


def missing():
    raise PlatformError("NOT_FOUND", "Resource was not found", 404)


def require_row(connection, table, identifier):
    # The table argument is an internal constant, never user input.
    row = connection.execute(
        f"SELECT * FROM {table} WHERE id=?", (identifier,)
    ).fetchone()
    if row is None:
        missing()
    return row


def key_metadata(row, now):
    return {
        "id": row["id"],
        "app_id": row["app_id"],
        "audience": row["audience"],
        "scopes": json.loads(row["scopes"]),
        "created_at": row["created_at"],
        "expires_at": row["expires_at"],
        "revoked_at": row["revoked_at"],
        "replaced_by": row["replaced_by"],
        "status": (
            "revoked"
            if row["revoked_at"] is not None
            else "expired"
            if row["expires_at"] <= now
            else "active"
        ),
        "secret_retrievable": False,
        "business_access_enabled": False,
    }


def access_view(row):
    return {
        "id": row["id"],
        "app_id": row["app_id"],
        "service_id": row["service_id"],
        "capability_ids": json.loads(row["capability_ids"]),
        "capability_snapshot": json.loads(row["capability_snapshot"]),
        "state": row["state"],
        "status": row["state"],
        "entitlement_status": row["state"],
        "provider_binding_status": "not_connected",
        "business_access_enabled": False,
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def create_app(settings: Settings, *, now: Callable[[], float] = time.time):
    """Build an isolated local control plane with an explicit owner credential."""
    database = Database(settings.data_root)
    app = FastAPI(
        title="Personal Open Platform",
        version=PRODUCT_VERSION,
        description=(
            "Local developer control plane. Platform API keys only authorize "
            "this control plane. Approval creates an entitlement; no provider "
            "connection, Wardrobe permission, OAuth flow or business execution "
            "is enabled by this baseline."
        ),
    )
    app.state.settings = settings
    app.state.database = database

    def response(request, data, status=200):
        return JSONResponse(
            {"request_id": request.state.request_id, "data": data},
            status_code=status,
        )

    def audit(connection, request, outcome):
        route = request.scope.get("route")
        action = getattr(
            request.state, "audit_action", getattr(route, "name", "unmatched_request")
        )
        target = getattr(request.state, "target", getattr(route, "path", "unknown"))
        connection.execute(
            "INSERT INTO audit(request_id,occurred_at,actor,action,target,outcome) "
            "VALUES(?,?,?,?,?,?)",
            (
                request.state.request_id,
                int(now()),
                getattr(request.state, "actor", "anonymous"),
                action,
                target,
                outcome,
            ),
        )
        request.state.audit_written = True

    def bearer(request):
        values = request.headers.getlist("authorization")
        if len(values) != 1:
            raise PlatformError(
                "UNAUTHORIZED", "Valid Bearer authentication required", 401
            )
        value = values[0]
        if not value.startswith("Bearer ") or not 1 <= len(value[7:]) <= 512:
            raise PlatformError(
                "UNAUTHORIZED", "Valid Bearer authentication required", 401
            )
        return value[7:]

    def admin_auth(request):
        value = bearer(request)
        if not hmac.compare_digest(token_hash(value), token_hash(settings.admin_token)):
            raise PlatformError(
                "UNAUTHORIZED", "Valid owner authentication required", 401
            )
        request.state.actor = "owner"

    def active_app(connection, identifier):
        row = connection.execute(
            "SELECT a.*,d.status AS developer_status FROM apps a "
            "JOIN developers d ON d.id=a.developer_id WHERE a.id=?",
            (identifier,),
        ).fetchone()
        if row is None:
            missing()
        if row["status"] != "active" or row["developer_status"] != "active":
            raise PlatformError("APP_INACTIVE", "App and developer must be active", 409)
        return row

    def app_auth(connection, request, scope):
        value = bearer(request)
        row = connection.execute(
            "SELECT k.*,a.developer_id,a.status AS app_status,"
            "d.status AS developer_status FROM api_keys k "
            "JOIN apps a ON a.id=k.app_id "
            "JOIN developers d ON d.id=a.developer_id WHERE k.token_hash=?",
            (token_hash(value),),
        ).fetchone()
        timestamp = int(now())
        if (
            row is None
            or row["audience"] != AUDIENCE
            or row["revoked_at"] is not None
            or row["expires_at"] <= timestamp
            or row["app_status"] != "active"
            or row["developer_status"] != "active"
        ):
            raise PlatformError("UNAUTHORIZED", "Valid platform API key required", 401)
        request.state.actor = "app:" + row["app_id"]
        window = timestamp // 60
        count = connection.execute(
            "SELECT count FROM rate_windows WHERE app_id=? AND window=?",
            (row["app_id"], window),
        ).fetchone()
        if count is not None and count[0] >= settings.rate_limit_per_minute:
            raise PlatformError(
                "RATE_LIMITED",
                "App request rate limit exceeded",
                429,
                headers={"Retry-After": str(60 - timestamp % 60)},
            )
        connection.execute(
            "INSERT INTO rate_windows(app_id,window,count) VALUES(?,?,1) "
            "ON CONFLICT(app_id,window) DO UPDATE SET count=count+1",
            (row["app_id"], window),
        )
        connection.execute(
            "DELETE FROM rate_windows WHERE app_id=? AND window<?",
            (row["app_id"], window - 2),
        )
        if scope is not None and scope not in json.loads(row["scopes"]):
            raise PlatformError("SCOPE_DENIED", "Platform scope is required", 403)
        return row

    @contextmanager
    def operation(request, *, role="admin", scope=None, target=None):
        # No network or business-provider calls occur inside this transaction.
        connection = database.connect()
        savepoint = False
        try:
            connection.execute("BEGIN IMMEDIATE")
            actor = (
                admin_auth(request)
                if role == "admin"
                else app_auth(connection, request, scope)
            )
            if target is not None:
                request.state.target = target
            connection.execute("SAVEPOINT business")
            savepoint = True
            yield connection, actor
            connection.execute("RELEASE business")
            savepoint = False
            audit(connection, request, "succeeded")
            connection.commit()
        except Exception as error:
            if connection.in_transaction:
                if not isinstance(error, PlatformError):
                    # In particular, never retry a failed COMMIT with business
                    # changes still pending merely to append an audit event.
                    connection.rollback()
                    connection.execute("BEGIN IMMEDIATE")
                elif savepoint:
                    connection.execute("ROLLBACK TO business")
                    connection.execute("RELEASE business")
                audit(
                    connection,
                    request,
                    error.code
                    if isinstance(error, PlatformError)
                    else "INTERNAL_ERROR",
                )
                connection.commit()
            raise
        finally:
            connection.close()

    @app.middleware("http")
    async def request_envelope(request, call_next):
        request.state.request_id = str(uuid4())
        request.state.audit_written = False
        try:
            result = await call_next(request)
        except Exception:  # noqa: BLE001 -- HTTP boundary must not expose exception inputs.
            # Internal messages can contain SQL details or inputs; never expose them.
            result = JSONResponse(
                {
                    "request_id": request.state.request_id,
                    "error": {"code": "INTERNAL_ERROR", "message": "Request failed"},
                },
                status_code=500,
            )
        if request.url.path.startswith("/v1/") and not request.state.audit_written:
            try:
                with closing(database.connect()) as connection:
                    audit(connection, request, "http_" + str(result.status_code))
            except sqlite3.Error:
                result = JSONResponse(
                    {
                        "request_id": request.state.request_id,
                        "error": {
                            "code": "INTERNAL_ERROR",
                            "message": "Request failed",
                        },
                    },
                    status_code=500,
                )
        result.headers["X-Request-ID"] = request.state.request_id
        result.headers["Cache-Control"] = "no-store"
        return result

    @app.exception_handler(PlatformError)
    async def platform_error(request, error):
        return JSONResponse(
            {
                "request_id": request.state.request_id,
                "error": {"code": error.code, "message": error.message},
            },
            status_code=error.status,
            headers=error.headers,
        )

    @app.exception_handler(RequestValidationError)
    async def validation_error(request, error):
        return JSONResponse(
            {
                "request_id": request.state.request_id,
                "error": {"code": "INVALID_ARGUMENT", "message": "Invalid request"},
            },
            status_code=422,
        )

    @app.exception_handler(HTTPException)
    async def http_error(request, error):
        return JSONResponse(
            {
                "request_id": request.state.request_id,
                "error": {
                    "code": "NOT_FOUND" if error.status_code == 404 else "HTTP_ERROR",
                    "message": "Request cannot be served",
                },
            },
            status_code=error.status_code,
        )

    @app.get("/healthz")
    def healthz(request: Request):
        return response(request, {"status": "ok", "schema_version": SCHEMA_VERSION})

    @app.put("/v1/admin/developers/{identifier}")
    def put_developer(request: Request, identifier: ResourceId, payload: DeveloperPut):
        with operation(request, target="developer:" + identifier) as (connection, _):
            connection.execute(
                "INSERT INTO developers(id,name,status,updated_at) VALUES(?,?,?,?) "
                "ON CONFLICT(id) DO UPDATE SET name=excluded.name,"
                "status=excluded.status,updated_at=excluded.updated_at",
                (identifier, payload.name, payload.status, int(now())),
            )
            return response(
                request, dict(require_row(connection, "developers", identifier))
            )

    @app.get("/v1/admin/developers")
    def list_developers(request: Request):
        with operation(request) as (connection, _):
            return response(
                request,
                [
                    dict(row)
                    for row in connection.execute(
                        "SELECT * FROM developers ORDER BY id"
                    )
                ],
            )

    @app.put("/v1/admin/apps/{identifier}")
    def put_app(request: Request, identifier: ResourceId, payload: AppPut):
        with operation(request, target="app:" + identifier) as (connection, _):
            require_row(connection, "developers", payload.developer_id)
            existing = connection.execute(
                "SELECT * FROM apps WHERE id=?", (identifier,)
            ).fetchone()
            if (
                existing is not None
                and existing["developer_id"] != payload.developer_id
            ):
                raise PlatformError(
                    "OWNERSHIP_CONFLICT", "App developer cannot be reassigned", 409
                )
            connection.execute(
                "INSERT INTO apps(id,developer_id,name,status,updated_at) VALUES(?,?,?,?,?) "
                "ON CONFLICT(id) DO UPDATE SET name=excluded.name,"
                "status=excluded.status,updated_at=excluded.updated_at",
                (
                    identifier,
                    payload.developer_id,
                    payload.name,
                    payload.status,
                    int(now()),
                ),
            )
            return response(request, dict(require_row(connection, "apps", identifier)))

    @app.get("/v1/admin/apps")
    def list_apps(request: Request):
        with operation(request) as (connection, _):
            return response(
                request,
                [
                    dict(row)
                    for row in connection.execute("SELECT * FROM apps ORDER BY id")
                ],
            )

    @app.put("/v1/admin/providers/{identifier}")
    def put_provider(request: Request, identifier: ResourceId, payload: ProviderPut):
        with operation(request, target="provider:" + identifier) as (connection, _):
            connection.execute(
                "INSERT INTO providers(id,name,description,status,updated_at) VALUES(?,?,?,?,?) "
                "ON CONFLICT(id) DO UPDATE SET name=excluded.name,"
                "description=excluded.description,status=excluded.status,updated_at=excluded.updated_at",
                (
                    identifier,
                    payload.name,
                    payload.description,
                    payload.status,
                    int(now()),
                ),
            )
            return response(
                request, dict(require_row(connection, "providers", identifier))
            )

    @app.put("/v1/admin/services/{identifier}")
    def put_service(request: Request, identifier: ResourceId, payload: ServicePut):
        with operation(request, target="service:" + identifier) as (connection, _):
            provider = require_row(connection, "providers", payload.provider_id)
            if provider["status"] != "active" and payload.status == "active":
                raise PlatformError("PROVIDER_INACTIVE", "Provider must be active", 409)
            old = connection.execute(
                "SELECT * FROM services WHERE id=?", (identifier,)
            ).fetchone()
            if old is not None and old["provider_id"] != payload.provider_id:
                raise PlatformError(
                    "OWNERSHIP_CONFLICT", "Service provider cannot be reassigned", 409
                )
            connection.execute(
                "INSERT INTO services(id,provider_id,name,version,description,status,updated_at,documentation_url,api_base_url,protocol) "
                "VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET name=excluded.name,"
                "version=excluded.version,description=excluded.description,status=excluded.status,"
                "updated_at=excluded.updated_at,documentation_url=excluded.documentation_url,api_base_url=excluded.api_base_url,protocol=excluded.protocol",
                (
                    identifier,
                    payload.provider_id,
                    payload.name,
                    payload.version,
                    payload.description,
                    payload.status,
                    int(now()),
                    payload.documentation_url,
                    payload.api_base_url,
                    payload.protocol,
                ),
            )
            return response(
                request, dict(require_row(connection, "services", identifier))
            )

    @app.get("/v1/admin/providers")
    def list_providers(request: Request):
        with operation(request) as (connection, _):
            return response(
                request,
                [
                    dict(row)
                    for row in connection.execute("SELECT * FROM providers ORDER BY id")
                ],
            )

    @app.get("/v1/admin/services")
    def list_services(request: Request):
        with operation(request) as (connection, _):
            return response(
                request,
                [
                    dict(row)
                    for row in connection.execute("SELECT * FROM services ORDER BY id")
                ],
            )

    @app.put("/v1/admin/services/{service_id}/capabilities/{identifier}")
    def put_capability(
        request: Request,
        service_id: ResourceId,
        identifier: ResourceId,
        payload: CapabilityPut,
    ):
        with operation(
            request, target="capability:" + service_id + "/" + identifier
        ) as (connection, _):
            require_row(connection, "services", service_id)
            document = payload.model_dump()
            connection.execute(
                "INSERT INTO capabilities(service_id,id,document,status,exposure,updated_at) "
                "VALUES(?,?,?,?,?,?) ON CONFLICT(service_id,id) DO UPDATE SET "
                "document=excluded.document,status=excluded.status,exposure=excluded.exposure,"
                "updated_at=excluded.updated_at",
                (
                    service_id,
                    identifier,
                    canonical(document),
                    payload.status,
                    payload.exposure,
                    int(now()),
                ),
            )
            return response(
                request, {"id": identifier, "service_id": service_id, **document}
            )

    def issue_key(connection, app_id, scopes, expires_in_seconds):
        active_app(connection, app_id)
        secret = "pop_" + secrets.token_urlsafe(32)
        identifier = str(uuid4())
        timestamp = int(now())
        connection.execute(
            "INSERT INTO api_keys(id,app_id,token_hash,audience,scopes,created_at,expires_at) "
            "VALUES(?,?,?,?,?,?,?)",
            (
                identifier,
                app_id,
                token_hash(secret),
                AUDIENCE,
                canonical(scopes),
                timestamp,
                timestamp + expires_in_seconds,
            ),
        )
        return {
            **key_metadata(require_row(connection, "api_keys", identifier), timestamp),
            "token": secret,
            "secret_delivery": "returned_once; lost responses require metadata review and revocation or rotation",
        }

    @app.post("/v1/admin/apps/{app_id}/keys", status_code=201)
    def create_key(request: Request, app_id: ResourceId, payload: KeyIssue):
        with operation(request, target="app:" + app_id) as (connection, _):
            values = request.headers.getlist("idempotency-key")
            request_key = None
            request_hash = digest({"app_id": app_id, **payload.model_dump()})
            if values:
                if (
                    len(values) != 1
                    or not 1 <= len(values[0]) <= 128
                    or not values[0].isascii()
                    or any(ord(char) < 33 or ord(char) > 126 for char in values[0])
                ):
                    raise PlatformError(
                        "INVALID_ARGUMENT", "Invalid Idempotency-Key", 422
                    )
                request_key = values[0]
                previous = connection.execute(
                    "SELECT * FROM credential_issuances WHERE request_key=?",
                    (request_key,),
                ).fetchone()
                if previous is not None:
                    if previous["request_hash"] != request_hash:
                        raise PlatformError(
                            "IDEMPOTENCY_CONFLICT",
                            "Issuance key was used with different input",
                            409,
                        )
                    raise PlatformError(
                        "SECRET_ALREADY_ISSUED",
                        "Secret cannot be replayed; review app key metadata and revoke or rotate the issued key",
                        409,
                    )
            result = issue_key(
                connection, app_id, payload.scopes, payload.expires_in_seconds
            )
            if request_key is not None:
                connection.execute(
                    "INSERT INTO credential_issuances(request_key,request_hash,key_id) VALUES(?,?,?)",
                    (request_key, request_hash, result["id"]),
                )
            return response(
                request,
                result,
                201,
            )

    def list_key_data(connection, app_id):
        return [
            key_metadata(row, int(now()))
            for row in connection.execute(
                "SELECT * FROM api_keys WHERE app_id=? ORDER BY created_at,id",
                (app_id,),
            )
        ]

    @app.get("/v1/admin/apps/{app_id}/keys")
    def admin_keys(request: Request, app_id: ResourceId):
        with operation(request, target="app:" + app_id) as (connection, _):
            require_row(connection, "apps", app_id)
            return response(request, list_key_data(connection, app_id))

    def revoke_key(connection, identifier):
        row = require_row(connection, "api_keys", identifier)
        if row["revoked_at"] is None:
            connection.execute(
                "UPDATE api_keys SET revoked_at=? WHERE id=?", (int(now()), identifier)
            )
        return key_metadata(require_row(connection, "api_keys", identifier), int(now()))

    @app.post("/v1/admin/keys/{identifier}/revoke")
    def admin_revoke_key(request: Request, identifier: ResourceId):
        with operation(request, target="key:" + identifier) as (connection, _):
            return response(request, revoke_key(connection, identifier))

    @app.post("/v1/admin/keys/{identifier}/rotate", status_code=201)
    def rotate_key(request: Request, identifier: ResourceId, payload: KeyRotate):
        with operation(request, target="key:" + identifier) as (connection, _):
            old = require_row(connection, "api_keys", identifier)
            if old["revoked_at"] is not None or old["expires_at"] <= int(now()):
                raise PlatformError(
                    "KEY_INACTIVE", "Only an active key can be rotated", 409
                )
            result = issue_key(
                connection,
                old["app_id"],
                payload.scopes or json.loads(old["scopes"]),
                payload.expires_in_seconds,
            )
            connection.execute(
                "UPDATE api_keys SET revoked_at=?,replaced_by=? WHERE id=?",
                (int(now()), result["id"], identifier),
            )
            return response(request, result, 201)

    @app.get("/v1/self")
    def self_info(request: Request):
        with operation(request, role="app") as (connection, principal):
            return response(
                request,
                {
                    "app_id": principal["app_id"],
                    "app": dict(require_row(connection, "apps", principal["app_id"])),
                    "developer_id": principal["developer_id"],
                    "key": key_metadata(principal, int(now())),
                    "audience": AUDIENCE,
                    "provider_binding_status": "not_connected",
                    "business_access_enabled": False,
                },
            )

    @app.get("/v1/keys")
    def own_keys(request: Request):
        with operation(request, role="app") as (connection, principal):
            return response(request, list_key_data(connection, principal["app_id"]))

    @app.post("/v1/keys/{identifier}/revoke")
    def own_revoke_key(request: Request, identifier: ResourceId):
        with operation(request, role="app", target="key:" + identifier) as (
            connection,
            principal,
        ):
            row = require_row(connection, "api_keys", identifier)
            if row["app_id"] != principal["app_id"]:
                missing()
            if row["id"] != principal["id"]:
                raise PlatformError(
                    "SCOPE_DENIED", "App keys may revoke only their own credential", 403
                )
            return response(request, revoke_key(connection, identifier))

    @app.get("/v1/catalog")
    def catalog(request: Request):
        with operation(request, role="app", scope="platform.catalog.read") as (
            connection,
            _,
        ):
            services = []
            for row in connection.execute(
                "SELECT s.* FROM services s JOIN providers p ON p.id=s.provider_id "
                "WHERE s.status='active' AND p.status='active' ORDER BY s.id"
            ):
                capabilities = [
                    {"id": item["id"], **json.loads(item["document"])}
                    for item in connection.execute(
                        "SELECT * FROM capabilities WHERE service_id=? AND status='active' "
                        "AND exposure='developer' ORDER BY id",
                        (row["id"],),
                    )
                ]
                services.append(
                    {
                        **dict(row),
                        "capabilities": capabilities,
                        "provider_binding_status": "not_connected",
                        "business_access_enabled": False,
                    }
                )
            return response(
                request,
                {
                    "schema_version": SCHEMA_VERSION,
                    "services": services,
                    "provider_binding_status": "not_connected",
                    "business_access_enabled": False,
                },
            )

    def capability_snapshot(connection, service_id, identifiers):
        service = require_row(connection, "services", service_id)
        provider = require_row(connection, "providers", service["provider_id"])
        if service["status"] != "active" or provider["status"] != "active":
            raise PlatformError("SERVICE_UNAVAILABLE", "Service is not active", 409)
        capabilities = []
        for identifier in identifiers:
            row = connection.execute(
                "SELECT * FROM capabilities WHERE service_id=? AND id=?",
                (service_id, identifier),
            ).fetchone()
            if row is None or row["exposure"] != "developer":
                missing()
            if row["status"] != "active":
                raise PlatformError(
                    "CAPABILITY_UNAVAILABLE", "Capability is not active", 409
                )
            capabilities.append({"id": identifier, **json.loads(row["document"])})
        return {
            "service_id": service_id,
            "provider_id": service["provider_id"],
            "service_version": service["version"],
            "api_base_url": service["api_base_url"],
            "protocol": service["protocol"],
            "capabilities": capabilities,
        }

    def current_access_view(connection, row):
        result = access_view(row)
        issue = None
        current = None
        try:
            current = capability_snapshot(
                connection, row["service_id"], json.loads(row["capability_ids"])
            )
            if current != json.loads(row["capability_snapshot"]):
                issue = "CATALOG_CHANGED"
            active_app(connection, row["app_id"])
        except PlatformError as error:
            issue = error.code
        result["catalog_snapshot_current"] = current == json.loads(
            row["capability_snapshot"]
        )
        result["entitlement_valid"] = row["state"] == "approved" and issue is None
        result["entitlement_issue"] = issue
        if row["state"] == "approved" and issue is not None:
            # Approval is a historical decision about one immutable snapshot;
            # it never extends to a changed contract or inactive app/service.
            result["entitlement_status"] = "stale"
        return result

    @app.post("/v1/access-requests", status_code=201)
    def request_access(request: Request, payload: AccessRequestCreate):
        with operation(
            request,
            role="app",
            scope="platform.access.request",
            target="service:" + payload.service_id,
        ) as (connection, principal):
            values = request.headers.getlist("idempotency-key")
            if (
                len(values) != 1
                or not 1 <= len(values[0]) <= 128
                or not values[0].isascii()
                or any(ord(char) < 33 or ord(char) > 126 for char in values[0])
            ):
                raise PlatformError(
                    "IDEMPOTENCY_KEY_REQUIRED",
                    "One visible ASCII Idempotency-Key is required",
                    422,
                )
            request_key = values[0]
            request_hash = digest(payload.model_dump())
            previous = connection.execute(
                "SELECT * FROM request_idempotency WHERE app_id=? AND request_key=?",
                (principal["app_id"], request_key),
            ).fetchone()
            if previous is not None:
                if previous["request_hash"] != request_hash:
                    raise PlatformError(
                        "IDEMPOTENCY_CONFLICT",
                        "Idempotency key was used with different input",
                        409,
                    )
                return response(
                    request,
                    current_access_view(
                        connection,
                        require_row(
                            connection, "access_requests", previous["access_request_id"]
                        ),
                    ),
                )
            snapshot = capability_snapshot(
                connection, payload.service_id, payload.capability_ids
            )
            identifier = str(uuid4())
            timestamp = int(now())
            connection.execute(
                "INSERT INTO access_requests(id,app_id,service_id,capability_ids,capability_snapshot,state,created_at,updated_at) VALUES(?,?,?,?,?,'pending',?,?)",
                (
                    identifier,
                    principal["app_id"],
                    payload.service_id,
                    canonical(payload.capability_ids),
                    canonical(snapshot),
                    timestamp,
                    timestamp,
                ),
            )
            connection.execute(
                "INSERT INTO request_idempotency(app_id,request_key,request_hash,access_request_id) VALUES(?,?,?,?)",
                (principal["app_id"], request_key, request_hash, identifier),
            )
            return response(
                request,
                current_access_view(
                    connection, require_row(connection, "access_requests", identifier)
                ),
                201,
            )

    @app.get("/v1/access-requests")
    def own_access_requests(request: Request):
        with operation(request, role="app", scope="platform.access.request") as (
            connection,
            principal,
        ):
            return response(
                request,
                [
                    current_access_view(connection, row)
                    for row in connection.execute(
                        "SELECT * FROM access_requests WHERE app_id=? ORDER BY created_at,id",
                        (principal["app_id"],),
                    )
                ],
            )

    @app.get("/v1/access-requests/{identifier}")
    def get_access_request(request: Request, identifier: ResourceId):
        with operation(
            request,
            role="app",
            scope="platform.access.request",
            target="access_request:" + identifier,
        ) as (connection, principal):
            row = require_row(connection, "access_requests", identifier)
            if row["app_id"] != principal["app_id"]:
                missing()
            return response(request, current_access_view(connection, row))

    @app.get("/v1/admin/access-requests")
    def admin_access_requests(request: Request):
        with operation(request) as (connection, _):
            return response(
                request,
                [
                    current_access_view(connection, row)
                    for row in connection.execute(
                        "SELECT * FROM access_requests ORDER BY created_at,id"
                    )
                ],
            )

    @app.post("/v1/admin/access-requests/{identifier}/decision")
    def decide_access(
        request: Request, identifier: ResourceId, payload: AccessDecision
    ):
        with operation(request, target="access_request:" + identifier) as (
            connection,
            _,
        ):
            row = require_row(connection, "access_requests", identifier)
            request.state.audit_action = (
                f"entitlement.{payload.decision}.{row['state']}_to_{payload.decision}"
                + (".noop" if row["state"] == payload.decision else "")
            )
            allowed = {
                "pending": {"approved", "denied", "revoked"},
                "approved": {"revoked"},
                "denied": set(),
                "revoked": set(),
            }
            if (
                row["state"] != payload.decision
                and payload.decision not in allowed[row["state"]]
            ):
                raise PlatformError(
                    "INVALID_TRANSITION",
                    "Entitlement decision cannot be changed this way",
                    409,
                )
            if payload.decision == "approved":
                active_app(connection, row["app_id"])
                current = capability_snapshot(
                    connection, row["service_id"], json.loads(row["capability_ids"])
                )
                if current != json.loads(row["capability_snapshot"]):
                    raise PlatformError(
                        "CATALOG_CHANGED",
                        "Capability contract changed; submit a fresh request",
                        409,
                    )
            if row["state"] != payload.decision:
                connection.execute(
                    "UPDATE access_requests SET state=?,updated_at=? WHERE id=?",
                    (payload.decision, int(now()), identifier),
                )
            return response(
                request,
                current_access_view(
                    connection, require_row(connection, "access_requests", identifier)
                ),
            )

    @app.get("/v1/admin/audit")
    def list_audit(request: Request, after: int = 0, limit: int = 100):
        with operation(request) as (connection, _):
            if after < 0 or not 1 <= limit <= 500:
                raise PlatformError("INVALID_ARGUMENT", "Invalid audit pagination", 422)
            rows = [
                dict(row)
                for row in connection.execute(
                    "SELECT * FROM audit WHERE sequence>? ORDER BY sequence LIMIT ?",
                    (after, limit + 1),
                )
            ]
            has_more = len(rows) > limit
            rows = rows[:limit]
            return response(
                request,
                {
                    "items": rows,
                    "has_more": has_more,
                    "next_cursor": rows[-1]["sequence"] if has_more and rows else None,
                },
            )

    def control_plane_openapi():
        if app.openapi_schema is not None:
            return app.openapi_schema
        schema = get_openapi(
            title=app.title,
            version=app.version,
            description=app.description,
            routes=app.routes,
        )
        schema.setdefault("components", {})["securitySchemes"] = {
            "OwnerBearer": {
                "type": "http",
                "scheme": "bearer",
                "description": (
                    "Owner administrator secret configured by POP_ADMIN_TOKEN. "
                    "This is a local Bearer credential, not an OAuth flow. "
                    "It does not authorize provider business APIs."
                ),
            },
            "PlatformKey": {
                "type": "http",
                "scheme": "bearer",
                "description": (
                    "App API key issued by this platform, with fixed audience "
                    "personal-open-platform. Only platform.catalog.read and "
                    "platform.access.request scopes are supported; this key "
                    "does not authorize Wardrobe or other provider business APIs."
                ),
            },
        }
        for path, methods in schema["paths"].items():
            for method, document in methods.items():
                if method not in {
                    "get",
                    "put",
                    "post",
                    "delete",
                    "patch",
                    "head",
                    "options",
                    "trace",
                }:
                    continue
                if path.startswith("/v1/admin/"):
                    document["security"] = [{"OwnerBearer": []}]
                elif path.startswith("/v1/"):
                    document["security"] = [{"PlatformKey": []}]
                else:
                    document["security"] = []
                required_scope = (
                    "platform.catalog.read"
                    if path == "/v1/catalog"
                    else "platform.access.request"
                    if path.startswith("/v1/access-requests")
                    else None
                )
                if required_scope is not None:
                    document["x-required-platform-scopes"] = [required_scope]
                    document["description"] = (
                        document.get("description", "")
                        + f" Required platform scope: {required_scope}."
                    ).strip()
                required_idempotency = (
                    path == "/v1/access-requests" and method == "post"
                )
                optional_issuance = (
                    path == "/v1/admin/apps/{app_id}/keys" and method == "post"
                )
                if required_idempotency or optional_issuance:
                    document.setdefault("parameters", []).append(
                        {
                            "name": "Idempotency-Key",
                            "in": "header",
                            "required": required_idempotency,
                            "schema": {
                                "type": "string",
                                "minLength": 1,
                                "maxLength": 128,
                                "pattern": r"^[!-~]+$",
                            },
                            "description": (
                                "Stable key for one application access request. "
                                "Same input returns the original request identity; changed input returns 409."
                                if required_idempotency
                                else "Recommended stable credential issuance identity. "
                                "A committed issuance cannot replay its secret: repeat requests return "
                                "409 SECRET_ALREADY_ISSUED; recover using key metadata and revoke or rotate."
                            ),
                        }
                    )
        app.openapi_schema = schema
        return schema

    app.openapi = control_plane_openapi

    return app
