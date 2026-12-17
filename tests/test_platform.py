"""Contract tests for the local developer-platform boundary.

These use real SQLite persistence and HTTP ASGI requests. They do not call
Wardrobe, external Hosts, model providers or production systems.
"""

import json
import secrets
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from fastapi.testclient import TestClient

from personal_open_platform import Settings, create_app


class PlatformContractTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.clock = [1_800_000_000.0]
        self.secret = secrets.token_urlsafe(32)
        self.settings = Settings(data_root=self.root, admin_token=self.secret)
        self.http = TestClient(create_app(self.settings, now=lambda: self.clock[0]))
        self.addCleanup(self.http.close)
        self.admin = {"Authorization": f"Bearer {self.secret}"}
        self.seed()

    def data(self, response):
        self.assertTrue(200 <= response.status_code < 300, response.text)
        self.assertTrue(response.json().get("request_id"))
        return response.json()["data"]

    def put(self, path, payload):
        return self.data(self.http.put(path, json=payload, headers=self.admin))

    def seed(self):
        self.put(
            "/v1/admin/developers/dev-a",
            {"name": "Example developer", "status": "active"},
        )
        self.put(
            "/v1/admin/apps/app-a",
            {"name": "Example app", "developer_id": "dev-a", "status": "active"},
        )
        self.put(
            "/v1/admin/apps/app-b",
            {"name": "Other app", "developer_id": "dev-a", "status": "active"},
        )
        self.put(
            "/v1/admin/providers/wardrobe", {"name": "Wardrobe", "status": "active"}
        )
        self.put(
            "/v1/admin/services/wardrobe",
            {
                "name": "Complete wardrobe",
                "provider_id": "wardrobe",
                "version": "1",
                "status": "active",
            },
        )
        for identifier, exposure in (
            ("query", "developer"),
            ("operator-write", "operator"),
            ("human-confirm", "human"),
        ):
            self.put(
                f"/v1/admin/services/wardrobe/capabilities/{identifier}",
                {
                    "name": identifier,
                    "version": "1",
                    "provider_scopes": ["wardrobe.read"],
                    "effect": "read",
                    "confirmation": "none",
                    "recovery": "query_original",
                    "exposure": exposure,
                    "status": "active",
                },
            )

    def key(self, app="app-a", scopes=None, lifetime=3600):
        data = self.data(
            self.http.post(
                f"/v1/admin/apps/{app}/keys",
                json={
                    "scopes": scopes
                    if scopes is not None
                    else ["platform.catalog.read", "platform.access.request"],
                    "expires_in_seconds": lifetime,
                },
                headers=self.admin,
            )
        )
        return data, {"Authorization": f"Bearer {data['token']}"}

    def access(self, headers, key="original-intent", capabilities=None):
        return self.http.post(
            "/v1/access-requests",
            json={
                "service_id": "wardrobe",
                "capability_ids": capabilities or ["query"],
            },
            headers={**headers, "Idempotency-Key": key},
        )

    def test_registration_discovery_approval_keeps_business_unconnected(self):
        _, headers = self.key()
        identity = self.data(self.http.get("/v1/self", headers=headers))
        self.assertEqual(identity["app_id"], "app-a")
        self.assertEqual(identity["developer_id"], "dev-a")
        self.assertEqual(identity["audience"], "personal-open-platform")
        catalog = self.data(self.http.get("/v1/catalog", headers=headers))
        self.assertTrue(catalog["services"])
        request = self.data(self.access(headers))
        approved = self.data(
            self.http.post(
                f"/v1/admin/access-requests/{request['id']}/decision",
                json={"decision": "approved"},
                headers=self.admin,
            )
        )
        self.assertEqual(approved["status"], "approved")
        self.assertEqual(approved["provider_binding_status"], "not_connected")
        self.assertIs(approved["business_access_enabled"], False)
        reopened = self.data(
            self.http.get(f"/v1/access-requests/{request['id']}", headers=headers)
        )
        self.assertIs(reopened["business_access_enabled"], False)

    def test_untrusted_credentials_and_app_key_cannot_administer(self):
        for headers in ({}, {"Authorization": "Bearer wardrobe_fake_credential"}):
            response = self.http.get("/v1/catalog", headers=headers)
            self.assertEqual(response.status_code, 401)
            self.assertIn("code", response.json()["error"])
        _, app_headers = self.key()
        response = self.http.put(
            "/v1/admin/developers/unauthorized",
            json={"name": "No", "status": "active"},
            headers=app_headers,
        )
        self.assertIn(response.status_code, (401, 403))

    def test_scope_cannot_expand_to_provider_authority(self):
        response = self.http.post(
            "/v1/admin/apps/app-a/keys",
            json={"scopes": ["wardrobe.read"]},
            headers=self.admin,
        )
        self.assertIn(response.status_code, (400, 422))
        _, headers = self.key(scopes=["platform.catalog.read"])
        self.assertEqual(self.access(headers).status_code, 403)
        self.data(self.http.get("/v1/catalog", headers=headers))

    def test_human_and_operator_capabilities_not_exposed_or_approved_for_app(self):
        _, headers = self.key()
        catalog = self.data(self.http.get("/v1/catalog", headers=headers))
        for service in catalog["services"]:
            self.assertTrue(
                all(cap["exposure"] == "developer" for cap in service["capabilities"])
            )
        for cap in ("operator-write", "human-confirm"):
            self.assertIn(
                self.access(headers, key=cap, capabilities=[cap]).status_code,
                (400, 403, 404, 422),
            )

    def test_idempotency_persists_across_restart_and_rejects_changed_intent(self):
        _, headers = self.key()
        original = self.data(self.access(headers))
        restarted = TestClient(create_app(self.settings, now=lambda: self.clock[0]))
        self.addCleanup(restarted.close)
        same = self.data(
            restarted.post(
                "/v1/access-requests",
                json={"service_id": "wardrobe", "capability_ids": ["query"]},
                headers={**headers, "Idempotency-Key": "original-intent"},
            )
        )
        self.assertEqual(original["id"], same["id"])
        self.put(
            "/v1/admin/services/wardrobe/capabilities/other",
            {
                "name": "Other",
                "version": "1",
                "provider_scopes": ["wardrobe.read"],
                "effect": "read",
                "confirmation": "none",
                "recovery": "none",
                "exposure": "developer",
                "status": "active",
            },
        )
        self.assertEqual(self.access(headers, capabilities=["other"]).status_code, 409)
        listed = self.data(self.http.get("/v1/access-requests", headers=headers))
        self.assertEqual(
            len(listed if isinstance(listed, list) else listed["items"]), 1
        )

    def test_app_isolation_for_requests_and_key_revocation(self):
        key_a, headers_a = self.key()
        _, headers_b = self.key(app="app-b")
        request = self.data(self.access(headers_a))
        self.assertEqual(
            self.http.get(
                f"/v1/access-requests/{request['id']}", headers=headers_b
            ).status_code,
            404,
        )
        self.assertEqual(
            self.http.post(
                f"/v1/keys/{key_a['id']}/revoke", headers=headers_b
            ).status_code,
            404,
        )
        self.data(self.http.get("/v1/self", headers=headers_a))

    def test_read_only_key_cannot_revoke_another_key_for_same_application(self):
        _, reader = self.key(scopes=["platform.catalog.read"])
        writer_key, writer = self.key()
        response = self.http.post(f"/v1/keys/{writer_key['id']}/revoke", headers=reader)
        self.assertEqual(response.status_code, 403)
        self.data(self.http.get("/v1/self", headers=writer))

    def test_same_idempotency_key_is_isolated_between_apps(self):
        _, headers_a = self.key()
        _, headers_b = self.key(app="app-b")
        first = self.data(self.access(headers_a))
        second = self.data(self.access(headers_b))
        self.assertNotEqual(first["id"], second["id"])
        self.assertEqual(first["app_id"], "app-a")
        self.assertEqual(second["app_id"], "app-b")

    def test_approval_cannot_silently_accept_changed_capability_contract(self):
        _, headers = self.key()
        request = self.data(self.access(headers))
        self.put(
            "/v1/admin/services/wardrobe/capabilities/query",
            {
                "name": "Changed contract",
                "version": "2",
                "provider_scopes": ["wardrobe.create"],
                "effect": "write",
                "confirmation": "none",
                "recovery": "query_original",
                "exposure": "developer",
                "status": "active",
            },
        )
        response = self.http.post(
            f"/v1/admin/access-requests/{request['id']}/decision",
            json={"decision": "approved"},
            headers=self.admin,
        )
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.json()["error"]["code"], "CATALOG_CHANGED")

    def test_lost_key_issuance_response_does_not_mint_duplicate_secret(self):
        issue_headers = {**self.admin, "Idempotency-Key": "first-key-issuance"}
        payload = {"scopes": ["platform.catalog.read"], "expires_in_seconds": 3600}
        original = self.data(
            self.http.post(
                "/v1/admin/apps/app-a/keys", json=payload, headers=issue_headers
            )
        )
        repeated = self.http.post(
            "/v1/admin/apps/app-a/keys", json=payload, headers=issue_headers
        )
        self.assertEqual(repeated.status_code, 409)
        self.assertEqual(repeated.json()["error"]["code"], "SECRET_ALREADY_ISSUED")
        self.assertNotIn(original["token"], repeated.text)
        listed = self.data(
            self.http.get("/v1/admin/apps/app-a/keys", headers=self.admin)
        )
        items = listed if isinstance(listed, list) else listed["items"]
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["id"], original["id"])

    def test_rotation_atomically_invalidates_old_key_and_hides_secrets(self):
        old, headers = self.key()
        new = self.data(
            self.http.post(
                f"/v1/admin/keys/{old['id']}/rotate", json={}, headers=self.admin
            )
        )
        self.assertNotEqual(old["token"], new["token"])
        self.assertEqual(self.http.get("/v1/self", headers=headers).status_code, 401)
        new_headers = {"Authorization": f"Bearer {new['token']}"}
        metadata = self.data(self.http.get("/v1/keys", headers=new_headers))
        self.assertNotIn(old["token"], json.dumps(metadata))
        self.assertNotIn(new["token"], json.dumps(metadata))
        audit = self.data(self.http.get("/v1/admin/audit", headers=self.admin))
        for secret in (self.secret, old["token"], new["token"]):
            self.assertNotIn(secret, json.dumps(audit))
            for file in self.root.rglob("*"):
                if file.is_file():
                    self.assertNotIn(secret.encode(), file.read_bytes(), str(file))

    def test_expiry_and_explicit_revocation_take_effect_on_next_request(self):
        _, headers = self.key(lifetime=60)
        self.data(self.http.get("/v1/self", headers=headers))
        self.clock[0] += 61
        self.assertEqual(self.http.get("/v1/self", headers=headers).status_code, 401)
        key, active = self.key()
        self.data(self.http.post(f"/v1/keys/{key['id']}/revoke", headers=active))
        self.assertEqual(self.http.get("/v1/self", headers=active).status_code, 401)

    def test_application_and_developer_suspension_apply_to_all_keys(self):
        _, first = self.key()
        _, second = self.key()
        _, other_app = self.key(app="app-b")
        self.put(
            "/v1/admin/apps/app-a",
            {"name": "Example app", "developer_id": "dev-a", "status": "inactive"},
        )
        for headers in (first, second):
            self.assertEqual(
                self.http.get("/v1/self", headers=headers).status_code, 401
            )
        self.data(self.http.get("/v1/self", headers=other_app))
        self.put(
            "/v1/admin/developers/dev-a",
            {"name": "Example developer", "status": "inactive"},
        )
        self.assertEqual(self.http.get("/v1/self", headers=other_app).status_code, 401)

    def test_provider_pause_hides_catalog_without_claiming_business_revocation(self):
        _, headers = self.key()
        self.put(
            "/v1/admin/providers/wardrobe", {"name": "Wardrobe", "status": "inactive"}
        )
        catalog = self.data(self.http.get("/v1/catalog", headers=headers))
        self.assertEqual(catalog["services"], [])
        self.assertIn(self.access(headers).status_code, (400, 403, 404, 409, 422))

    def test_entitlement_can_be_revoked_and_does_not_enable_business(self):
        _, headers = self.key()
        request = self.data(self.access(headers))
        for decision in ("approved", "revoked"):
            result = self.data(
                self.http.post(
                    f"/v1/admin/access-requests/{request['id']}/decision",
                    json={"decision": decision},
                    headers=self.admin,
                )
            )
            self.assertEqual(result["status"], decision)
            self.assertFalse(result["business_access_enabled"])
        recovered = self.data(
            self.http.get(f"/v1/access-requests/{request['id']}", headers=headers)
        )
        self.assertEqual(recovered["status"], "revoked")

    def test_approval_and_revocation_audit_preserve_actual_decision(self):
        _, headers = self.key()
        request = self.data(self.access(headers))
        for decision in ("approved", "approved", "revoked"):
            self.data(
                self.http.post(
                    f"/v1/admin/access-requests/{request['id']}/decision",
                    json={"decision": decision},
                    headers=self.admin,
                )
            )
        audit = self.data(self.http.get("/v1/admin/audit", headers=self.admin))["items"]
        events = [
            event
            for event in audit
            if event["target"] == "access_request:" + request["id"]
        ]
        self.assertEqual(len(events), 3)
        actions = {event["action"] + ":" + event["outcome"] for event in events}
        self.assertEqual(len(actions), 3)
        self.assertIn("approved", json.dumps(events))
        self.assertIn("revoked", json.dumps(events))

    def test_unsupported_database_version_is_rejected_without_mutation(self):
        incompatible_root = self.root / "future-instance"
        incompatible_root.mkdir()
        path = incompatible_root / "platform.sqlite3"
        connection = sqlite3.connect(path)
        connection.executescript(
            "CREATE TABLE metadata(key TEXT PRIMARY KEY,value TEXT); INSERT INTO metadata VALUES('schema_version','2'); CREATE TABLE future_table(value TEXT);"
        )
        connection.close()
        path.chmod(0o640)
        original_bytes, original_mode = path.read_bytes(), path.stat().st_mode
        with self.assertRaises(ValueError):
            create_app(Settings(data_root=incompatible_root, admin_token=self.secret))
        self.assertEqual(path.read_bytes(), original_bytes)
        self.assertEqual(path.stat().st_mode, original_mode)

    def test_concurrent_keys_share_one_application_quota(self):
        limited = TestClient(
            create_app(
                Settings(
                    data_root=self.root,
                    admin_token=self.secret,
                    rate_limit_per_minute=7,
                ),
                now=lambda: self.clock[0],
            )
        )
        self.addCleanup(limited.close)
        _, first = self.key()
        _, second = self.key()
        with ThreadPoolExecutor(max_workers=10) as executor:
            responses = list(
                executor.map(
                    lambda index: (
                        limited.get(
                            "/v1/catalog", headers=first if index % 2 else second
                        ).status_code
                    ),
                    range(15),
                )
            )
        self.assertEqual(responses.count(200), 7)
        self.assertEqual(responses.count(429), 8)

    def test_rate_limit_is_per_application_and_survives_process_restart(self):
        limited_settings = Settings(
            data_root=self.root, admin_token=self.secret, rate_limit_per_minute=2
        )
        limited = TestClient(create_app(limited_settings, now=lambda: self.clock[0]))
        self.addCleanup(limited.close)
        _, first = self.key()
        _, same_app = self.key()
        _, other_app = self.key(app="app-b")
        self.data(limited.get("/v1/catalog", headers=first))
        self.data(limited.get("/v1/catalog", headers=same_app))
        restarted = TestClient(create_app(limited_settings, now=lambda: self.clock[0]))
        self.addCleanup(restarted.close)
        blocked = restarted.get("/v1/catalog", headers=first)
        self.assertEqual(blocked.status_code, 429)
        self.assertGreater(int(blocked.headers["Retry-After"]), 0)
        self.data(limited.get("/v1/catalog", headers=other_app))
        self.clock[0] += 61
        self.data(limited.get("/v1/catalog", headers=first))

    def test_openapi_and_health_are_available_without_private_information(self):
        self.assertEqual(self.http.get("/healthz").status_code, 200)
        response = self.http.get("/openapi.json")
        self.assertEqual(response.status_code, 200)
        self.assertIn("/v1/catalog", response.json()["paths"])
        self.assertNotIn(self.secret, response.text)
        self.assertNotIn(str(self.root), response.text)

    def test_openapi_declares_actual_authentication_and_idempotency_contract(self):
        specification = self.http.get("/openapi.json").json()
        schemes = specification["components"]["securitySchemes"]
        self.assertEqual(schemes["OwnerBearer"]["scheme"], "bearer")
        self.assertEqual(schemes["PlatformKey"]["scheme"], "bearer")
        self.assertEqual(
            specification["paths"]["/v1/catalog"]["get"]["security"],
            [{"PlatformKey": []}],
        )
        self.assertEqual(
            specification["paths"]["/v1/admin/apps"]["get"]["security"],
            [{"OwnerBearer": []}],
        )
        parameters = specification["paths"]["/v1/access-requests"]["post"]["parameters"]
        self.assertTrue(
            any(
                parameter["name"].lower() == "idempotency-key"
                and parameter["in"] == "header"
                and parameter["required"]
                for parameter in parameters
            )
        )

    def test_invalid_owner_credentials_are_rejected_at_startup(self):
        for value in ("x" * 31, "x" * 513, "密" * 32, "x" * 32 + "\x00"):
            with self.subTest(value_length=len(value)), self.assertRaises(ValueError):
                Settings(data_root=self.root, admin_token=value)

    def test_previously_approved_contract_becomes_stale_when_endpoint_changes(self):
        _, headers = self.key()
        request = self.data(self.access(headers))
        self.data(
            self.http.post(
                f"/v1/admin/access-requests/{request['id']}/decision",
                json={"decision": "approved"},
                headers=self.admin,
            )
        )
        self.put(
            "/v1/admin/services/wardrobe",
            {
                "name": "Complete wardrobe",
                "provider_id": "wardrobe",
                "version": "1",
                "status": "active",
                "api_base_url": "http://127.0.0.1:9900",
            },
        )
        view = self.data(
            self.http.get(f"/v1/access-requests/{request['id']}", headers=headers)
        )
        self.assertEqual(view["status"], "approved")
        self.assertEqual(view["entitlement_status"], "stale")
        self.assertFalse(view["entitlement_valid"])
        self.assertFalse(view["business_access_enabled"])


if __name__ == "__main__":
    unittest.main()
