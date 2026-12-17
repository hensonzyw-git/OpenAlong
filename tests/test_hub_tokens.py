"""Synthetic JWTs and mocked HTTP dependencies exercise the Provider boundary."""

import json
import unittest

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

from personal_open_platform.hub.mcp import (
    AuthorizationError,
    protected_resource_metadata,
)
from personal_open_platform.hub.tokens import TokenVerifier, authenticate

NOW = 1_800_000_000
ISSUER = "https://issuer.example.invalid/oidc"
JWKS = ISSUER + "/jwks"
RESOURCE = "https://provider.example.invalid/sample/mcp/"
METADATA = (
    "https://provider.example.invalid/.well-known/oauth-protected-resource/sample/mcp/"
)


class Rejections(unittest.TestCase):
    def rejected(self, status, operation, *args, **kwargs):
        with self.assertRaises(AuthorizationError) as context:
            operation(*args, **kwargs)
        self.assertEqual(context.exception.status, status)
        return context.exception


class TokenTests(Rejections):
    @classmethod
    def setUpClass(cls):
        cls.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(cls.key.public_key()))
        cls.keys = {"keys": [jwk | {"kid": "key-1", "alg": "RS256", "use": "sig"}]}

    def setUp(self):
        self.claims = {
            "iss": ISSUER,
            "aud": RESOURCE,
            "sub": "owner",
            "client_id": "client",
            "scope": "sample.read",
            "iat": NOW - 1,
            "exp": NOW + 300,
        }
        self.headers = {"kid": "key-1", "typ": "at+jwt"}
        self.verifier = self.make_verifier(self.get_keys)

    def get_keys(self, request):
        self.assertEqual(request.method, "GET")
        self.assertEqual(str(request.url), JWKS)
        return httpx.Response(200, json=self.keys)

    def make_verifier(self, handler, **settings):
        return TokenVerifier(
            **({"issuer": ISSUER, "jwks_url": JWKS, "audience": RESOURCE} | settings),
            clock=lambda: NOW,
            transport=httpx.MockTransport(handler),
        )

    def sign(self, updates=None, *, drop=None, key=None, headers=None):
        payload = self.claims | (updates or {})
        if drop is not None:
            del payload[drop]
        return jwt.encode(
            payload, key or self.key, algorithm="RS256", headers=headers or self.headers
        )

    def assert_invalid(self, token):
        error = self.rejected(401, authenticate, token, self.verifier, METADATA)
        self.assertEqual(
            error.headers["WWW-Authenticate"],
            f'Bearer resource_metadata="{METADATA}", error="invalid_token"',
        )

    def test_wrong_audience_and_missing_or_extra_terminal_slash(self):
        for audience in (
            "https://provider.example.invalid/other/mcp/",
            RESOURCE.rstrip("/"),
            RESOURCE + "/",
            [RESOURCE, RESOURCE],
            [RESOURCE, "urn:wrong"],
        ):
            with self.subTest(audience=audience):
                self.assert_invalid(self.sign({"aud": audience}))
        claims = authenticate(self.sign({"aud": [RESOURCE]}), self.verifier, METADATA)
        self.assertEqual(claims.audience, RESOURCE)

    def test_wrong_signature_type_issuer_or_missing_required_claim(self):
        self.assert_invalid(self.sign(key=self.other))
        self.assert_invalid(self.sign(headers=self.headers | {"typ": "JWT"}))
        self.assert_invalid(
            self.sign(headers=self.headers | {"jku": "https://other.invalid/jwks"})
        )
        self.assert_invalid(self.sign(headers=self.headers | {"kid": "unknown"}))
        self.assert_invalid(self.sign({"iss": ISSUER + "/"}))
        for field in self.claims:
            with self.subTest(field=field):
                self.assert_invalid(self.sign(drop=field))

    def test_expiry_and_clock_skew_boundaries(self):
        self.assert_invalid(self.sign({"iat": NOW - 100, "exp": NOW - 30}))
        self.assert_invalid(self.sign({"iat": NOW + 31}))
        self.assert_invalid(self.sign({"nbf": NOW + 31}))
        self.assert_invalid(self.sign({"nbf": None}))
        self.assert_invalid(self.sign({"iat": True}))
        self.assert_invalid(self.sign({"exp": str(NOW + 60)}))
        for claims in (
            {"iat": NOW - 100, "exp": NOW - 29},
            {"iat": NOW + 30, "nbf": NOW + 30},
        ):
            with self.subTest(claims=claims):
                self.assertEqual(self.verifier.verify(self.sign(claims)).sub, "owner")
        for skew in (29, 61):
            with self.subTest(skew=skew), self.assertRaises(ValueError):
                self.make_verifier(self.get_keys, skew_seconds=skew)

    def test_jwks_only_uses_pinned_https_and_refuses_redirects(self):
        visited = []

        def redirect(request):
            visited.append(str(request.url))
            return httpx.Response(
                302, headers={"Location": "https://untrusted.invalid/keys"}
            )

        with self.assertRaises(ValueError):
            self.make_verifier(redirect, jwks_url="http://issuer.example.invalid/jwks")
        verifier = self.make_verifier(redirect)
        self.rejected(503, authenticate, self.sign(), verifier, METADATA)
        self.assertEqual(visited, [JWKS])

    def test_missing_token_challenge_and_resource_metadata(self):
        error = self.rejected(401, authenticate, None, self.verifier, METADATA)
        self.assertEqual(
            error.headers["WWW-Authenticate"], f'Bearer resource_metadata="{METADATA}"'
        )
        metadata = protected_resource_metadata(RESOURCE, ISSUER, ("sample.read",))
        self.assertEqual(metadata["resource"], RESOURCE)
        self.assertEqual(metadata["authorization_servers"], [ISSUER])
        self.assertEqual(metadata["scopes_supported"], ["sample.read"])

    def test_cache_only_reuses_validated_keys_for_thirty_seconds(self):
        seen = []

        def keys(request):
            seen.append(True)
            return self.get_keys(request)

        verifier = self.make_verifier(keys)
        verifier.verify(self.sign())
        self.rejected(
            401, authenticate, self.sign({"aud": "elsewhere"}), verifier, METADATA
        )
        self.rejected(401, authenticate, self.sign(key=self.other), verifier, METADATA)
        self.assertEqual(len(seen), 1)
        verifier.clock = lambda: NOW + 31
        verifier.verify(self.sign())
        self.assertEqual(len(seen), 2)

    def test_resource_scope_and_client_rebinding(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from unittest.mock import patch

        from fastapi.testclient import TestClient

        from personal_open_platform.hub import entry, memory
        from personal_open_platform.hub.store import Fault, Hub

        origin = "https://platform.example.invalid"
        url = origin + "/mcp/"

        def verifier(**config):
            return TokenVerifier(
                **config,
                clock=lambda: NOW,
                transport=httpx.MockTransport(self.get_keys),
            )

        with (
            TemporaryDirectory() as tmp,
            patch.object(entry, "TokenVerifier", verifier),
        ):
            hub = Hub(Path(tmp))
            identity = (ISSUER, "owner", "client")
            first, _ = hub.connect("owner", "chat", oauth=identity)
            memory.manage(
                hub,
                "owner",
                operation="save",
                collection="个人",
                topic="书会",
                value="先读摘要",
            )
            hub.grant("owner", first, "collection", "个人", ["read"])
            with TestClient(
                entry.create_entry(
                    hub, origin=origin, issuer=ISSUER, jwks=JWKS, daily=True
                ),
                base_url=origin,
            ) as daily:
                from test_hub import auth, rpc

                def token(scope):
                    return self.sign({"aud": url, "scope": scope})

                read_token = token("platform.use")
                write_token = token("platform.use memory.write")
                args = {"topic": "旅行", "value": "留出半天休息"}
                self.assertIn("error", rpc(daily, write_token, "save_memory", args))
                hub.grant(
                    "owner", first, "collection", "个人", ["read", "update", "auto"]
                )
                self.assertEqual(
                    daily.post(
                        "/tools/save_memory", json=args, headers=auth(read_token)
                    ).status_code,
                    403,
                )
                self.assertEqual(
                    rpc(daily, read_token, "save_memory", args)["error"], "read_only"
                )
                self.assertEqual(
                    rpc(daily, write_token, "save_memory", args)["status"], "saved"
                )
                hub.grant("owner", first, "collection", "个人", ["read"])
                self.assertIn("error", rpc(daily, write_token, "save_memory", args))
            with TestClient(
                entry.create_entry(hub, origin=origin, issuer=ISSUER, jwks=JWKS),
                base_url=origin,
            ) as c:

                def read(**updates):
                    claims = {"aud": url, "scope": "platform.use", **updates}
                    return c.post(
                        "/tools/recall_memory",
                        json={"query": "书会"},
                        headers={"Authorization": "Bearer " + self.sign(claims)},
                    )

                self.assertIn(
                    "resource_metadata", c.post("/mcp/").headers["www-authenticate"]
                )
                self.assertEqual(
                    c.get("/.well-known/oauth-protected-resource/mcp/").json()[
                        "resource"
                    ],
                    url,
                )
                self.assertEqual(read().json()["matches"][0]["value"], "先读摘要")
                self.assertEqual(read(aud=origin + "/kb/mcp/").status_code, 401)
                self.assertEqual(read(scope="project.read").status_code, 403)
                self.assertEqual(read(sub="different").status_code, 401)
                self.assertEqual(read(client_id="different").status_code, 401)
                hub.revoke("owner", first)
                self.assertEqual(read().status_code, 403)
                with self.assertRaises(Fault):
                    hub.connect("owner", "rebound", oauth=identity)
                hub.connect("owner", "new chat", oauth=(ISSUER, "owner", "new-client"))
                self.assertEqual(read(client_id="new-client").json()["matches"], [])
                self.assertEqual(read().status_code, 403)
