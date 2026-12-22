"""Pinned Logto identity, independent of access tokens for any business API."""

import hmac
import json
from datetime import UTC, datetime
from urllib.parse import urlencode

import httpx
import jwt
import psycopg
from oauthlib.oauth2 import WebApplicationClient
from psycopg import sql

from .continuous import secret
from .mcp import trusted_url
from .store import Fault, now, require
from .tokens import InvalidToken, KeysUnavailable, TokenVerifier


def challenge(verifier):
    return WebApplicationClient("pkce").create_code_challenge(verifier, "S256")


class Logto:
    def __init__(self, issuer, jwks, client_id, origin, subject, transport=None):
        trusted_url(issuer)
        trusted_url(jwks)
        require(
            issuer.endswith("/oidc") and subject and client_id, "invalid_identity", 400
        )
        self.issuer, self.client, self.subject = issuer, client_id, subject
        self.callback = origin + "/oauth/oidc-callback"
        self.transport = transport
        self.keys = TokenVerifier(
            issuer=issuer, jwks_url=jwks, audience=origin, transport=transport
        )

    def start(self, state):
        verifier, nonce = secret(), secret()
        return self.issuer + "/auth?" + urlencode(
            {
                "client_id": self.client,
                "redirect_uri": self.callback,
                "response_type": "code",
                "scope": "openid",
                "state": state,
                "nonce": nonce,
                "prompt": "login",
                "code_challenge_method": "S256",
                "code_challenge": challenge(verifier),
            }
        ), (verifier, nonce)

    def verify(self, code, context, *, any_member=False):
        verifier, nonce = context
        try:
            with httpx.Client(
                transport=self.transport, trust_env=False, timeout=10
            ) as client:
                response = client.post(
                    self.issuer + "/token",
                    data={
                        "grant_type": "authorization_code",
                        "code": code,
                        "client_id": self.client,
                        "redirect_uri": self.callback,
                        "code_verifier": verifier,
                    },
                )
                response.raise_for_status()
                token = response.json()["id_token"]
            require(isinstance(token, str) and 0 < len(token) <= 8192)
            header = jwt.get_unverified_header(token)
            require(
                header.get("alg") in ("RS256", "ES384")
                and isinstance(header.get("kid"), str)
                and header["kid"]
                and not {"crit", "jku", "jwk", "x5u", "x5c", "b64"}.intersection(header)
            )
            key, algorithm = self.keys.signing_key(header["kid"], identity=True)
            require(header["alg"] == algorithm)
            data = jwt.decode(
                token,
                key,
                algorithms=[algorithm],
                issuer=self.issuer,
                audience=self.client,
                subject=None if any_member else self.subject,
                options={
                    "strict_aud": True,
                    "require": ["iss", "aud", "sub", "nonce", "exp", "iat"],
                },
            )
            require(
                data["nonce"] == nonce and data.get("azp", self.client) == self.client
            )
            return data["sub"]
        except (httpx.HTTPError, KeysUnavailable):
            raise Fault("temporarily_unavailable", 503) from None
        except (
            KeyError,
            TypeError,
            ValueError,
            jwt.PyJWTError,
            InvalidToken,
            RecursionError,
        ):
            raise Fault("identity_check_failed", 403) from None


class RoleView:
    """Operator-created role query, restricted to the configured tenant and resource."""

    def __init__(self, dsn, schema, multi=False):
        params = psycopg.conninfo.conninfo_to_dict(dsn)
        require(
            params.get("host", "").startswith("/")
            or params.get("sslmode") == "verify-full",
            "protected_database_required",
            400,
        )
        self.dsn = dsn
        source = sql.SQL(
            "{}.read_member(%s) WHERE resource=%s"
            if multi
            else "{}.account WHERE subject=%s AND resource=%s"
        ).format(sql.Identifier(schema))
        # Even a column grant can expose identity data outside the fixed view.
        # Guard the scalar lookup in the same snapshot. No match yields NULL,
        # multiple matches raise a cardinality error, and neither revokes a user.
        self.query = sql.SQL("""
            SELECT CASE WHEN NOT pg_is_in_recovery() AND NOT EXISTS (
                SELECT 1 FROM unnest(ARRAY[
                    'public.tenants','public.resources','public.users',
                    'public.users_roles','public.roles_scopes','public.scopes'
                ]) AS base
                WHERE has_any_column_privilege(
                    current_user,base,'SELECT,INSERT,UPDATE,REFERENCES')
                OR has_table_privilege(current_user,base,'DELETE,TRUNCATE,TRIGGER')
            ) THEN (SELECT ROW(suspended, scopes) FROM {}) END
        """).format(source)

    def __call__(self, subject, resource):
        try:
            with psycopg.connect(
                self.dsn,
                autocommit=True,
                connect_timeout=4,
                options="-c statement_timeout=4000 -c default_transaction_read_only=on",
            ) as conn:
                # Binary records retain the boolean and text[] field types.
                row = conn.execute(
                    self.query, (subject, resource), binary=True
                ).fetchone()[0]
                require(
                    isinstance(row, tuple) and len(row) == 2,
                    "temporarily_unavailable",
                    503,
                )
                disabled, scopes = row
                require(
                    type(disabled) is bool
                    and isinstance(scopes, list)
                    and all(isinstance(i, str) for i in scopes),
                    "temporarily_unavailable",
                    503,
                )
                return None if disabled else scopes
        except psycopg.Error:
            raise Fault("temporarily_unavailable", 503) from None


def webhook(sessions, hook_id, key, body, signature):
    mac = hmac.digest(key.encode(), body, "sha256").hex()
    require(signature.isascii() and hmac.compare_digest(mac, signature))
    try:
        event = json.loads(body)
        require(event["hookId"] == hook_id)
        if event["event"] not in {"User.SuspensionStatus.Updated", "User.Deleted"}:
            return
        data = event["data"]
        if not getattr(sessions, "multi", False) and data["id"] != sessions.subject:
            return
        stamp = datetime.fromisoformat(event["createdAt"])
        require(stamp.tzinfo and stamp.timestamp() <= now() + 60, "invalid_event", 400)
        disabled = event["event"] == "User.Deleted" or data["isSuspended"]
        require(type(disabled) is bool, "invalid_event", 400)
        # Ties go to suspension. Reactivation never restores revoked authorizations.
        sessions.event(
            stamp.astimezone(UTC).isoformat(timespec="microseconds")
            + str(int(disabled)),
            disabled,
            **({"subject": data["id"]} if getattr(sessions, "multi", False) else {}),
        )
    except (KeyError, TypeError, ValueError, OverflowError):
        raise Fault("invalid_event", 400) from None
