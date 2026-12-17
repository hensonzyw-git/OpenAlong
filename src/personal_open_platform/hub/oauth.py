"""Pre-registered Logto public clients. Single resource, code + S256, no refresh."""

import base64
import hashlib
import secrets
from dataclasses import dataclass
from urllib.parse import urlencode

import httpx

from .mcp import trusted_url
from .store import Fault, clean, now, require
from .tokens import InvalidToken, KeysUnavailable, TokenVerifier


@dataclass(frozen=True)
class Login:
    issuer: str
    client_id: str
    resource: str
    callback: str
    scopes: tuple[str, ...]
    state: str
    verifier: str
    expires: int

    @classmethod
    def begin(cls, issuer, client_id, resource, callback, scopes):
        trusted_url(issuer)
        trusted_url(resource)
        require(issuer.endswith("/oidc") and scopes, "check_registration", 400)
        return cls(
            issuer,
            clean(client_id, 500),
            resource,
            callback,
            tuple(sorted(set(scopes))),
            secrets.token_urlsafe(32),
            secrets.token_urlsafe(48),
            now() + 300,
        )

    def url(self):
        challenge = (
            base64.urlsafe_b64encode(hashlib.sha256(self.verifier.encode()).digest())
            .decode()
            .rstrip("=")
        )
        return (
            self.issuer
            + "/auth?"
            + urlencode(
                {
                    "client_id": self.client_id,
                    "redirect_uri": self.callback,
                    "resource": self.resource,
                    "response_type": "code",
                    "scope": " ".join(["openid", *self.scopes]),
                    "code_challenge_method": "S256",
                    "code_challenge": challenge,
                    "state": self.state,
                    "prompt": "consent",
                }
            )
        )

    def exchange(self, params, subject=None):
        require(
            self.expires > now()
            and params.get("state") == [self.state]
            and len(params.get("code", [])) == 1
            and not params.get("error"),
            "authorization_incomplete",
            403,
        )
        try:
            with httpx.Client(
                trust_env=False, timeout=12, follow_redirects=False
            ) as client:
                response = client.post(
                    self.issuer + "/token",
                    data={
                        "grant_type": "authorization_code",
                        "client_id": self.client_id,
                        "redirect_uri": self.callback,
                        "resource": self.resource,
                        "code": clean(params["code"][0], 4096),
                        "code_verifier": self.verifier,
                    },
                )
                response.raise_for_status()
                token = response.json()["access_token"]
            claims = TokenVerifier(
                issuer=self.issuer,
                jwks_url=self.issuer + "/jwks",
                audience=self.resource,
            ).verify(token)
        except (
            httpx.HTTPError,
            ValueError,
            InvalidToken,
            KeysUnavailable,
            KeyError,
            TypeError,
        ):
            raise Fault("authorization_failed", 403) from None
        require(
            claims.client_id == self.client_id
            and (subject is None or subject == claims.sub)
            and set(self.scopes) == claims.scopes - {"openid"}
            and claims.exp > now(),
            "check_account_and_permissions",
            403,
        )
        return token, claims.exp
