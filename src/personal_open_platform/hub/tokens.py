"""Verify Host access tokens against deployment-pinned signing keys."""

import time
from collections.abc import Callable
from dataclasses import dataclass

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric.ec import (
    SECP384R1,
    EllipticCurvePublicKey,
)
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey

from .mcp import SCOPE_PATTERN, AuthorizationError, bearer_challenge, trusted_url

REQUIRED_CLAIMS = ["iss", "aud", "sub", "client_id", "scope", "iat", "exp"]


class InvalidToken(ValueError):
    pass


class KeysUnavailable(Exception):
    pass


@dataclass(frozen=True)
class Claims:
    issuer: str
    audience: str
    sub: str
    client_id: str
    scopes: frozenset[str]
    iat: int
    exp: int


class TokenVerifier:
    def __init__(
        self,
        *,
        issuer: str,
        jwks_url: str,
        audience: str,
        skew_seconds: int = 30,
        clock: Callable[[], float] = time.time,
        transport: httpx.BaseTransport | None = None,
    ):
        trusted_url(issuer)
        trusted_url(jwks_url)
        trusted_url(audience, allow_loopback_http=True)
        if type(skew_seconds) is not int or not 30 <= skew_seconds <= 60:
            raise ValueError("Token clock skew must be between 30 and 60 seconds")
        self.issuer = issuer
        self.jwks_url = jwks_url
        self.audience = audience
        self.skew_seconds = skew_seconds
        self.clock = clock
        self.transport = transport
        self._last_key = None

    def signing_key(self, kid: str, *, identity: bool = False):
        # A single tools/call can require several signed HTTP requests.
        # The pinned JWKS chooses the algorithm. EC is only for upstream ID tokens.
        cache_id = (kid, identity)
        cached = self._last_key
        if cached and cached[0] == cache_id and cached[1] > self.clock():
            return cached[2]
        try:
            with httpx.Client(
                transport=self.transport, trust_env=False, timeout=3
            ) as client:
                response = client.get(self.jwks_url, follow_redirects=False)
                response.raise_for_status()
                document = response.json()
            if not isinstance(document, dict) or not isinstance(
                document.get("keys"), list
            ):
                raise TypeError("Invalid JWKS")
            keys = document["keys"]
            if not keys or not all(isinstance(key, dict) for key in keys):
                raise TypeError("Invalid JWKS")
            matches = [key for key in keys if key.get("kid") == kid]
            if not matches:
                raise InvalidToken
            if len(matches) != 1:
                raise ValueError("Ambiguous signing key")
            key = matches[0]
            if (
                key.get("use", "sig") != "sig"
                or key.get("key_ops", ["verify"]) != ["verify"]
                or "d" in key
            ):
                raise InvalidToken
            if key.get("kty") == "RSA" and key.get("alg", "RS256") == "RS256":
                algorithm = "RS256"
                public_key = jwt.PyJWK.from_dict(key, algorithm=algorithm).key
                if not isinstance(public_key, RSAPublicKey) or not (
                    2048 <= public_key.key_size <= 8192
                ):
                    raise ValueError("Invalid RSA public key")
            elif (
                identity
                and key.get("kty") == "EC"
                and key.get("crv") == "P-384"
                and key.get("alg") == "ES384"
            ):
                algorithm = "ES384"
                public_key = jwt.PyJWK.from_dict(key, algorithm=algorithm).key
                if not isinstance(public_key, EllipticCurvePublicKey) or not isinstance(
                    public_key.curve, SECP384R1
                ):
                    raise InvalidToken
            else:
                raise InvalidToken
            result = public_key, algorithm
            self._last_key = (cache_id, self.clock() + 30, result)
            return result
        except InvalidToken:
            raise
        except (
            httpx.HTTPError,
            jwt.PyJWTError,
            TypeError,
            ValueError,
            RecursionError,
        ) as error:
            raise KeysUnavailable from error

    def verify(self, token: str) -> Claims:
        if not isinstance(token, str) or not 1 <= len(token) <= 8192:
            raise InvalidToken
        try:
            header = jwt.get_unverified_header(token)
            kid = header.get("kid")
            if (
                header.get("alg") != "RS256"
                or header.get("typ") != "at+jwt"
                or not isinstance(kid, str)
                or not kid
                or {"crit", "jku", "jwk", "x5u", "x5c", "b64"}.intersection(header)
            ):
                raise InvalidToken
            claims = jwt.decode(
                token,
                self.signing_key(kid)[0],
                algorithms=["RS256"],
                issuer=self.issuer,
                audience=self.audience,
                options={
                    "require": REQUIRED_CLAIMS,
                    "verify_iat": False,
                    "verify_exp": False,
                    "verify_nbf": False,
                },
            )
        except (jwt.PyJWTError, RecursionError) as error:
            raise InvalidToken from error

        if claims["aud"] not in (self.audience, [self.audience]):
            raise InvalidToken
        sub, client_id, scope = claims["sub"], claims["client_id"], claims["scope"]
        if (
            not isinstance(sub, str)
            or not sub.strip()
            or not isinstance(client_id, str)
            or not client_id.strip()
            or not isinstance(scope, str)
            or (scope and not SCOPE_PATTERN.fullmatch(scope))
        ):
            raise InvalidToken
        iat, exp = claims["iat"], claims["exp"]
        nbf = claims.get("nbf", iat)
        now = self.clock()
        if (
            any(type(value) is not int for value in (iat, exp, nbf))
            or not 0 <= iat < exp
            or not 0 <= nbf < exp
            or max(iat, nbf) > now + self.skew_seconds
            or exp <= now - self.skew_seconds
        ):
            raise InvalidToken
        return Claims(
            self.issuer,
            self.audience,
            sub,
            client_id,
            frozenset(scope.split()),
            iat,
            exp,
        )


def authenticate(
    token: str | None, verifier: TokenVerifier, metadata_url: str
) -> Claims:
    if token is None:
        raise AuthorizationError(401, headers=bearer_challenge(metadata_url))
    try:
        return verifier.verify(token)
    except InvalidToken as error:
        raise AuthorizationError(
            401, headers=bearer_challenge(metadata_url, invalid_token=True)
        ) from error
    except KeysUnavailable as error:
        raise AuthorizationError(503) from error
