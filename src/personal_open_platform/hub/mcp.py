"""MCP protected resource metadata and Bearer challenges."""

import ipaddress
import re
from urllib.parse import urlsplit

SCOPE_PATTERN = re.compile(r"[\x21\x23-\x5b\x5d-\x7e]+(?: [\x21\x23-\x5b\x5d-\x7e]+)*")


def trusted_url(value: str, *, allow_loopback_http=False):
    if not re.fullmatch(r"[!-~]+", value) or any(
        char in value for char in ('"', "\\", "#", "?")
    ):
        raise ValueError("Expected a trusted HTTP URL")
    parts = urlsplit(value)
    if not parts.hostname or parts.username is not None or parts.port == 0:
        raise ValueError("Expected a trusted HTTP URL")
    if parts.scheme == "https":
        return
    if parts.scheme == "http" and allow_loopback_http:
        if parts.hostname == "localhost":
            return
        try:
            if ipaddress.ip_address(parts.hostname).is_loopback:
                return
        except ValueError:
            pass
    raise ValueError("Expected HTTPS or an explicitly allowed loopback URL")


def protected_resource_metadata(
    resource: str, issuer: str, scopes: tuple[str, ...]
) -> dict:
    trusted_url(resource, allow_loopback_http=True)
    trusted_url(issuer)
    return {
        "resource": resource,
        "authorization_servers": [issuer],
        "scopes_supported": list(scopes),
        "bearer_methods_supported": ["header"],
    }


def bearer_challenge(
    metadata_url: str,
    *,
    invalid_token: bool = False,
    required_scopes: frozenset[str] = frozenset(),
) -> dict[str, str]:
    trusted_url(metadata_url, allow_loopback_http=True)
    challenge = f'Bearer resource_metadata="{metadata_url}"'
    if invalid_token:
        challenge += ', error="invalid_token"'
    elif required_scopes:
        scope = " ".join(sorted(required_scopes))
        if not SCOPE_PATTERN.fullmatch(scope):
            raise ValueError("Invalid challenge scope")
        challenge += f', error="insufficient_scope", scope="{scope}"'
    return {"WWW-Authenticate": challenge}


class AuthorizationError(Exception):
    """Protocol rejection or dependency failure to map to a Host HTTP response."""

    def __init__(self, status: int, *, headers: dict[str, str] | None = None):
        super().__init__(
            {
                401: "Valid access token required",
                403: "Access denied",
                503: "Authorization dependency unavailable",
            }[status]
        )
        self.status = status
        self.headers = headers or {}
