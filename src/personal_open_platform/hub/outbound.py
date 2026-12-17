"""Bounded public HTTPS transport for user-supplied MCP servers and OAuth endpoints."""

import http.client
import ipaddress
import json
import socket
import ssl
import time
from urllib.parse import urlencode, urlsplit

from .store import Fault, encode, require

LIMIT = 512 * 1024


def destination(url):
    try:
        require(
            isinstance(url, str)
            and 0 < len(url) <= 2048
            and url.isascii()
            and url.isprintable()
            and not any(c in url for c in " @\\?#"),
            "invalid_destination",
            400,
        )
        parts = urlsplit(url)
        require(
            parts.scheme == "https"
            and parts.hostname
            and parts.port in (443, None)
            and "%" not in parts.netloc
            and not parts.hostname.endswith("."),
            "invalid_destination",
            400,
        )
        return parts
    except ValueError:
        raise Fault("invalid_destination", 400) from None


def public_address(name):
    items = socket.getaddrinfo(name, 443, type=socket.SOCK_STREAM)
    require(items, "unreachable", 502)
    for *_, addr in items:
        ip = ipaddress.ip_address(addr[0])
        require(
            ip.is_global
            and not ip.is_multicast
            and not ip.is_reserved
            and not ip.is_loopback
            and not getattr(ip, "ipv4_mapped", None)
            and not getattr(ip, "sixtofour", None)
            and not getattr(ip, "teredo", None),
            "invalid_destination",
            400,
        )
    return items[0]


class Pinned(http.client.HTTPSConnection):
    def connect(self):
        family, kind, proto, _, addr = public_address(self.host)
        raw = socket.socket(family, kind, proto)
        try:
            raw.settimeout(self.timeout)
            raw.connect(addr)
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
        except BaseException:
            raw.close()
            raise


def event_result(response, identifier):
    size = 0
    lines = []
    deadline = time.monotonic() + 12
    while size <= LIMIT and time.monotonic() < deadline:
        line = response.readline(LIMIT - size + 1)
        if not line:
            break
        size += len(line)
        if line.startswith(b"data:"):
            lines.append(line[5:].strip())
        elif not line.strip() and lines:
            item = json.loads(b"\n".join(lines))
            if isinstance(item, dict) and item.get("id") == identifier:
                return item
            lines = []
    raise Fault("invalid_stream", 502)


def request(method, url, *, headers=None, data=None, form=None):
    parts = destination(url)
    conn = Pinned(parts.hostname, 443, timeout=8, context=ssl.create_default_context())
    fields = {"Accept": "application/json", **(headers or {})}
    body = None
    if form is not None:
        fields["Content-Type"] = "application/x-www-form-urlencoded"
        body = urlencode(form).encode()
    elif data is not None:
        fields["Content-Type"] = "application/json"
        body = encode(data).encode()
    try:
        conn.request(method, parts.path or "/", body, fields)
        response = conn.getresponse()
        h = {k.lower(): v for k, v in response.getheaders()}
        status = response.status
        require(not 300 <= status < 400, "redirect_not_supported", 400)
        if status in (202, 204) or status >= 400:
            return status, h, {}
        if h.get("content-type", "").split(";")[0].strip() == "text/event-stream":
            require(data and "id" in data, "invalid_stream", 502)
            return status, h, event_result(response, data["id"])
        raw = response.read(LIMIT + 1)
        require(len(raw) <= LIMIT, "response_too_large", 502)
        value = json.loads(raw)
        require(isinstance(value, dict), "invalid_response", 502)
        return status, h, value
    except (OSError, http.client.HTTPException):
        raise Fault("upstream_unavailable", 502) from None
    except (ValueError, RecursionError):
        raise Fault("invalid_response", 502) from None
    finally:
        conn.close()
