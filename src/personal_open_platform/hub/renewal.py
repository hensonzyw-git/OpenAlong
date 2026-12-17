"""OAuth client shared by the desktop and confidential per-service clients."""

import fcntl
import json
import os
from contextlib import contextmanager
from dataclasses import dataclass, field
from urllib.parse import urlencode, urlsplit

import httpx

from .continuous import secret
from .identity import challenge
from .mcp import trusted_url
from .store import Fault, encode, now, require


@contextmanager
def locked(path):
    with os.fdopen(
        os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600), "rb+"
    ) as file:
        fcntl.flock(file, fcntl.LOCK_EX)
        yield


@dataclass(frozen=True)
class Client:
    issuer: str
    resource: str
    client: str
    password: str | None = field(default=None, repr=False)

    def __post_init__(self):
        trusted_url(self.resource)
        require(
            self.issuer == "https://" + urlsplit(self.resource).netloc,
            "issuer_mismatch",
            400,
        )

    def post(self, http, path, fields):
        data = {"resource": self.resource, **fields}
        kwargs = {}
        if self.password:
            kwargs["auth"] = (self.client, self.password)
        else:
            data["client_id"] = self.client
        return http.post(
            self.issuer + "/oauth/" + path, data=data, follow_redirects=False, **kwargs
        )

    def parse(self, response, scopes, start):
        result = response.json()
        require(
            response.status_code == 200
            and result["token_type"] == "Bearer"
            and result["resource"] == self.resource
            and frozenset(result["scope"].split()) == frozenset(scopes)
            and isinstance(result["access_token"], str)
            and result["access_token"]
            and isinstance(result["refresh_token"], str)
            and result["refresh_token"]
            and type(result["expires_in"]) is int
            and 0 < result["expires_in"] <= 600,
            "invalid_token_response",
            502,
        )
        return {
            "access": result["access_token"],
            "refresh": result["refresh_token"],
            "expires": start + result["expires_in"],
            "scopes": sorted(set(scopes)),
        }

    def refresh(self, http, load, save, rejected=None):
        """Caller owns the per-connection lock, including both durable writes."""
        previous = load()
        require(previous and not previous.get("pending"), "login_required", 401)
        if previous["access"] != rejected and previous["expires"] - now() >= 60:
            return previous["access"]
        # A crash from here on must never cause an automatic retry of the old token.
        save({**previous, "pending": True})
        start = now()
        try:
            response = self.post(
                http,
                "token",
                {"grant_type": "refresh_token", "refresh_token": previous["refresh"]},
            )
            if response.status_code in (400, 401, 503):
                error = response.json().get("error")
                if error == "invalid_grant":
                    raise Fault("login_required", 401)
                if error in {
                    "temporarily_unavailable",
                    "invalid_client",
                    "invalid_target",
                    "invalid_scope",
                    "invalid_request",
                }:
                    save(previous)
                    raise Fault("authorization_unavailable", 503)
            updated = self.parse(response, previous["scopes"], start)
            save({**previous, **updated})
            return updated["access"]
        except (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout):
            save(previous)
            raise Fault("authorization_unavailable", 503) from None
        except (
            Fault,
            httpx.HTTPError,
            KeyError,
            TypeError,
            AttributeError,
            ValueError,
            OSError,
        ) as exc:
            if isinstance(exc, Fault) and exc.code in {
                "login_required",
                "authorization_unavailable",
            }:
                raise
            latest = load()
            if (
                latest
                and not latest.get("pending")
                and latest["refresh"] != previous["refresh"]
            ):
                return latest["access"]
            raise Fault("refresh_uncertain", 409) from None


class ConsentFlow:
    def __init__(self, client, callback, scopes, previous=None):
        self.client = client
        self.callback = callback
        self.scopes = sorted(set(scopes))
        self.previous = previous
        self.state, self.verifier = secret(), secret()
        self.expires = now() + 300

    def url(self):
        return (
            self.client.issuer
            + "/oauth/authorize?"
            + urlencode(
                {
                    "response_type": "code",
                    "state": self.state,
                    "redirect_uri": self.callback,
                    "client_id": self.client.client,
                    "resource": self.client.resource,
                    "scope": " ".join(self.scopes),
                    "code_challenge_method": "S256",
                    "code_challenge": challenge(self.verifier),
                    **({"binding": self.previous["binding"]} if self.previous else {}),
                }
            )
        )

    def exchange(self, params, subject=None):
        require(
            now() < self.expires
            and params.get("state") == [self.state]
            and params.get("iss") == [self.client.issuer]
            and not params.get("error")
            and len(params.get("code", [])) == 1,
            "authorization_incomplete",
            403,
        )
        start = now()
        try:
            with httpx.Client(trust_env=False, timeout=12) as http:
                reply = self.client.post(
                    http,
                    "token",
                    {
                        "grant_type": "authorization_code",
                        "code": params["code"][0],
                        "code_verifier": self.verifier,
                        "redirect_uri": self.callback,
                        **(
                            {"installation": self.previous["installation"]}
                            if self.previous
                            else {}
                        ),
                    },
                )
            result = reply.json()
            state = self.client.parse(reply, self.scopes, start)
            require(
                result["subject"] == subject
                and result["binding"]
                and result["installation"],
                "check_account",
                403,
            )
            state.update(binding=result["binding"], installation=result["installation"])
            return encode(state), state["expires"]
        except (httpx.HTTPError, KeyError, TypeError, AttributeError, ValueError):
            raise Fault("authorization_failed", 403) from None


def rejected_before_execution(response):
    return (
        response.status_code == 401
        and response.headers.get("OpenAlong-Auth") == "expired-before-dispatch"
    )


class Relay:
    def __init__(self, hub, passwords, transport=None):
        self.hub, self.passwords, self.transport = hub, passwords, transport

    def client(self, ep):
        settings = ep.delegation
        key = settings["client_id"]
        require(self.passwords.get(key), "missing_client_authentication", 503)
        return Client(settings["issuer"], ep.url, key, self.passwords[key])

    def state(self, row):
        return json.loads(
            self.hub.open_secret(row["owner"], row["id"], row["credential"])
        )

    def access(self, row, ep, rejected=None, recheck=None):
        sid = row["id"]
        with locked(self.hub.path.parent / ("relay-" + sid + ".lock")):
            if recheck:
                recheck()
            encrypted = None

            def load():
                nonlocal encrypted
                with self.hub.db() as db:
                    live = db.execute(
                        "SELECT * FROM services WHERE id=? AND status='active' AND contract=?",
                        (sid, ep.fingerprint),
                    ).fetchone()
                    require(live, "operation_unavailable")
                    encrypted = live["credential"]
                    return self.state(live)

            def save(state):
                nonlocal encrypted
                sealed = self.hub.seal(row["owner"], sid, encode(state))
                with self.hub.db(True) as db:
                    require(
                        db.execute(
                            "UPDATE services SET credential=? WHERE id=? AND status='active' AND credential=?",
                            (sealed, sid, encrypted),
                        ).rowcount,
                        "delegation_changed",
                        409,
                    )
                    encrypted = sealed

            try:
                with httpx.Client(
                    transport=self.transport, trust_env=False, timeout=10
                ) as http:
                    return self.client(ep).refresh(http, load, save, rejected)
            except Fault as exc:
                if exc.code in {"login_required", "refresh_uncertain"}:
                    with self.hub.db(True) as db:
                        db.execute(
                            "UPDATE services SET status='needs_reauth' WHERE id=? AND status='active' AND credential=?",
                            (sid, encrypted),
                        )
                    raise Fault(
                        "service_reauthorization_required"
                        if exc.code == "login_required"
                        else exc.code,
                        409,
                    ) from None
                raise

    def revoke(self, row, ep):
        try:
            require(row["contract"] == ep.fingerprint)
            return self.withdraw(ep, self.state(row)["refresh"])
        except (Fault, TypeError, ValueError, KeyError):
            return False

    def withdraw(self, ep, refresh):
        try:
            with httpx.Client(
                transport=self.transport, trust_env=False, timeout=10
            ) as http:
                return (
                    self.client(ep).post(http, "revoke", {"token": refresh}).status_code
                    == 200
                )
        except (Fault, httpx.HTTPError, TypeError, ValueError, KeyError):
            return False
