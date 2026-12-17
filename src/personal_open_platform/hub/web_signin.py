"""One isolated, first-party Logto interaction per website submission."""

import re
import threading
from contextlib import contextmanager
from time import monotonic
from urllib.parse import urlencode

import httpx

from . import accounts
from .authorization import parameters
from .continuous import secret
from .store import Fault, clean, digest, require


def _expect(ok):
    require(ok, "identity_check_failed", 502)


def _data(response):
    result = response.json()
    _expect(isinstance(result, dict))
    return result


def _step(response, status):
    if response.status_code == status:
        return
    if response.status_code == 429:
        raise Fault("signin_limited", 429)
    if response.status_code >= 500:
        raise Fault("temporarily_unavailable", 503)
    code = _data(response).get("code")
    if code in (
        "session.verification_failed",
        "user.user_not_exist",
        "session.invalid_credentials",
    ):
        raise Fault("invalid_login", 401)
    if code == "user.username_already_in_use":
        raise Fault("username_taken", 409)
    if code == "password.rejected":
        raise Fault("password_rejected", 422)
    if code == "session.verification_blocked_too_many_attempts":
        raise Fault("signin_limited", 429)
    if code == "user.suspended":
        raise Fault("not_enrolled")
    raise Fault("signin_unavailable", 403)


def _redirect(response):
    _expect(
        response.status_code in (302, 303)
        and len(response.headers.get_list("location")) == 1
    )
    return response.headers["location"]


def _finish(client, identity, origin, resume, state):
    # Logto 1.45 can redirect first-party openid requests through /consent.
    # Only accept the automatic redirect. Never submit a consent decision.
    consent = "/consent?" + urlencode({"app_id": identity.client})
    pattern = re.escape(origin) + r"/oidc/auth/[A-Za-z0-9_-]{1,128}"
    _expect(isinstance(resume, str) and re.fullmatch(pattern, resume))
    location = _redirect(client.get(resume))
    if location == consent:
        resume = _redirect(client.get(origin + consent))
        _expect(re.fullmatch(pattern, resume))
        location = _redirect(client.get(resume))
    prefix = identity.callback + "?"
    _expect(location.startswith(prefix) and "#" not in location)
    fields = parameters(location[len(prefix) :])
    _expect(
        set(fields) == {"code", "state", "iss"}
        and fields["state"] == state
        and fields["iss"] == identity.issuer
    )
    return fields["code"]


def authenticate(identity, username, password, register, recheck):
    origin = identity.issuer.removesuffix("/oidc")
    state = secret()
    url, context = identity.start(state)
    path = "/register" if register else "/sign-in"
    if register:
        url += "&first_screen=register"
    try:
        with httpx.Client(
            transport=identity.transport,
            trust_env=False,
            follow_redirects=False,
            timeout=10,
        ) as client:
            page = _redirect(client.get(url))
            _expect(page == path + "?" + urlencode({"app_id": identity.client}))
            client.headers.update({"Origin": origin, "Referer": origin + path})
            api = origin + "/api/experience"
            event = "Register" if register else "SignIn"
            _step(client.put(api, json={"interactionEvent": event}), 204)
            method = "new-password-identity" if register else "password"
            result = client.post(
                api + "/verification/" + method,
                json={
                    "identifier": {"type": "username", "value": username},
                    "password": password,
                },
            )
            _step(result, 200)
            proof = _data(result).get("verificationId")
            _expect(isinstance(proof, str) and proof)
            if register:
                recheck()
            _step(
                client.post(api + "/identification", json={"verificationId": proof}),
                201 if register else 204,
            )
            result = client.post(api + "/submit", json={})
            _step(result, 200)
            code = _finish(
                client, identity, origin, _data(result).get("redirectTo"), state
            )
    except (httpx.HTTPError, ValueError, UnicodeError):
        raise Fault("temporarily_unavailable", 503) from None
    return identity.verify(code, context, any_member=True)


class SignIn:
    def __init__(self, hub, identity):
        self.hub = hub
        self.identity = identity
        self.lock = threading.Lock()
        self.active = set()
        self.attempts = {}
        self.salt = secret()

    @contextmanager
    def attempt(self, browser, username, invitation):
        user = digest(self.salt + username.casefold())
        keys = {browser}
        if invitation:
            keys.add(invitation)
        with self.lock:
            require(not self.active.intersection(keys), "signin_pending", 409)
            t = monotonic()
            self.attempts = {k: v for k, v in self.attempts.items() if v[0] > t}
            require(
                len(self.active) < 12 and len(self.attempts) < 2048,
                "signin_limited",
                429,
            )
            for k in (browser, user):
                end, count = self.attempts.get(k, (t + 60, 0))
                require(count < 8, "signin_limited", 429)
                self.attempts[k] = (end, count + 1)
            self.active.update(keys)
        try:
            yield
        finally:
            with self.lock:
                self.active.difference_update(keys)

    def __call__(self, token, browser, form):
        require(
            browser and form.get("challenge") == digest(browser), "form_expired", 403
        )
        mode = form.get("mode")
        fields = {"mode", "challenge", "username", "password"}
        if mode != "login":
            fields.add("invite")
        require(
            mode in ("login", "register", "resume")
            and set(form) == fields
            and len(form.multi_items()) == len(fields),
            "invalid_input",
            400,
        )
        username = clean(form["username"])
        password = form["password"]
        require(
            re.fullmatch(r"[a-zA-Z_][a-zA-Z_0-9]*", username), "invalid_username", 400
        )
        require(
            0 < len(password) <= 1024 and "\x00" not in password, "invalid_input", 400
        )
        invitation = digest(clean(form["invite"])) if mode != "login" else None

        def recheck():
            with self.hub.db() as db:
                accounts.valid_invite(db, invitation)

        with self.attempt(digest(browser), username, invitation):
            if token:
                with self.hub.db() as db:
                    accounts.check_signed_out(db, token)
            if invitation:
                recheck()
            sub = authenticate(
                self.identity, username, password, mode == "register", recheck
            )
            auth = self.hub.continuous
            require(
                "platform.use" in (auth.authority(sub, auth.resource) or []),
                "role_required",
            )
            return accounts.login(
                self.hub, self.identity.issuer, sub, invitation, token
            )
