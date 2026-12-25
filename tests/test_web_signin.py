"""Website-only interaction contract. No requests leave the test process."""

import json
from concurrent.futures import ThreadPoolExecutor
from threading import Event
from urllib.parse import urlencode

import httpx
import pytest
import test_web_console
from test_web_console import HEAD, ROOT, Browser, extract

from personal_open_platform.hub import (
    accounts,
    release_info,
    setup_site,
    web_signin,
    website,
)
from personal_open_platform.hub.identity import Logto
from personal_open_platform.hub.store import Fault, digest

domain = test_web_console.domain

IDP = "https://identity.invalid"
CALLBACK = ROOT + "/oauth/login"
ISSUER = IDP + "/oidc"
SECRET = "  leading and trailing + 非空  "


def test_public_landing_and_same_origin_assets(domain):
    web = Browser(domain).http
    home = web.get("/")
    assert home.status_code == 200 and 'id="landing"' in home.text
    assert 'id="changelog"' not in home.text
    for label in (
        "Personal memory",
        "Project history",
        "Tools and data",
        "Invitation code",
    ):
        assert label in home.text
    assert 'href="/install"' in home.text
    assert 'href="/console"' not in home.text
    assert 'data-entry="register"' in home.text and 'data-entry="login"' in home.text
    assert home.text.count('action="/login"') == 1
    assert "img-src 'self'" in home.headers["content-security-policy"]
    assert "/landing.css" in home.text
    style = web.get("/landing.css")
    assert style.status_code == 200 and style.content
    assert style.headers["content-type"].split(";")[0] == "text/css"
    assert style.headers["x-content-type-options"] == "nosniff"
    assert style.headers["cache-control"] == "no-store"
    assert "trail.webp" not in home.text + style.text
    assert web.get("/trail.webp").status_code == 404
    error = web.get("/console/agents")
    assert error.status_code == 401 and "Sign in required" in error.text
    assert 'id="landing"' not in error.text and 'href="/"' in error.text


def test_home_changelog_for_guests_and_members(domain, monkeypatch):
    monkeypatch.setattr(release_info, "PRODUCT_VERSION", "0.3.12")
    item = {
        "product": "0.3.12",
        "issued": 1797955320,
        "package": "0.3.12",
        "origin": ROOT,
        "resource": domain.resource,
        "notes": "publisher-only",
        "history": [
            {"version": f"0.3.{n}", "date": "2026-12-21", "notes": "internal-only"}
            for n in range(12)
        ],
    }
    assets = {"openalong.py": b"installer", setup_site.BRIDGE: b"bridge"}
    monkeypatch.setenv("OPENALONG_RELEASE_DIR", "synthetic")
    monkeypatch.setattr(
        setup_site, "distribution", lambda _: (item, {"root.pem": b"root"}, assets)
    )
    domain.site = website.create_site(
        domain.hub,
        domain.endpoints,
        domain.config,
        domain.issuer,
        domain.issuer + "/jwks",
    )
    for web in (
        Browser(domain).http,
        Browser(domain).login("reader", domain.admin.invite()).http,
    ):
        en = web.get("/").text
        zh = web.get("/?lang=zh", follow_redirects=True).text
        assert "separately for each connection" in en and "核对独立连接" in zh
        assert "Changelog" in en and "版本更新记录" not in en
        assert "版本更新记录" in zh and "Changelog" not in zh
        assert (
            "three hooks in a separate component" in en
            and "One version now covers" in en
        )
        assert "首次迁移需手动确认" in zh and "统一版本号" in zh
        for page in (en, zh):
            assert "publisher-only" not in page and "internal-only" not in page
            assert 'datetime="2026-12-22"' in page
            latest, older = page.split('id="changelog"')[1].split("<details>")
            assert "OpenAlong 0.3.12" in latest and "OpenAlong 0.3.11" not in latest
            assert older.count("<time ") == 12
            assert older.index("OpenAlong 0.3.10") < older.index("OpenAlong 0.3.0")
            assert (
                "控制台查看完整更新说明" not in page
                and "full release notes" not in page
            )


def test_changelog_filters_history_without_changing_the_manifest(monkeypatch):
    monkeypatch.setattr(release_info, "PRODUCT_VERSION", "0.3.13")
    release = {
        "product": "0.3.13",
        "issued": 1797955320,
        "package": "0.3.13",
        "history": [
            {"version": version, "date": day, "notes": "private"}
            for version, day in (
                ("0.3.6", "2026-12-21"),
                ("0.3.8", "2026-02-30"),
                ("0.3.9", "20261221"),
                ("0.3.10", ""),
                ("0.3.10", "2026-12-22"),
                ("0.3.10", "2026-12-20"),
                ("0.3.13", "2026-12-15"),
                ("0.4.0", "2026-12-21"),
            )
        ],
    }
    original = json.dumps(release)
    assert not release_info.public_changelog({**release, "package": "0.3.4"})
    rows = release_info.public_changelog(release)
    assert json.dumps(release) == original
    assert [(r["version"], r["date"]) for r in rows] == [
        ("0.3.13", "2026-12-22"),
        ("0.3.10", "2026-12-22"),
        ("0.3.6", "2026-12-21"),
    ]
    assert "full release notes" in rows[0]["en"] and "登录后" in rows[0]["zh"]
    assert "private" not in str(rows)
    assert "无需升级" not in rows[-1]["zh"] and "no update" not in rows[-1]["en"]
    monkeypatch.setattr(release_info, "PRODUCT_VERSION", "0.3.6")
    assert not release_info.public_changelog(release)
    release.update(product="0.3.6", package="0.3.6", history=[])
    single = release_info.public_changelog(release)
    html = website.render(signed_in=True, changelog=single, zh=True).body.decode()
    assert (
        "OpenAlong 0.3.6" in html and "无需升级" not in html and "<details>" not in html
    )


def test_public_language_choice_is_explicit_and_scoped(domain):
    web = Browser(domain).http
    home = web.get("/", headers={"Accept-Language": "zh-CN"})
    assert '<html lang="en">' in home.text and "Switch agents." in home.text
    assert "中文" in home.text and website.LANGUAGE not in web.cookies
    change = web.get("/?lang=zh")
    assert change.status_code == 303 and change.headers["location"] == "/"
    assert change.headers["cache-control"] == "no-store"
    cookie = change.headers["set-cookie"]
    assert "Domain=" not in cookie and website.BROWSER not in cookie
    for part in ("__Host-oa-lang=zh", "Path=/", "Secure", "HttpOnly", "SameSite=lax"):
        assert part in cookie
    for url in ("/?lang=xx", "/?lang=en&lang=zh", "/", "/install"):
        page = web.get(url)
        assert page.status_code == 200 and '<html lang="zh-CN">' in page.text
        assert "English" in page.text
    for label in ("个人记忆", "项目历史", "工具与数据", "邀请码"):
        assert label in web.get("/").text
    assert "登录已失效" in web.get("/console/agents?lang=en").text
    assert web.get("/install?lang=en").headers["location"] == "/install"
    assert '<html lang="en">' in web.get("/").text


def test_signed_in_root_stays_on_homepage(domain):
    member = Browser(domain).login("sample", domain.admin.invite())
    web = member.http
    for lang, label, step in (
        ("en", "Console", "Choose what to share"),
        ("zh-CN", "控制台", "选择共享范围"),
    ):
        if lang == "zh-CN":
            assert web.get("/?lang=zh").headers["location"] == "/"
        home = web.get("/")
        assert home.status_code == 200 and "location" not in home.headers
        assert home.headers["cache-control"] == "no-store"
        assert "connect-src 'self'" in home.headers["content-security-policy"]
        assert "set-cookie" not in home.headers
        assert f'<html lang="{lang}">' in home.text and "<title>OpenAlong" in home.text
        assert "/landing.css" in home.text and "/website.js" in home.text
        assert f'href="/console">{label}</a>' in home.text.split("</header>")[0]
        assert 'href="/install"' in home.text and step in home.text
        for private in (
            "data-entry=",
            'id="signin"',
            "challenge",
            "password",
            member.owner,
            member.csrf,
            member.token,
        ):
            assert private not in home.text
        assert web.get("/console").status_code == 200

    with domain.hub.db(True) as db:
        db.execute("UPDATE browsers SET expires=0 WHERE owner=?", (member.owner,))
    expired = web.get("/")
    assert 'href="/console"' not in expired.text and extract(expired, "challenge")
    assert web.get("/console").status_code == 401


def test_form_retry_origin_and_binding(domain):
    b = Browser(domain)
    page = b.http.get("/")
    challenge = extract(page, "challenge")
    data = {
        "mode": "login",
        "challenge": challenge,
        "username": "owner",
        "password": "synthetic-pass",
    }
    assert "connect-src 'self'" in page.headers["content-security-policy"]
    assert b.http.get("/oauth/login").status_code == 404
    assert b.http.post("/login", data=data, headers={"Origin": IDP}).status_code == 403
    assert (
        Browser(domain).http.post("/login", data=data, headers=HEAD).status_code == 403
    )
    assert b.http.post("/login?x=1", data=data, headers=HEAD).status_code == 403
    assert (
        b.http.post(
            "/login",
            content=urlencode(data) + "&mode=login",
            headers={**HEAD, "content-type": "application/x-www-form-urlencoded"},
        ).status_code
        == 400
    )
    assert (
        b.http.post(
            "/login", data={**data, "password": "x" * 18000}, headers=HEAD
        ).status_code
        == 400
    )
    wrong = b.http.post("/login", data={**data, "password": SECRET}, headers=HEAD)
    assert wrong.status_code == 401 and wrong.json()["code"] == "invalid_login"
    assert not wrong.is_redirect and SECRET not in wrong.text
    assert wrong.headers["cache-control"] == "no-store"
    done = b.http.post("/login", data=data, headers=HEAD)
    assert done.status_code == 204 and not done.content
    assert website.BROWSER not in b.http.cookies and website.COOKIE in b.http.cookies
    assert b.http.post("/login", data=data, headers=HEAD).status_code == 403


def test_expired_binding_renews_without_resending_credentials(domain, monkeypatch):
    b = Browser(domain)
    challenge = extract(b.http.get("/"), "challenge")
    b.http.cookies.clear()
    calls = []

    def sign_in(*args):
        calls.append(True)
        return test_web_console.SUB

    monkeypatch.setattr(web_signin, "authenticate", sign_in)
    fields = {
        "mode": "login",
        "challenge": challenge,
        "username": "owner",
        "password": "synthetic-pass",
    }
    expired = b.http.post("/login", data=fields, headers=HEAD)
    assert expired.status_code == 403 and expired.json()["code"] == "form_expired"
    assert not calls and website.COOKIE not in b.http.cookies
    fields["challenge"] = expired.json()["challenge"]
    assert fields["challenge"] != challenge
    assert b.http.post("/login", data=fields, headers=HEAD).status_code == 204
    assert len(calls) == 1


def test_session_cannot_be_switched_by_a_stale_form(domain):
    b = Browser(domain)
    fields = {
        "challenge": extract(b.http.get("/"), "challenge"),
        "mode": "login",
        "username": "owner",
        "password": "synthetic-pass",
    }
    other = Browser(domain).login("other", domain.admin.invite())
    b.http.cookies.set(website.COOKIE, other.token, domain="site.invalid", path="/")
    assert (
        b.http.post("/login", data=fields, headers=HEAD).json()["code"]
        == "already_signed_in"
    )
    with domain.hub.db() as db:
        assert accounts.session(db, other.token)["owner"] == other.owner


def test_unfinished_signup_and_suspended_user(domain):
    inv = domain.admin.invite()
    b = Browser(domain)
    assert b.start(None, "new").json()["code"] == "not_enrolled"
    assert b.start(inv, "new", "resume", "wrong").status_code == 401
    assert b.start(inv, "new", "resume").status_code == 204
    with domain.hub.db() as db:
        who = accounts.session(db, b.http.cookies[website.COOKIE])
        assert not who["admin"]
    spare = domain.admin.invite()
    assert (
        Browser(domain).start(spare, "new", "resume").json()["code"]
        == "already_registered"
    )
    assert (
        domain.admin.post("disable", target=who["owner"], confirm="yes").status_code
        == 303
    )
    assert (
        Browser(domain).start(spare, "new", "resume").json()["code"] == "not_enrolled"
    )
    assert b.http.get("/console").status_code == 401
    assert Browser(domain).start(spare, "someone").status_code == 204


def test_invitation_race_and_pre_creation_check(domain, monkeypatch):
    inv = domain.admin.invite()
    started, release = Event(), Event()
    created = []

    def interrupted(identity, username, password, register, recheck):
        assert register
        started.set()
        assert release.wait(5)
        recheck()
        created.append(username)
        return username

    monkeypatch.setattr(web_signin, "authenticate", interrupted)
    assert Browser(domain).start("invalid", "one").status_code == 403
    assert not started.is_set()
    with ThreadPoolExecutor() as pool:
        pending = pool.submit(Browser(domain).start, inv, "one")
        try:
            assert started.wait(5)
            assert Browser(domain).start(inv, "two").json()["code"] == "signin_pending"
            with domain.hub.db() as db:
                ref = accounts.valid_invite(db, digest(inv))["id"]
            assert domain.admin.post("cancel_invite", target=ref).status_code == 303
        finally:
            release.set()
        assert pending.result().json()["code"] == "invitation_revoked"
    assert not created


def test_role_required_before_consuming(domain):
    inv = domain.admin.invite()
    domain.allowed.clear()
    b = Browser(domain)
    assert b.start(inv, "noaccess").json()["code"] == "role_required"
    assert website.COOKIE not in b.http.cookies
    with domain.hub.db() as db:
        accounts.valid_invite(db, digest(inv))
        assert not accounts.lookup(db, domain.issuer, "noaccess")


def test_rate_limit_by_user_and_browser(domain):
    for _ in range(8):
        assert (
            Browser(domain).start(subject="someone", password="wrong").status_code
            == 401
        )
    assert Browser(domain).start(subject="SOMEONE").status_code == 429
    b = Browser(domain)
    form = {
        "challenge": extract(b.http.get("/"), "challenge"),
        "mode": "login",
        "password": "wrong",
    }
    for i in range(9):
        res = b.http.post(
            "/login", data={**form, "username": f"another{i}"}, headers=HEAD
        )
        assert res.status_code == (401 if i < 8 else 429)


@pytest.mark.parametrize(
    "case",
    [
        "login",
        "register",
        "bad_initial",
        "duplicate",
        "sibling",
        "wrong_state",
        "wrong_issuer",
        "wrong_app",
        "interactive",
        "extra_step",
        "timeout",
        "locked",
        "service_error",
        "unexpected_redirect",
    ],
)
def test_logto_exchange(case, monkeypatch):
    register = case == "register"
    state = []
    checked = []
    password_calls = []

    def redirect(location):
        return httpx.Response(303, headers={"location": location})

    def upstream(req):
        path = req.url.path
        assert req.url.host == "identity.invalid"
        assert SECRET not in str(req.url)
        if path == "/oidc/auth":
            assert "cookie" not in req.headers
            params = req.url.params
            assert params["code_challenge_method"] == "S256" and params["nonce"]
            assert params["redirect_uri"] == CALLBACK and params["scope"] == "openid"
            state.append(params["state"])
            page = "/register" if register else "/sign-in"
            return httpx.Response(
                303,
                headers={
                    "location": page
                    + "?app_id="
                    + ("different" if case == "bad_initial" else "trial"),
                    "set-cookie": "flow=single; Path=/; Secure; HttpOnly",
                },
            )
        assert req.headers["cookie"] == "flow=single"
        if path == "/api/experience":
            assert req.method == "PUT" and json.loads(req.content) == {
                "interactionEvent": "Register" if register else "SignIn"
            }
            return httpx.Response(204)
        if path.startswith("/api/experience/verification/"):
            assert path.endswith("/new-password-identity" if register else "/password")
            assert json.loads(req.content)["password"] == SECRET
            password_calls.append(1)
            if case == "timeout":
                raise httpx.ReadTimeout(SECRET)
            if case == "locked":
                return httpx.Response(429)
            if case == "service_error":
                return httpx.Response(503, json={"message": SECRET})
            if case == "unexpected_redirect":
                return httpx.Response(
                    307, headers={"location": "https://other.invalid/"}
                )
            return httpx.Response(200, json={"verificationId": "proof"})
        if path == "/api/experience/identification":
            assert checked == ([1] if register else [])
            assert json.loads(req.content) == {"verificationId": "proof"}
            return httpx.Response(201 if register else 204)
        if path == "/api/experience/submit":
            if case == "extra_step":
                return httpx.Response(
                    403, json={"code": "session.mfa.require_mfa_verification"}
                )
            base = "https://other.invalid" if case == "sibling" else IDP
            return httpx.Response(200, json={"redirectTo": base + "/oidc/auth/step"})
        if path == "/oidc/auth/step":
            return redirect(
                "/consent?app_id=" + ("wrong" if case == "wrong_app" else "trial")
            )
        if path == "/consent":
            assert req.method == "GET"
            if case == "interactive":
                return httpx.Response(200, text="Confirm")
            return redirect(IDP + "/oidc/auth/finish")
        assert path == "/oidc/auth/finish"
        params = {
            "state": "wrong" if case == "wrong_state" else state[-1],
            "code": "auth-code",
            "iss": IDP if case == "wrong_issuer" else ISSUER,
        }
        return redirect(
            CALLBACK
            + "?"
            + urlencode(params)
            + ("&code=other" if case == "duplicate" else "")
        )

    identity = Logto(
        ISSUER,
        ISSUER + "/jwks",
        "trial",
        ROOT,
        "initial",
        httpx.MockTransport(upstream),
    )
    identity.callback = CALLBACK

    def verify(code, context, *, any_member):
        assert case in ("login", "register")
        assert code == "auth-code" and any_member and all(context)
        return "verified"

    monkeypatch.setattr(identity, "verify", verify)

    def run():
        return web_signin.authenticate(
            identity, "name", SECRET, register, lambda: checked.append(1)
        )

    if case in ("login", "register"):
        assert run() == "verified"
        if not register:
            assert run() == "verified" and state[0] != state[1]
    else:
        with pytest.raises(Fault) as caught:
            run()
        assert SECRET not in str(caught.value)
        assert len(password_calls) <= 1
