from daily_fixture import daily_domain  # noqa: F401
from test_web_console import Browser


def test_html_query_scope_and_csrf(daily):
    x = daily
    page = "/console/daily-project"
    vid = x.save(body="<script>bad()</script>")
    url = page + "?view=delivery&version=" + vid
    view = x.browser.http.get(url)
    assert "&lt;script&gt;" in view.text and "<script>bad()" not in view.text
    assert "no-store" in view.headers["cache-control"]
    other = Browser(x.d).login("other", x.d.admin.invite())
    assert "bad()" not in other.http.get(url).text
    for q in (
        "?view=bad",
        "?view=conversation",
        "?view=folds&view=list",
        "?token=x",
        "?page=0",
        "?q=" + "x" * 129,
    ):
        assert x.browser.http.get(page + q).status_code == 400
    assert x.browser.post("dp_close", tab="projects").status_code == 403
    assert x.browser.post("account_rule", tab="daily-project").status_code == 403
    assert (
        x.browser.post("dp_close", tab="daily-project", csrf="fake").status_code == 403
    )
    assert x.browser.http.get(page + "?view=settings").status_code == 200
    x.post("pause", revision="old", status=409)
