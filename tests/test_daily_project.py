import pytest
from daily_fixture import daily_domain  # noqa: F401
from test_hub import rpc

from personal_open_platform.hub import accounts, projects
from personal_open_platform.hub.store import Fault


def test_regular_project_cannot_reach_daily(daily):
    x = daily
    with x.hub.db() as db:
        pid = db.execute("SELECT project FROM daily_projects").fetchone()[0]
        with pytest.raises(Fault):
            accounts.validate_grant(db, x.owner, "project", pid, {"append"}, set())
    regular = projects.create(x.hub, x.owner, "日常项目", "普通", "开放")
    assert regular != pid
    x.save()
    for call in (
        lambda: projects.update(x.hub, x.owner, pid, "x", "y"),
        lambda: projects.export_project(x.hub, x.owner, pid),
    ):
        with pytest.raises(Fault):
            call()
    assert not rpc(x.d.http, x.a, "project_list", {})["projects"]
    assert rpc(x.d.http, x.a, "project_context", {"project_id": pid}).get("error")
    page = x.browser.http.get("/console/projects").text
    assert pid not in page and regular in page and "春游计划" not in page


def test_binding_does_not_distinguish_dedicated_id_from_missing(daily):
    from personal_open_platform.hub import project_index
    from personal_open_platform.hub.store import uid

    x = daily
    host = x.d.sessions.authenticate(x.a)
    with x.hub.db(True) as db:
        p = db.execute("SELECT project FROM daily_projects").fetchone()[0]
        for pid in (p, uid()):
            with pytest.raises(Fault, match="repository_needs_review") as error:
                project_index.register(
                    db,
                    host,
                    {"project.read", "project.append"},
                    "合成",
                    uid(),
                    "",
                    repository_id="git:" + "0" * 64,
                    project_id=pid,
                )
            assert error.value.status == 409
        assert not db.execute("SELECT * FROM project_bindings").fetchone()
