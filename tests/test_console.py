import json
import os
import re

from fastapi.testclient import TestClient
from vault_fixture import restored_copy

from personal_open_platform.hub import memory, projects, services
from personal_open_platform.hub.admin import create_admin
from personal_open_platform.hub.store import Hub


def test_console(tmp_path):
    hub = Hub(tmp_path, os.urandom(32))
    owner = "isolated"
    origin = "http://127.0.0.1:8021"
    pw = "test-console-only-123"
    h, _ = hub.connect(owner, "<script>unsafe</script>")
    with TestClient(create_admin(hub, owner, pw), base_url=origin) as c:

        def post(**fields):
            return c.post("/", data=fields, headers={"Origin": origin})

        assert c.get("/mcp/").status_code == 404
        assert post(op="connect").status_code == 401
        assert post(op="login", login="wrong").status_code == 401
        login = post(op="login", login=pw)
        assert "连接与授权" in login.text and "<script>" not in login.text
        assert c.post("/", data={"op": "revoke", "host": h}).status_code == 403
        assert (
            c.post(
                "/",
                data={"op": "revoke", "host": h},
                headers={"origin": "http://invalid.example"},
            ).status_code
            == 403
        )
        token = post(op="connect", name="Muse", audience="hub", days="1")
        assert "pop_host_" in token.text and "pop_host_" not in c.get("/").text
        assert (
            post(
                op="grant",
                host=h,
                kind="collection",
                target="个人",
                rights=["read", "update", "auto"],
            ).status_code
            == 200
        )
        assert (
            post(
                op="save",
                tab="memory",
                collection="个人",
                topic="格式",
                value="先说结论",
            ).status_code
            == 200
        )
        assert "先说结论" in c.get("/?tab=memory").text
        bundle = json.dumps([{"topic": "偏好", "value": "散步", "collection": "个人"}])
        draft = post(op="preview", tab="transfer", bundle=bundle, source="合成来源")
        assert "散步" in draft.text
        batch = re.search('name="batch" value="([a-f0-9]+)"', draft.text)[1]
        reviewed = re.search('name="reviewed" value="([^"]+)"', draft.text)[1]
        copied = post(
            op="preview",
            tab="transfer",
            format="lines",
            source="来源副本",
            collection="个人",
            bundle="格式｜先给建议\n\n不要猜测\n口令｜不能泄露的内容",
        ).text
        assert "来源副本" in copied and "现有值 · 先说结论" in copied
        assert "不要猜测" in copied and "不能泄露的内容" not in copied
        assert "自动保存" in copied and "&lt;script&gt;unsafe" in copied
        assert "不要猜测" not in c.get("/?tab=memory").text
        assert (
            "旧表单已失效"
            in post(
                op="import",
                tab="transfer",
                row="0",
                **{
                    "0_collection": "个人",
                    "0_topic": "偏好",
                    "0_value": "散步",
                    "0_source": "本人",
                    "0_choice": "keep",
                },
            ).text
        )
        assert "散步" not in c.get("/?tab=memory").text
        report = post(
            op="import",
            tab="transfer",
            batch=batch,
            reviewed=reviewed,
            value="篡改正文",
        )
        assert "已保存" in report.text and "当前 v1 · 散步" in report.text
        assert "篡改正文" not in c.get("/?tab=memory").text
        r = memory.manage(
            hub, owner, operation="save", collection="个人", topic="中文", value="繁体"
        )
        grant = {"op": "grant", "host": h, "kind": "memory", "target": r["id"]}

        def rule(page):
            return page.text.rsplit('value="' + r["id"] + '"', 1)[1].split(
                "</form>", 1
            )[0]

        assert rule(c.get("/")).count("checked") == 3
        override = rule(post(**grant, rights=["read"]))
        assert "恢复继承" in override and override.count("checked") == 1
        assert rule(post(**grant)).count("checked") == 0
        reset = rule(post(**grant, inherit="yes"))
        assert "继承集合" in reset and reset.count("checked") == 3
        selection = re.search(
            r["id"] + r"\.[0-9]+\.[a-f0-9]{64}", c.get("/?tab=memory").text
        )[0]
        assert post(op="export", mid=selection).json()["items"][0]["value"] == "繁体"
        sid = services.connect(
            hub,
            {},
            owner,
            "github",
            "work",
            "a/b",
            ["issue_read"],
            "synthetic-private-value",
        )
        pid = projects.create(hub, owner, "测试", "验收", "阶段一")
        assert (
            post(op="project_export", project=pid).json()["project"]["stage"]
            == "阶段一"
        )
        for tab in ("hosts", "memory", "services", "transfer", "projects", "audit"):
            page = c.get("/?tab=" + tab)
            assert (
                page.status_code == 200 and "synthetic-private-value" not in page.text
            )
        assert (
            "已清除" in post(op="status", state="removed", sid=sid, tab="services").text
        )
        assert post(op="revoke", host=h).status_code == 200
        post(op="logout")
        assert post(op="export", mid=r["id"]).status_code == 401
    folder = tmp_path / "restore"
    restored = restored_copy(hub, folder)
    assert (
        memory.export_memories(restored, owner, [r["id"]])["items"][0]["value"]
        == "繁体"
    )
