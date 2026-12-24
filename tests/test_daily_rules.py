"""Daily rules use isolated homes; tests never display a prompt or use live accounts."""

import json
import stat
import subprocess
from pathlib import Path

import pytest

from personal_open_platform.hub import agent_setup
from personal_open_platform.hub import daily_rules as daily
from personal_open_platform.hub.daily_tools import DAILY_PROJECT_TOOLS

BINDING = {
    "origin": "https://site.invalid",
    "resource": "https://mcp.example.invalid/mcp/",
    "publisher": "synthetic publisher",
}
FILES = {
    "codex": ".codex/AGENTS.md",
    "claude": ".claude/CLAUDE.md",
    "antigravity": ".gemini/config/rules/openalong-daily.md",
    "grok-build": ".cursor/rules/openalong-daily.mdc",
}
REAL_CONFIRM = daily._daily_confirm


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("CODEX_HOME", raising=False)
    monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
    monkeypatch.setattr(daily, "_daily_confirm", lambda *args: True)


def target(host):
    return Path.home() / FILES[host]


def receipt(host):
    return Path.home() / ".openalong" / "rules" / f"{host}.json"


def call(host, op="preview", **options):
    return daily.manage_rules(host, op, **(BINDING | options))


def change(host, op="apply", **kw):
    plan = call(host, **kw)
    return call(host, op, plan_digest=plan["plan_digest"], confirm=True, **kw)


def auto(host, **kw):
    return call(
        host, "apply", **({"automatic": True, "auto_allowed": lambda: True} | kw)
    )


def bump(monkeypatch, version=None, generation=None):
    if version is None:
        major_minor, patch = daily.DAILY_VERSION.rsplit(".", 1)
        version = f"{major_minor}.{int(patch) + 1}"
    if generation is None:
        generation = daily.DAILY_GENERATION
    monkeypatch.setattr(daily, "DAILY_VERSION", version)
    monkeypatch.setattr(daily, "DAILY_GENERATION", generation)
    monkeypatch.setattr(daily, "DAILY_TEXT", daily.DAILY_TEXT + "Updated guidance.\n")


@pytest.mark.parametrize("host", FILES)
def test_daily_delivery_needs_new_generation_consent(host, monkeypatch):
    with monkeypatch.context() as old:
        old.setattr(daily, "DAILY_VERSION", "0.3.2")
        old.setattr(daily, "DAILY_GENERATION", 2)
        old.setattr(daily, "DAILY_TEXT", "## OpenAlong 日用\n\n仅传必要摘要。\n")
        change(host)
    prior = target(host).read_bytes()
    assert call(host)["status"] == auto(host)["status"] == "review_required"
    assert target(host).read_bytes() == prior
    assert change(host)["status"] == "applied"
    installed = target(host).read_text()
    assert installed.count(daily.DELIVERY_RULES) == 1
    assert all(tool in daily.DELIVERY_RULES for tool in DAILY_PROJECT_TOOLS)
    assert "can_submit=true" in installed and "mode=on_delivery" in installed
    assert "完整可见对话" in installed and "逐字正文" in installed
    assert "个人记忆和普通项目只传" in installed
    assert change(host, "rollback")["status"] == "rolled_back"
    assert target(host).read_bytes() == prior
    assert auto(host)["status"] == "review_required"


@pytest.mark.parametrize("host", FILES)
def test_existing_delivery_rules_require_review_for_lookup(host, monkeypatch):
    with monkeypatch.context() as prior:
        prior.setattr(daily, "DAILY_VERSION", "0.3.4")
        prior.setattr(daily, "DAILY_GENERATION", 3)
        prior.setattr(
            daily, "DAILY_TEXT", daily.DAILY_TEXT.replace(daily.LOOKUP_RULES, "")
        )
        change(host)
    previous = target(host).read_bytes()
    assert auto(host)["status"] == "review_required"
    assert target(host).read_bytes() == previous
    assert change(host)["status"] == "applied"
    rules = target(host).read_text()
    assert rules.count(daily.LOOKUP_RULES) == 1
    assert rules.index(daily.LOOKUP_RULES) < rules.index(daily.DELIVERY_RULES)
    assert "daily_project_search" in daily.LOOKUP_RULES
    assert "for_edit=false" in daily.LOOKUP_RULES
    assert "delivery_role" in daily.DELIVERY_RULES
    assert change(host, "rollback")["status"] == "rolled_back"
    assert target(host).read_bytes() == previous


@pytest.mark.parametrize("host", agent_setup.EXPORT)
def test_plugin_alone_does_not_enable_delivery(host):
    files = agent_setup.plugin_files(host, resource=BINDING["resource"])
    skill = files["skills/openalong/SKILL.md"].decode()
    manifest = next(
        data for name, data in files.items() if name.endswith("/plugin.json")
    )
    assert "文稿" in json.loads(manifest)["description"]
    assert "最新稿" in skill.split("---")[1]
    assert "daily_project_search" in skill and "daily_project_read" in skill
    assert "安装或更新本技能不启用" in skill
    assert daily.DELIVERY_RULES.splitlines()[0].removeprefix("### ") in skill
    assert "project_append 绝不提交聊天全文" in skill
    assert "daily_project_submit" not in skill


@pytest.mark.parametrize("host", ["codex", "claude"])
def test_legacy_receipt_preserves_rules_until_new_review(host, monkeypatch):
    with monkeypatch.context() as patch:
        patch.setattr(daily, "DAILY_VERSION", "0.3.1")
        patch.setattr(daily, "DAILY_GENERATION", 1)
        patch.setattr(
            daily, "DAILY_TEXT", "## OpenAlong 日用\n\nPrevious instructions.\n"
        )
        change(host)
    previous = target(host).read_bytes()
    assert auto(host)["status"] == "review_required"
    assert target(host).read_bytes() == previous
    assert daily.PROJECT_RULES in call(host)["candidate"]
    assert change(host)["status"] == "applied"
    assert daily.PROJECT_RULES in target(host).read_text()
    assert "Previous instructions" not in target(host).read_text()


@pytest.mark.parametrize("host", FILES)
def test_one_target_preview_apply_repeat_remove(host, tmp_path):
    assert not list(tmp_path.iterdir())
    plan = call(host)
    assert plan["status"] == "unmanaged"
    assert plan["file"] == target(host).name
    assert plan["candidate"].count(daily.DAILY_TEXT) == 1
    assert "candidate" not in call(host, "status")
    assert auto(host)["status"] == "skipped_auto"
    assert not list(tmp_path.iterdir())
    assert change(host)["status"] == "applied"
    file = target(host)
    assert file.read_text() == plan["candidate"]
    assert all(not target(other).exists() for other in FILES if other != host)
    if host == "antigravity":
        assert file.read_text().startswith("---\ntrigger: always_on\n---\n")
    if host == "grok-build":
        assert file.read_text().startswith("---\nalwaysApply: true\n---\n")
        assert "Cursor" in plan["scope"]
    assert stat.S_IMODE(file.stat().st_mode) == 0o600
    assert stat.S_IMODE(receipt(host).stat().st_mode) == 0o600
    assert BINDING["publisher"] not in receipt(host).read_text()
    assert call(host)["loaded_version"] is None
    mtime = file.stat().st_mtime_ns
    assert change(host)["status"] == "already_current"
    assert file.stat().st_mtime_ns == mtime
    assert change(host, "remove")["status"] == "removed"
    assert not file.exists() and not receipt(host).exists()


@pytest.mark.parametrize("host", ["codex", "claude"])
def test_shared_file_retains_content_and_permissions(host):
    file = target(host)
    file.parent.mkdir()
    prefix = "个人指令\r\nOther instructions.".encode()
    file.write_bytes(prefix)
    file.chmod(0o700)
    plan = call(host)
    assert "Other instructions" not in str(plan) and str(file) not in str(plan)
    change(host)
    assert file.read_bytes().startswith(prefix)
    assert "Other instructions" not in receipt(host).read_text()
    assert stat.S_IMODE(file.stat().st_mode) == 0o700
    suffix = b"Added by user.\r\n"
    file.write_bytes(file.read_bytes() + suffix)
    change(host, "remove")
    assert file.read_bytes() == prefix + suffix
    assert stat.S_IMODE(file.stat().st_mode) == 0o700


@pytest.mark.parametrize("host", FILES)
def test_manual_template_requires_adoption_and_restores_exact_text(host):
    file = target(host)
    file.parent.mkdir(parents=True)
    original = daily.daily_template(host).encode()
    file.write_bytes(original)
    assert call(host)["status"] == "user_managed"
    assert change(host, "remove")["status"] == "not_managed"
    with pytest.raises(ValueError, match="adoption_required"):
        change(host)
    assert file.read_bytes() == original
    assert change(host, adopt=True)["status"] == "adopted"
    assert file.read_bytes() != original
    change(host, "remove")
    assert file.read_bytes() == original


@pytest.mark.parametrize("host", ["antigravity", "grok-build"])
def test_recognize_only_known_legacy_layout(host):
    header = daily.daily_template(host).split("<!--")[0]
    body = (
        "## OpenAlong 日用\nrecall_memory\nsave_memory / memory_id / version\n"
        "project_list + project_context\nproactive can_append automatic idempotency_key\n授权与回执\n"
    )
    if host == "grok-build":
        body += "requested or automatic\n"
    file = target(host)
    file.parent.mkdir(parents=True)
    file.write_text(header + body)
    assert change(host, adopt=True)["status"] == "adopted"
    change(host, "remove")
    assert file.read_text() == header + body
    file.write_text(header + body + "Unrelated additional rule.\n")
    assert call(host)["reason"] == "unknown_daily_file"
    with pytest.raises(ValueError, match="daily_conflict"):
        call(host, "apply", adopt=True, confirm=True)


@pytest.mark.parametrize(
    "existing",
    [
        "Other rules.\n<!-- OpenAlong daily start -->",
        "Use project_append in this directory.",
        daily.daily_template("codex") * 2,
        daily.daily_template("codex") + "Custom OpenAlong instructions.\n",
        daily.daily_template("codex", managed=True),
    ],
)
def test_ambiguous_or_lost_ownership_is_not_adopted(existing):
    file = target("codex")
    file.parent.mkdir()
    file.write_text(existing)
    assert call("codex")["status"] == "conflict"
    with pytest.raises(ValueError, match="daily_conflict"):
        call("codex", "apply", confirm=True, adopt=True)
    assert file.read_text() == existing


def test_native_confirmation_for_each_operation(monkeypatch, tmp_path):
    monkeypatch.setattr(daily.sys, "platform", "darwin")
    monkeypatch.setattr(daily, "_daily_confirm", REAL_CONFIRM)
    prompts = []

    def declined(cmd, **options):
        assert cmd[:2] == ["/usr/bin/osascript", "-e"]
        assert 'default button "取消"' in cmd[2] and "Cursor" in cmd[-1]
        assert "未签名" in cmd[-1] and str(tmp_path) not in cmd[-1]
        prompts.append(cmd[-1])
        return subprocess.CompletedProcess(cmd, 1, b"")

    monkeypatch.setattr(daily.subprocess, "run", declined)
    host = "grok-build"
    for kwargs in ({"plan_digest": call(host)["plan_digest"]}, {"confirm": True}):
        with pytest.raises(ValueError, match="confirm_current"):
            call(host, "apply", **kwargs)
    assert not prompts
    with pytest.raises(ValueError, match="declined"):
        change(host, publisher="")
    assert "完整可见对话和逐字正文" in prompts[-1]
    assert "单独授权" in prompts[-1]
    assert not list(tmp_path.iterdir())
    with monkeypatch.context() as m:
        m.setattr(daily, "_daily_confirm", lambda *args: True)
        change(host, publisher="")
        bump(monkeypatch)
        change(host, publisher="")
    for op in ("remove", "rollback"):
        with pytest.raises(ValueError, match="declined"):
            change(host, op, publisher="")
    assert len(prompts) == 3
    assert call(host, publisher="")["status"] == "managed"


def test_preview_revalidated_after_dialog_and_at_commit(monkeypatch):
    file = target("codex")
    file.parent.mkdir()
    file.write_text("Initial rules.\n")

    def edit(*args):
        file.write_text("Changed during confirmation.\n")
        return True

    with monkeypatch.context() as m:
        m.setattr(daily, "_daily_confirm", edit)
        with pytest.raises(ValueError, match="preview_changed"):
            change("codex")
    assert not receipt("codex").exists()
    assert file.read_text().startswith("Changed")
    replace = daily._daily_replace

    def race(*args):
        file.write_text("Last edit.\n")
        replace(*args)

    monkeypatch.setattr(daily, "_daily_replace", race)
    with pytest.raises(ValueError, match="preview_changed"):
        change("codex")
    assert file.read_text() == "Last edit.\n"
    assert not receipt("codex").exists()
    assert call("codex")["status"] == "unmanaged"
    monkeypatch.setattr(daily, "_daily_replace", replace)
    assert change("codex")["status"] == "applied"
    assert file.read_text().startswith("Last edit.\n")


@pytest.mark.parametrize("operation", ["remove", "rollback", "apply"])
def test_last_moment_unrelated_edit_preserves_previous_receipt(monkeypatch, operation):
    host = "claude"
    change(host)
    bump(monkeypatch)
    if operation == "rollback":
        change(host)
    original = receipt(host).read_bytes()
    replace = daily._daily_replace

    def edit(*args):
        with target(host).open("a") as out:
            out.write("A new local instruction.\n")
        replace(*args)

    with monkeypatch.context() as m:
        m.setattr(daily, "_daily_replace", edit)
        with pytest.raises(ValueError, match="preview_changed"):
            change(host, operation)
    assert receipt(host).read_bytes() == original
    assert not call(host)["pending"]
    change(host, operation)
    assert target(host).read_text().endswith("A new local instruction.\n")


@pytest.mark.parametrize("field", ["origin", "resource", "publisher"])
def test_binding_cannot_change_or_downgrade_to_unsigned(field):
    change("claude")
    with pytest.raises(ValueError, match="daily_conflict"):
        auto("claude", **{field: ""})
    assert call("claude", **{field: ""})["status"] == "conflict"


@pytest.mark.parametrize(
    "kind", ["file", "directory", "hardlink", "nonprivate", "receipt"]
)
def test_unsafe_targets_preserved(kind, tmp_path):
    file = target("codex")
    other = tmp_path / "unrelated"
    other.mkdir()
    original = other / file.name
    original.write_text("Unrelated.")
    if kind == "directory":
        file.parent.symlink_to(other)
    elif kind == "receipt":
        change("codex")
        receipt("codex").unlink()
        receipt("codex").symlink_to(original)
    else:
        file.parent.mkdir()
        if kind == "hardlink":
            file.hardlink_to(original)
        elif kind == "nonprivate":
            file.parent.chmod(0o777)
        else:
            file.symlink_to(original)
    assert call("codex")["status"] == "conflict"
    assert original.read_text() == "Unrelated."


def test_lock_is_exclusive():
    change("claude")
    with (
        daily.updates.update_lock(receipt("claude").with_suffix(".lock")),
        pytest.raises(ValueError, match="update_busy"),
    ):
        change("claude", "remove")


@pytest.mark.parametrize("after_target", [False, True])
def test_interruption_before_or_after_target_resumes_only_on_confirmed_write(
    monkeypatch, after_target
):
    def stop(*args):
        raise OSError("synthetic interruption")

    with monkeypatch.context() as m:
        m.setattr(daily, "_daily_finalize" if after_target else "_daily_replace", stop)
        with pytest.raises(OSError):
            change("claude")
    state = receipt("claude").read_bytes()
    assert call("claude")["pending"] and call("claude", "status")["pending"]
    assert target("claude").exists() == after_target
    assert receipt("claude").read_bytes() == state
    assert change("claude")["status"] == ("recovered" if after_target else "applied")
    assert call("claude")["status"] == "managed"
    assert not call("claude")["pending"]


def test_manual_rollback_pauses_until_explicit_reapply(monkeypatch):
    host = "codex"
    change(host)
    old = target(host).read_bytes()
    bump(monkeypatch)
    assert auto(host)["status"] == "applied"
    assert call(host)["can_rollback"]
    assert change(host, "rollback")["status"] == "rolled_back"
    assert target(host).read_bytes() == old
    assert call(host)["paused"]
    assert auto(host)["status"] == "skipped_auto"
    assert target(host).read_bytes() == old
    assert change(host)["status"] == "applied"
    assert not call(host)["paused"]


def test_cross_generation_review_is_visible_after_rollback(monkeypatch):
    host = "codex"
    change(host)
    bump(monkeypatch, generation=daily.DAILY_GENERATION + 1)
    change(host)
    change(host, "rollback")
    assert call(host)["paused"] and call(host)["status"] == "review_required"
    assert auto(host)["status"] == "review_required"


@pytest.mark.parametrize("host", FILES)
def test_automatic_requires_compatible_and_pristine_native_host(host, monkeypatch):
    change(host)
    before = target(host).read_bytes()
    with monkeypatch.context() as patch:
        bump(patch, generation=daily.DAILY_GENERATION + 1)
        assert call(host)["status"] == auto(host)["status"] == "review_required"
        assert target(host).read_bytes() == before
    bump(monkeypatch)
    if host in ("antigravity", "grok-build"):
        assert auto(host)["status"] == "skipped_auto"
    else:
        with pytest.raises(ValueError, match="automatic_updates_disabled"):
            auto(host, auto_allowed=lambda: False)
    assert target(host).read_bytes() == before
    target(host).write_bytes(before.replace(b"recall_memory", b"user_override"))
    with pytest.raises(ValueError, match="daily_conflict"):
        auto(host)
    assert call(host)["status"] == "conflict"


@pytest.mark.parametrize("v", ["0.3.1", daily.DAILY_VERSION])
def test_no_downgrade_or_same_version_different_bytes(monkeypatch, v):
    change("codex")
    bump(monkeypatch, version=v)
    assert auto("codex")["status"] == "skipped_auto"
    with pytest.raises(ValueError, match="version_conflict"):
        change("codex")


def test_auto_policy_rechecked_before_replace(monkeypatch):
    change("codex")
    file, state = target("codex"), receipt("codex")
    original = file.read_bytes(), state.read_bytes()
    bump(monkeypatch)
    choices = iter((True, False))
    with pytest.raises(ValueError, match="automatic_updates_disabled"):
        auto("codex", auto_allowed=lambda: next(choices))
    assert not call("codex")["pending"]
    assert original == (file.read_bytes(), state.read_bytes())


def test_edited_shared_document_retains_only_original_range(monkeypatch):
    file = target("claude")
    file.parent.mkdir()
    manual = daily.daily_template("claude").replace("## OpenAlong 日用", "custom")
    file.write_text("Unrelated first line.\n" + manual + "Unrelated last line.\n")
    change("claude", adopt=True)
    file.write_text(file.read_text().replace("last line", "new text"))
    bump(monkeypatch, generation=daily.DAILY_GENERATION + 1)
    assert "Updated guidance." in call("claude")["change"]
    assert change("claude")["status"] == "applied"
    assert "Unrelated" not in receipt("claude").read_text()
    change("claude", "remove")
    assert (
        file.read_text() == "Unrelated first line.\n" + manual + "Unrelated new text.\n"
    )


def test_interrupted_remove_recovery_handles_deleted_target(monkeypatch):
    change("antigravity")
    with monkeypatch.context() as m:

        def stop(*args):
            raise OSError("synthetic interruption")

        m.setattr(daily, "_daily_finalize", stop)
        with pytest.raises(OSError):
            change("antigravity", "remove")
    assert not target("antigravity").exists()
    assert call("antigravity")["pending"]
    assert change("antigravity", "remove")["status"] == "recovered"
    assert not receipt("antigravity").exists()


def test_preview_cannot_be_reused_for_another_target_or_candidate(
    monkeypatch, tmp_path
):
    digest = call("codex")["plan_digest"]
    with pytest.raises(ValueError, match="confirm_current"):
        call("claude", "apply", plan_digest=digest, confirm=True)
    with monkeypatch.context() as m:
        m.setenv("CODEX_HOME", str(tmp_path / "other"))
        with pytest.raises(ValueError, match="confirm_current"):
            call("codex", "apply", plan_digest=digest, confirm=True)
    bump(monkeypatch)
    with pytest.raises(ValueError, match="confirm_current"):
        call("codex", "apply", plan_digest=digest, confirm=True)
    assert not list(tmp_path.iterdir())
