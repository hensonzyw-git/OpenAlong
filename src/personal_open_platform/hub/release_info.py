"""Read-only view of the running build and its separately signed distribution."""

import os
import tomllib
from datetime import UTC, date, datetime
from functools import lru_cache
from importlib import metadata
from pathlib import Path

from . import plugin_update

RELEASE_HEADER = "OpenAlong-Release"
NOTES = (
    "Codex 现在能识别 OpenAlong 独立连接的项目回执。各连接分别核对权限和提交。"
    "此次 Hook 匹配范围有变化，需手动升级并在 Codex 中重新审阅。"
    "Codex 的三个 Hook 由独立本地组件提供，普通兼容升级保留已审阅的组件。"
    "从单包迁移时请先核对变化，确认后手动更新，再到 Codex 审阅新来源。"
    "Hook 或权限发生变化仍需本人确认。第四代日用规则只更新版本标记，正文未变。"
    "Codex 和 Claude Code 在新会话检查更新，随包桥接也能在通信时发现新版。"
    "已选自动安装的兼容端会更新插件，并补齐同代托管规则。其他端按安装说明导入或刷新。"
    "首次托管、跨代升级和 Hook 信任仍需本人确认。仅升级插件保留个人指令。"
    "0.1.0 插件需从原实例手动升级一次。此前的账号和连接权限不变。"
    "官方实例的日常项目仍仅限实例所有者试用。旧库启用前须停写并升级存储。"
)


def _version():
    # Resolve by the import package to cover distributions with a different public name.
    package = __package__.split(".")[0]
    manifest = Path(__file__).resolve().parents[3] / "pyproject.toml"
    if (
        manifest.is_file()
        and manifest.parent.joinpath("src", package).resolve()
        == Path(__file__).resolve().parents[1]
    ):
        project = tomllib.loads(manifest.read_text("utf-8"))["project"]
        try:
            installed = metadata.version(project["name"])
        except metadata.PackageNotFoundError:
            return project["version"]
        if installed != project["version"]:
            raise ValueError("refresh_installed_build_metadata")
        return installed
    found = metadata.packages_distributions().get(package, [])
    if len(found) != 1:
        raise ValueError("missing_or_ambiguous_build_metadata")
    return metadata.version(found[0])


PRODUCT_VERSION = _version()


def release_date(issued):
    return datetime.fromtimestamp(issued, UTC).date().isoformat()


# Public summaries only. A publisher's full notes belong in the Console.
PUBLIC_SUMMARIES = {
    "0.3.12": (
        "Codex 现在能核对独立连接的项目回执。请手动升级并在 Codex 中重新审阅 Hook。",
        (
            "Codex now checks project receipts separately for each connection. "
            "Update manually and review the changed hooks in Codex."
        ),
    ),
    "0.3.11": (
        "Codex 的三个 Hook 已拆分到独立组件。首次迁移需手动确认并审阅新来源，后续兼容升级保留原组件。",
        (
            "Codex now keeps its three hooks in a separate component. Confirm the first "
            "migration and review the new source. Compatible updates keep the component in place."
        ),
    ),
    "0.3.10": (
        "服务、插件和日用规则统一版本号。已开启自动更新的 Codex 和 Claude Code 可在新会话跟进，规则跨代仍需确认。",
        (
            "One version now covers the server, plugins and daily rules. Codex and Claude Code "
            "can update on session start when enabled. New rule behavior still requires confirmation."
        ),
    ),
    "0.3.9": (
        "在已授权的连接上，可以按主题找回日常文稿和配套材料。跨端找稿无需开启自动提交。",
        (
            "Search for drafts and supporting material by topic on authorized connections. "
            "You can retrieve drafts across devices without enabling automatic submission."
        ),
    ),
    "0.3.8": (
        "官方实例仅允许实例所有者开启日常项目。普通项目和邀请不受影响。",
        (
            "Only the instance owner can enable Daily Projects on the official service. "
            "Regular projects and invitations are unchanged."
        ),
    ),
    "0.3.7": (
        "日常项目限个人试用。你可以在单独授权的连接之间接着改稿。默认关闭。",
        (
            "Daily Projects is in a limited personal trial. Continue editing drafts across "
            "connections you authorize individually. The feature is off by default."
        ),
    ),
    "0.3.6": (
        "支持这项功能的客户端可以按记录号找回已保存的提案，并提示交付稿改了哪些内容。",
        (
            "Clients that support this feature can retrieve a saved proposal by its record ID "
            "and flag changes in the final draft."
        ),
    ),
    "0.3.5": (
        "连接续期时，服务端合并了权限查询，减少等待。授权和撤销方式不变。",
        (
            "The server now checks permissions in fewer requests when renewing a connection. "
            "You can grant and revoke access as before."
        ),
    ),
    "0.3.4": (
        "交接项目时，助手会逐项核对提案要求和限制。保存结果不明确时，助手会先查原记录，避免重复提交。",
        (
            "Assistants check proposal requirements and constraints during handoffs. "
            "If a save is unconfirmed, they check the original record to avoid duplicate submissions."
        ),
    ),
    "0.3.3": (
        "没有代码仓库时，也可以直接说出项目名来继续工作，前提是只有一个匹配的项目。",
        "You can pick up work without a repository by naming a project that matches exactly one entry.",
    ),
    "0.3.2": (
        "即使只讨论方案，助手也会在交付前逐项核对提案和修改。升级到第二代日用规则需要你确认。",
        (
            "Assistants now check proposals and revisions even when a conversation produces no code. "
            "Updating to the second generation of daily rules requires your confirmation."
        ),
    ),
    "0.3.1": (
        "六款客户端共用一句安装和更新提示词，每次只处理你正在使用的客户端。",
        (
            "One prompt now handles setup and updates across six clients. "
            "It only changes the client you’re using."
        ),
    ),
    "0.3.0": (
        (
            "本地插件可以检查更新，并区分已安装和已加载的版本。存储的记忆和项目内容增加了加密保护。"
            "使用 0.1.0 插件时，需从原实例手动升级一次。"
        ),
        (
            "The plugin can check for updates and show which version is installed and which is loaded. "
            "Stored memories and project content are now encrypted. "
            "Plugin 0.1.0 needs a one-time manual update from your original instance."
        ),
    ),
}


def public_changelog(release):
    """Project an instance-verified release into public rows without changing the cache."""
    if not matches_release(release):
        return []

    versions = {PRODUCT_VERSION: release_date(release["issued"])}
    current = plugin_update.version_tuple(PRODUCT_VERSION)
    for row in release["history"]:
        version, day = row["version"], row["date"]
        if plugin_update.version_tuple(version) >= current:
            continue
        try:
            if date.fromisoformat(day).isoformat() == day:
                versions.setdefault(version, day)
        except ValueError:
            continue

    rows = []
    for version in sorted(versions, key=plugin_update.version_tuple, reverse=True):
        zh, en = PUBLIC_SUMMARIES.get(
            version,
            (
                "登录后可在控制台查看完整更新说明。",
                "Sign in to read the full release notes in the Console.",
            ),
        )
        rows.append({"version": version, "date": versions[version], "zh": zh, "en": en})
    return rows


@lru_cache(maxsize=4)
def distribution(path):
    """Public, immutable publisher output. Only load the fixed, verified file list."""
    root = Path(path)
    objects = {key: (root / key).read_bytes() for key in plugin_update.UPDATE_METADATA}
    claim = plugin_update.unique_json(objects["trust.json"])
    trust = plugin_update.verify_trust(
        objects["trust.json"],
        objects["trust.sig"],
        objects["root.pem"].decode("ascii"),
        claim["origin"],
        claim["resource"],
    )
    release = plugin_update.verify_release(
        objects["release.json"], objects["release.sig"], trust
    )
    files = {
        name: (root / release["package"] / name).read_bytes()
        for name in plugin_update.UPDATE_FILES
    }
    if plugin_update.describe_assets(files) != release["files"]:
        raise ValueError("invalid_release_assets")
    return release, objects, files


def matches_release(item):
    return bool(item) and item.get("product") == item.get("package") == PRODUCT_VERSION


def release_info(*, resource=None, origin=None):
    path = os.environ.get("OPENALONG_RELEASE_DIR")
    item = distribution(path)[0] if path else {}
    released = (
        matches_release(item)
        and (resource is None or item["resource"] == resource)
        and (origin is None or item["origin"] == origin)
    )
    return {
        "product_version": PRODUCT_VERSION,
        "package_version": item.get("package", PRODUCT_VERSION),
        "released": released,
        "published_version": item.get("product"),
        "published_at": release_date(item["issued"]) if item else None,
        "notes": item["notes"] if released else NOTES,
        "history": item.get("history", []),
        "sequence": item.get("sequence") if released else None,
    }
