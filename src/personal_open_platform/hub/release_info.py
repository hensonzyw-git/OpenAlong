"""Read-only view of the running build and its separately signed distribution."""

import os
import tomllib
from datetime import UTC, date, datetime
from functools import lru_cache
from importlib import metadata
from pathlib import Path

from . import agent_setup, daily_rules, plugin_update

RELEASE_HEADER = "OpenAlong-Release"
NOTES = (
    "在已授权的连接上，可以按主题找回日常文稿，查看主稿和配套材料。"
    "搜索覆盖标题、文件名和正文。只找稿无需授权提交或查看过程，也无需开启主动记录。"
    "多稿交付可以标注文件用途。证据不足时，助手应列出候选供你核对。"
    "官方实例仅允许实例所有者开启日常项目，其他成员和邀请不变。"
    "成稿后，助手可提交本次完整可见对话和可编辑正文，其他已授权连接可接着修改。"
    "助手可能漏交，请以回读结果为准。账号和连接默认关闭，需本人分别授权。未启用付费整理。"
    "旧实例启用日常项目前需暂停写入并升级存储，升级后不能直接切回旧程序。"
    f"插件 {agent_setup.VERSION} 和日用规则 {daily_rules.DAILY_VERSION} 分开更新。"
    "第四代规则增加了只读找稿，升级须本人确认，单独升级插件不会启用。"
    "首次添加或接管日用规则需本人确认，仅升级插件保留个人指令。"
    "记忆与项目沿用账号授权，需本人完成的登录、导入和 Hook 审阅按端提示。"
    "0.1.0 插件需从原实例手动升级一次，已启用的兼容自动更新保留原选择。"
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
    if not release or release["product"] != PRODUCT_VERSION:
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
        if version == PRODUCT_VERSION == "0.3.6" and release["package"] == "0.3.4":
            zh += "已装 0.3.4 插件的用户无需升级。"
            en += " If you have plugin 0.3.4, no update is needed."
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


def release_info():
    path = os.environ.get("OPENALONG_RELEASE_DIR")
    item = distribution(path)[0] if path else {}
    released = item.get("product") == PRODUCT_VERSION
    return {
        "product_version": PRODUCT_VERSION,
        "package_version": item.get("package", agent_setup.VERSION),
        "released": released,
        "published_version": item.get("product"),
        "published_at": release_date(item["issued"]) if item else None,
        "notes": item["notes"] if released else NOTES,
        "history": item.get("history", []),
        "sequence": item.get("sequence"),
    }
