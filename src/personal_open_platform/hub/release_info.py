"""Read-only view of the running build and its separately signed distribution."""

import os
import tomllib
from datetime import UTC, datetime
from functools import lru_cache
from importlib import metadata
from pathlib import Path

from . import agent_setup, plugin_update

RELEASE_HEADER = "OpenAlong-Release"
NOTES = (
    "支持本地插件检查更新、按实例管理信任，并区分安装与加载状态。"
    "新增记忆与项目的静态保护、删除、恢复及诊断审计。"
    "旧安装需从原实例手动更新一次，旧库由维护者先验证恢复材料并安排迁移。"
    "出现新写入后仅能回退到兼容版本。"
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
