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
    "项目交接时，逐项核对提案的交付要求、共同限制和提议状态。未核实作者时标明记录来源。"
    "遇到内部错误或回执不明时先查原记录，不重发。日用规则沿用 0.3.2（代际 2），从旧代际升级需本人重新确认。"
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
