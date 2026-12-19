"""Build the same credential-free installer files distributed by the website."""

import argparse
import hashlib
import os
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

from personal_open_platform.hub.agent_setup import VERSION
from personal_open_platform.hub.daily_rules import DAILY_VERSION
from personal_open_platform.hub.release_info import PRODUCT_VERSION, distribution
from personal_open_platform.hub.setup_site import (
    all_assets,
    manual_markdown,
    setup_prompt,
)

ROOT = Path(__file__).resolve().parents[1]


def build(target, origin, resource):
    directory = os.environ.get("OPENALONG_RELEASE_DIR")
    if directory:
        item, metadata, signed = distribution(directory)
        if (item["origin"], item["resource"]) != (origin, resource):
            raise ValueError("wrong_release_instance")
        if item["package"] != VERSION:
            raise ValueError("installer_guide_version_mismatch")
        trust = "Root SHA-256 " + hashlib.sha256(metadata["root.pem"]).hexdigest()
        files, package = dict(signed), item["package"]
    else:
        files, package = all_assets(origin, resource, ""), VERSION
        trust = "未配置签名，仅支持手动安装"
    files["LICENSE"] = (ROOT / "LICENSE").read_bytes()
    readme = (ROOT / "docs/openalong-agent-install.md").read_text("utf-8")
    title, body = readme.split("\n", 1)
    files["README.md"] = (
        f"{title}\n\n服务构建 {PRODUCT_VERSION} · 安装包 {package} · 规则 {DAILY_VERSION}\n\n"
        f"{origin} · MCP {resource} · {trust}\n\n> {setup_prompt(origin, True)}\n"
        f"{body}\n## 当前端的手动配置内容\n\n{manual_markdown(resource, True)}\n"
    ).encode()
    files["SHA256SUMS"] = "".join(
        f"{hashlib.sha256(data).hexdigest()}  {name}\n"
        for name, data in sorted(files.items())
    ).encode()
    target.mkdir(exist_ok=True, parents=True)
    bundle = target / f"OpenAlong-{package}.zip"
    with ZipFile(bundle, "w") as archive:
        for name, data in sorted(files.items()):
            archive.writestr(ZipInfo(name), data, compress_type=ZIP_DEFLATED)
    return bundle


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--origin", required=True, help="HTTPS website origin")
    parser.add_argument(
        "--resource", required=True, help="Full HTTPS MCP URL ending in /mcp/"
    )
    args = parser.parse_args()
    print(build(ROOT / "dist", args.origin, args.resource))
