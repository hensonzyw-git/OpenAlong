"""Build the same credential-free installer files distributed by the website."""

import argparse
import hashlib
import os
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

from personal_open_platform.hub.agent_setup import VERSION
from personal_open_platform.hub.release_info import distribution
from personal_open_platform.hub.setup_site import all_assets

ROOT = Path(__file__).resolve().parents[1]


def build(target, origin, resource):
    directory = os.environ.get("OPENALONG_RELEASE_DIR")
    if directory:
        item, _, signed = distribution(directory)
        if (item["origin"], item["resource"]) != (origin, resource):
            raise ValueError("wrong_release_instance")
        files, package = dict(signed), item["package"]
    else:
        files, package = all_assets(origin, resource, ""), VERSION
    files["README.md"] = (ROOT / "docs/openalong-agent-install.md").read_bytes()
    files["LICENSE"] = (ROOT / "LICENSE").read_bytes()
    files["README.md"] += f"\n\nWebsite `{origin}` · MCP `{resource}`\n".encode()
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
