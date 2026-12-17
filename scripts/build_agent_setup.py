"""Build the same credential-free installer files distributed by the website."""

import argparse
import hashlib
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

from personal_open_platform.hub.agent_setup import VERSION
from personal_open_platform.hub.setup_site import release

ROOT = Path(__file__).resolve().parents[1]


def build(target, resource):
    files = release(resource)
    files["LICENSE"] = (ROOT / "LICENSE").read_bytes()
    files["README.md"] = (ROOT / "docs/openalong-agent-install.md").read_bytes()
    files["README.md"] += f"\n\nMCP URL: `{resource}`\n".encode()
    files["SHA256SUMS"] = "".join(
        f"{hashlib.sha256(data).hexdigest()}  {name}\n"
        for name, data in sorted(files.items())
    ).encode()
    target.mkdir(exist_ok=True, parents=True)
    bundle = target / f"OpenAlong-{VERSION}.zip"
    with ZipFile(bundle, "w") as archive:
        for name, data in sorted(files.items()):
            archive.writestr(ZipInfo(name), data, compress_type=ZIP_DEFLATED)
    return bundle


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--resource", required=True, help="Full HTTPS MCP URL ending in /mcp/"
    )
    args = parser.parse_args()
    print(build(ROOT / "dist", args.resource))
