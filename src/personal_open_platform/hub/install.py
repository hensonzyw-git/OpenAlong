"""Manage a chosen entry of a Claude Code project's .mcp.json. Never run it."""

import argparse
import json
import os
import re
import sys
from pathlib import Path
from tempfile import NamedTemporaryFile

from .mcp import trusted_url
from .store import digest, encode


def config(*, script=None, url=None, token_env=None):
    if (
        script
        and script.is_file()
        and script.suffix == ".py"
        and not url
        and not token_env
    ):
        return {
            "type": "stdio",
            "command": sys.executable,
            "args": [str(script.resolve())],
        }
    if url and not script:
        trusted_url(url, allow_loopback_http=True)
        item = {"type": "http", "url": url}
        if token_env:
            if not re.fullmatch("[A-Z_][A-Z0-9_]{0,80}", token_env):
                raise ValueError("Expected an environment variable name")
            item["headers"] = {"Authorization": "Bearer $" + "{" + token_env + "}"}
        return item
    raise ValueError("Choose a reviewed local Python script or an MCP URL")


def change(project, action, name, item=None, previous=None):
    path = project / ".mcp.json"
    if path.is_symlink() or not re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", name):
        raise ValueError("Check target and entry name")
    raw = path.read_bytes() if path.exists() else None
    root = json.loads(raw) if raw is not None else {}
    entries = root.setdefault("mcpServers", {})
    current = digest(encode(entries[name])) if name in entries else None
    if action == "status":
        return current
    if action == "install":
        if current:
            raise ValueError("This entry already exists")
    elif not current or previous != current:
        raise ValueError("Entry changed or missing. Check its configuration first")
    if action == "remove":
        del entries[name]
    elif action in ("install", "update") and item:
        entries[name] = item
    else:
        raise ValueError("Missing configuration")
    with NamedTemporaryFile(dir=project, delete=False, mode="w", encoding="utf8") as f:
        json.dump(root, f, indent=2, ensure_ascii=False)
        f.write("\n")
    tmp = Path(f.name)
    try:
        if path.is_symlink() or raw != (path.read_bytes() if path.exists() else None):
            raise ValueError("Project config changed during update")
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)
    return digest(encode(item)) if item else None


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("action", choices=["install", "status", "update", "remove"])
    p.add_argument("name")
    p.add_argument("--project", type=Path, required=True)
    p.add_argument("--previous", help="fingerprint printed on installation or update")
    p.add_argument("--script", type=Path)
    p.add_argument("--url")
    p.add_argument("--token-env")
    args = p.parse_args()
    try:
        item = None
        if args.action in ("install", "update"):
            item = config(script=args.script, url=args.url, token_env=args.token_env)
        print(
            change(args.project, args.action, args.name, item, args.previous)
            or "absent"
        )
    except (OSError, ValueError) as exc:
        p.error(str(exc))
