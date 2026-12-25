"""Offline publisher. Keep private keys outside the immutable public output tree."""

import argparse
import io
import os
import time
import zipfile
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from personal_open_platform.hub import agent_setup, daily_rules
from personal_open_platform.hub import plugin_update as update
from personal_open_platform.hub.release_info import NOTES, PRODUCT_VERSION, release_date
from personal_open_platform.hub.setup_site import all_assets


def public(key):
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size != 3072:
        raise ValueError("requires_rsa_3072")
    return key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("ascii")


def sign(key, record):
    raw = update.canonical(record)
    return raw, key.sign(raw, padding.PKCS1v15(), hashes.SHA256())


def write_set(target, files):
    target.mkdir(parents=True, exist_ok=False)
    for name, data in files.items():
        path = target / name
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as out:
            out.write(data)


def trust_set(
    root, origin, resource, keys, revoked, number, issued, expires, *, prior=None
):
    """Only this operation needs the offline root. Export no private material."""
    pem = public(root.public_key())
    if prior is None:
        if number != 1:
            raise ValueError("previous_trust_required")
    else:
        raw = (prior / "trust.json").read_bytes()
        # An expired list still binds historical revocations. Authenticate it
        # at its original issuance time, using the current pinned root.
        previous = update.verify_trust(
            raw,
            (prior / "trust.sig").read_bytes(),
            pem,
            origin,
            resource,
            at=update.unique_json(raw)["issued"],
        )
        if number != previous["trust_version"] + 1 or issued < previous["issued"]:
            raise ValueError("invalid_trust_sequence")
        if not set(previous["revoked"]) <= set(revoked):
            raise ValueError("trust_revocation_rollback")
    descriptor = {
        "format": "openalong-trust/1",
        "issued": issued,
        "expires": expires,
        "origin": origin,
        "resource": resource,
        "trust_version": number,
        "keys": {
            update.fingerprint(public(k)): {"pem": public(k), "use": "release"}
            for k in keys
        },
        "revoked": sorted(set(revoked)),
    }
    data, signature = sign(root, descriptor)
    update.verify_trust(data, signature, pem, origin, resource)
    return {"root.pem": pem.encode(), "trust.json": data, "trust.sig": signature}


def verify_versions(assets, resource):
    """Verify final bytes before signing, including the manually imported plugins."""
    script = assets["openalong.py"]
    values = agent_setup.source_values(script)
    bridge = io.BytesIO(assets[agent_setup.CONNECTOR])
    if not (
        PRODUCT_VERSION
        == agent_setup.VERSION
        == daily_rules.DAILY_VERSION
        == values.get("VERSION")
        == values.get("DAILY_VERSION")
        and agent_setup.bridge_origin(bridge) == (resource, PRODUCT_VERSION)
        and values.get("HOOK_REVISION") == agent_setup.HOOK_REVISION
        and values.get("HOOK_CODE")
        == agent_setup.build_hook_program(values["WEB"], resource, values["ROOT_PEM"])
        and values.get("CONNECTOR_SHA256")
        == update.sha256_hex(assets[agent_setup.CONNECTOR])
    ):
        raise ValueError("release_version_mismatch")
    for host in agent_setup.EXPORT:
        with zipfile.ZipFile(io.BytesIO(assets[f"openalong-{host}.zip"])) as bundle:
            names = bundle.namelist()
            if host == "codex":
                expected = agent_setup.marketplace(
                    host, script=script, resource=resource
                )
                if sorted(names) != sorted(expected) or any(
                    bundle.read(path) != body for path, body in expected.items()
                ):
                    raise ValueError("release_version_mismatch")
                plugin = "plugins/openalong/.codex-plugin/plugin.json"
            else:
                (plugin,) = (name for name in names if name.endswith("/plugin.json"))
            if (
                update.unique_json(bundle.read(plugin))["version"] != PRODUCT_VERSION
                or bundle.read(str(Path(plugin).parent.parent / "openalong.py"))
                != script
            ):
                raise ValueError("release_version_mismatch")
            if host != "qwenwork":
                (market,) = (
                    name for name in names if name.endswith("/marketplace.json")
                )
                entries = update.unique_json(bundle.read(market))["plugins"]
                if (
                    len(entries) != (2 if host == "codex" else 1)
                    or entries[0]["version"] != PRODUCT_VERSION
                ):
                    raise ValueError("release_version_mismatch")


def make_release(
    trust_files,
    trusted_root,
    signer,
    number,
    issued,
    expires,
    *,
    prior=None,
    notes=NOTES,
    security=False,
    minimum="0.1.0",
    permissions=None,
    hooks=None,
):
    root = trust_files["root.pem"].decode("ascii")
    if update.fingerprint(root) != trusted_root:
        raise ValueError("verify_root_fingerprint")
    claim = update.unique_json(trust_files["trust.json"])
    origin, resource = claim["origin"], claim["resource"]
    trust = update.verify_trust(
        trust_files["trust.json"], trust_files["trust.sig"], root, origin, resource
    )
    kid = update.fingerprint(public(signer.public_key()))
    assets = all_assets(origin, resource, root)
    verify_versions(assets, resource)
    files = update.describe_assets(assets)
    item = {
        "format": "openalong-release/1",
        "origin": origin,
        "resource": resource,
        "issued": issued,
        "expires": expires,
        "sequence": number,
        "key_id": kid,
        "product": PRODUCT_VERSION,
        "package": agent_setup.VERSION,
        "targets": update.UPDATE_TARGETS,
        "files": files,
        "bundle": update.sha256_hex(update.canonical(files)),
        "permissions": permissions or update.UPDATE_SCOPE,
        "hooks": hooks or ["SessionStart", "PostToolUse", "Stop"],
        "security": security,
        "min_package": minimum,
        "protocol": ["2025-03-26", "2025-06-18", "2025-11-25"],
        "storage": ["legacy-migration", "1"],
        "notes": notes,
        "history": [],
    }
    if prior is None:
        if number != 1:
            raise ValueError("previous_release_required")
    else:
        previous = {
            name: (prior / name).read_bytes() for name in update.UPDATE_METADATA
        }
        at = update.unique_json(previous["release.json"])["issued"]
        old_trust = update.verify_trust(
            previous["trust.json"], previous["trust.sig"], root, origin, resource, at=at
        )
        old = update.verify_release(
            previous["release.json"], previous["release.sig"], old_trust, at=at
        )
        if (
            trust["trust_version"] < old_trust["trust_version"]
            or (
                trust["trust_version"] == old_trust["trust_version"]
                and previous["trust.json"] != trust_files["trust.json"]
            )
            or not set(old_trust["revoked"]) <= set(trust["revoked"])
        ):
            raise ValueError("trust_rollback_or_equivocation")
        if number != old["sequence"] + 1 or issued < old["issued"]:
            raise ValueError("invalid_release_sequence")
        for name in ("package", "product"):
            if update.version_tuple(item[name]) < update.version_tuple(old[name]):
                raise ValueError("release_downgrade")
        if item["package"] == old["package"] and any(
            old[k] != item[k] for k in ("bundle", "permissions", "hooks")
        ):
            raise ValueError("same_version_different_bundle")
        item["history"] = list(old["history"])
        if old["product"] != item["product"]:
            item["history"].append(
                {
                    "version": old["product"],
                    "date": release_date(old["issued"]),
                    "notes": old["notes"],
                }
            )
    raw, signature = sign(signer, item)
    update.verify_release(raw, signature, trust)
    return {
        **{k: trust_files[k] for k in ("root.pem", "trust.json", "trust.sig")},
        "release.json": raw,
        "release.sig": signature,
        **{item["package"] + "/" + name: data for name, data in assets.items()},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    trust = sub.add_parser("trust")
    trust.add_argument("--origin", required=True)
    trust.add_argument("--resource", required=True)
    trust.add_argument("--allow-key", action="append", type=Path, default=[])
    trust.add_argument("--revoke", action="append", default=[])
    release = sub.add_parser("release")
    release.add_argument("--trust", type=Path, required=True)
    release.add_argument("--root-fingerprint", required=True)
    release.add_argument("--notes", type=Path, required=True)
    release.add_argument("--security", action="store_true")
    release.add_argument("--minimum", required=True)
    release.add_argument("--permission", action="append", required=True)
    release.add_argument("--hook", action="append", required=True)
    for command in (trust, release):
        command.add_argument("--previous", type=Path)
        command.add_argument("--key", type=Path, required=True)
        command.add_argument("--number", type=int, required=True)
        command.add_argument("--expires", type=int, required=True)
        command.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    info = args.key.stat()
    if args.key.is_symlink() or info.st_uid != os.getuid() or info.st_mode & 0o077:
        parser.error("private signing key required")
    key = serialization.load_pem_private_key(args.key.read_bytes(), password=None)
    sequence = (args.number, int(time.time()), args.expires)
    if args.action == "trust":
        keys = [
            serialization.load_pem_public_key(p.read_bytes()) for p in args.allow_key
        ]
        result = trust_set(
            key,
            args.origin,
            args.resource,
            keys,
            args.revoke,
            *sequence,
            prior=args.previous,
        )
    else:
        records = {
            name: (args.trust / name).read_bytes()
            for name in ("root.pem", "trust.json", "trust.sig")
        }
        result = make_release(
            records,
            args.root_fingerprint,
            key,
            *sequence,
            prior=args.previous,
            notes=args.notes.read_text().strip(),
            security=args.security,
            minimum=args.minimum,
            permissions=args.permission,
            hooks=args.hook,
        )
    write_set(args.output, result)
    print("Root SHA-256", update.sha256_hex(result["root.pem"]))


if __name__ == "__main__":
    main()
