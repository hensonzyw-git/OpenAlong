"""Portable client verification and local update state, also bundled into openalong.py.

Use only Python 3.11 standard library here. Signers never run inside either client
or server. Network input selects neither a path on this machine nor a command.
"""

import hashlib
import http.client
import json
import os
import re
import stat
import subprocess
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlsplit

UPDATE_FILES = (
    "openalong.py",
    "openalong_connect.pyz",
    "openalong-codex.zip",
    "openalong-claude.zip",
    "openalong-workbuddy.zip",
    "openalong-qwenwork.zip",
)
UPDATE_METADATA = ("root.pem", "trust.json", "trust.sig", "release.json", "release.sig")
UPDATE_TARGETS = ["codex/existing", "codex/bridge", "claude/existing", "claude/bridge"]
UPDATE_SCOPE = ["local-plugin", "project-hooks", "existing-or-stdio"]
MAX_COMPONENT = 2 * 1024 * 1024
MAX_RECORD = 128 * 1024
SYSTEM_OPENSSL = Path("/usr/bin/openssl")


def check_field(condition, code="invalid_release_metadata"):
    if not condition:
        raise ValueError(code)


def version_tuple(value):
    check_field(
        isinstance(value, str)
        and re.fullmatch(r"(?:0|[1-9][0-9]{0,7})(?:\.(?:0|[1-9][0-9]{0,7})){2}", value),
        "invalid_version",
    )
    return tuple(map(int, value.split(".")))


def sha256_hex(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(data):
    return json.dumps(
        data, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode()


def unique_json(raw):
    def fields(items):
        record = dict(items)
        check_field(len(record) == len(items), "duplicate_release_field")
        return record

    obj = json.loads(raw.decode("utf-8"), object_pairs_hook=fields)
    check_field(isinstance(obj, dict))
    return obj


def validate_origins(web, resource):
    for origin, suffix in ((web, ""), (resource, "/mcp/")):
        parsed = urlsplit(origin)
        check_field(
            parsed.hostname
            and re.fullmatch(r"[a-z0-9.-]+(?::[0-9]{1,5})?", parsed.netloc)
            and (parsed.port is None or parsed.port > 0)
            and origin == "https://" + parsed.netloc + suffix,
            "invalid_update_origin",
        )


def fingerprint(pem):
    check_field(
        isinstance(pem, str)
        and re.fullmatch(
            r"-----BEGIN PUBLIC KEY-----\n[A-Za-z0-9+/=\n]{500,700}\n-----END PUBLIC KEY-----\n",
            pem,
        ),
        "invalid_publisher_key",
    )
    return sha256_hex(pem.encode("ascii"))


def system_verify(pem, payload, signature):
    """Verify the exact transmitted bytes with a fixed OS binary and no inherited config."""
    fingerprint(pem)
    check_field(len(signature) == 384 and 0 < len(payload) <= MAX_RECORD)
    exe = SYSTEM_OPENSSL
    try:
        for path in (exe, *exe.parents):
            info = path.lstat()
            check_field(
                info.st_uid == 0
                and not info.st_mode & 0o022
                and not stat.S_ISLNK(info.st_mode),
                "untrusted_system_verifier",
            )
        check_field(exe.is_file(), "untrusted_system_verifier")
        with tempfile.TemporaryDirectory() as tmp:
            key, sig = Path(tmp) / "key.pem", Path(tmp) / "signature"
            key.write_bytes(pem.encode("ascii"))
            sig.write_bytes(signature)

            def run(*args):
                return subprocess.run(
                    [str(exe), *args],
                    input=payload,
                    capture_output=True,
                    timeout=5,
                    check=True,
                    cwd=tmp,
                    env={"LC_ALL": "C", "OPENSSL_CONF": os.devnull},
                ).stdout

            description = run("rsa", "-pubin", "-in", str(key), "-text", "-noout")
            check_field(b"3072 bit" in description, "invalid_publisher_key")
            run("dgst", "-sha256", "-verify", str(key), "-signature", str(sig))
    except subprocess.CalledProcessError:
        raise ValueError("invalid_release_signature") from None
    except (OSError, subprocess.TimeoutExpired):
        raise ValueError("system_verifier_unavailable") from None


def verify_record(raw, signature, key, origin, resource, kind, *, at=None):
    system_verify(key, raw, signature)
    data = unique_json(raw)
    common = {"format", "issued", "expires", "origin", "resource"}
    required = (
        {"trust_version", "keys", "revoked"}
        if kind == "trust"
        else {
            "sequence",
            "key_id",
            "product",
            "package",
            "targets",
            "files",
            "bundle",
            "permissions",
            "hooks",
            "min_package",
            "security",
            "protocol",
            "storage",
            "notes",
            "history",
        }
    )
    check_field(
        set(data) == common | required and data["format"] == "openalong-" + kind + "/1"
    )
    check_field(
        data["origin"] == origin and data["resource"] == resource,
        "wrong_release_instance",
    )
    moment = int(time.time()) if at is None else at
    check_field(
        type(data["issued"]) is int
        and type(data["expires"]) is int
        and 0 < data["issued"] <= moment < data["expires"],
        "release_expired_or_premature",
    )
    number = data["trust_version" if kind == "trust" else "sequence"]
    check_field(type(number) is int and 0 < number < 2**63)
    return data


def verify_trust(raw, signature, root, web, resource, *, at=None):
    validate_origins(web, resource)
    trust = verify_record(raw, signature, root, web, resource, "trust", at=at)
    check_field(isinstance(trust["keys"], dict) and len(trust["keys"]) <= 16)
    check_field(
        isinstance(trust["revoked"], list)
        and all(
            isinstance(k, str) and re.fullmatch("[0-9a-f]{64}", k)
            for k in trust["revoked"]
        )
    )
    for kid, key in trust["keys"].items():
        check_field(
            isinstance(key, dict)
            and set(key) == {"pem", "use"}
            and key["use"] == "release"
            and fingerprint(key["pem"]) == kid
            and key["pem"] != root
        )
    return trust


def verify_release(raw, signature, trust, *, at=None):
    # Only the identifier needed to select a root-approved key is used before verification.
    check_field(len(raw) <= MAX_RECORD)
    kid = unique_json(raw).get("key_id")
    check_field(
        isinstance(kid, str) and kid in trust["keys"] and kid not in trust["revoked"],
        "untrusted_release_key",
    )
    item = verify_record(
        raw,
        signature,
        trust["keys"][kid]["pem"],
        trust["origin"],
        trust["resource"],
        "release",
        at=at,
    )
    check_field(item["targets"] == UPDATE_TARGETS)
    check_field(version_tuple(item["min_package"]) <= version_tuple(item["package"]))
    version_tuple(item["product"])
    for name in ("hooks", "permissions", "protocol", "storage"):
        values = item[name]
        check_field(
            isinstance(values, list)
            and 0 < len(values) <= 32
            and all(isinstance(x, str) and 0 < len(x) <= 100 for x in values)
        )
    check_field(type(item["security"]) is bool)
    check_field(isinstance(item["notes"], str) and 0 < len(item["notes"]) <= 2000)
    check_field(isinstance(item["history"], list))
    for row in item["history"]:
        check_field(
            isinstance(row, dict)
            and set(row) == {"version", "date", "notes"}
            and isinstance(row["date"], str)
            and isinstance(row["notes"], str)
        )
        version_tuple(row["version"])
    files = item["files"]
    check_field(isinstance(files, dict) and set(files) == set(UPDATE_FILES))
    for desc in files.values():
        check_field(
            isinstance(desc, dict)
            and set(desc) == {"size", "sha256"}
            and type(desc["size"]) is int
            and 0 < desc["size"] <= MAX_COMPONENT
            and isinstance(desc["sha256"], str)
            and re.fullmatch("[0-9a-f]{64}", desc["sha256"])
        )
    check_field(sha256_hex(canonical(files)) == item["bundle"], "invalid_bundle")
    return item


def describe_assets(files):
    check_field(set(files) == set(UPDATE_FILES), "incomplete_release")
    return {
        name: {"size": len(data), "sha256": sha256_hex(data)}
        for name, data in files.items()
    }


def update_get(origin, path, limit):
    """Explicit HTTPS GET, no redirects, authentication, proxy discovery or cookies."""
    conn = http.client.HTTPSConnection(urlsplit(origin).netloc, timeout=3)
    try:
        conn.request("GET", "/downloads/" + path)
        response = conn.getresponse()
        check_field(response.status == 200, "update_source_unavailable")
        result = response.read(limit + 1)
        check_field(0 < len(result) <= limit, "invalid_download_size")
        return result
    finally:
        conn.close()


def atomic_json(path, value):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        tmp = Path(f.name)
        try:
            f.write(canonical(value))
            f.flush()
            os.fsync(f.fileno())
            os.replace(tmp, path)
            update_fsync(path.parent)
        finally:
            tmp.unlink(missing_ok=True)


def update_fsync(folder):
    fd = os.open(folder, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def read_update_file(path):
    check_field(not path.is_symlink(), "unsafe_update_state")
    return unique_json(path.read_bytes()) if path.exists() else {}


@contextmanager
def update_lock(path, *, shared=False):
    import fcntl

    with os.fdopen(
        os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600), "rb+"
    ) as file:
        try:
            fcntl.flock(
                file, (fcntl.LOCK_SH if shared else fcntl.LOCK_EX) | fcntl.LOCK_NB
            )
        except BlockingIOError:
            raise ValueError("update_busy") from None
        yield


def advance_record(path, field, raw, sequence):
    # Persist trust independently even if the release key was just revoked.
    record = read_update_file(path)
    prior = record.get(field, [0, None])
    digest = sha256_hex(raw)
    check_field(
        sequence > prior[0] or [sequence, digest] == prior,
        "release_rollback_or_equivocation",
    )
    item = unique_json(raw)
    if field == "trust_version":
        # A higher signed version cannot forget any revocation we have seen.
        # A digest-only ledger must first re-observe the exact same list.
        check_field(
            (not prior[0] or "revoked" in record or prior[0] == sequence)
            and set(record.get("revoked", ())) <= set(item["revoked"]),
            "trust_revocation_rollback",
        )
        record["revoked"] = item["revoked"]
    elif field == "sequence":
        if "package" in record:
            old = record["package"]
            check_field(
                version_tuple(item["package"]) >= version_tuple(old), "plugin_downgrade"
            )
            check_field(
                item["package"] != old or item["bundle"] == record["bundle"],
                "same_version_different_bundle",
            )
        record.update(package=item["package"], bundle=item["bundle"])
    record[field] = [sequence, digest]
    atomic_json(path, record)


def latest_release(origin, resource, root, ledger):
    validate_origins(origin, resource)
    trust_raw = update_get(origin, "trust.json", MAX_RECORD)
    trust = verify_trust(
        trust_raw, update_get(origin, "trust.sig", 384), root, origin, resource
    )
    advance_record(ledger, "trust_version", trust_raw, trust["trust_version"])
    release_raw = update_get(origin, "release.json", MAX_RECORD)
    item = verify_release(release_raw, update_get(origin, "release.sig", 384), trust)
    # Historical mixed releases remain valid as signed history, never as new targets.
    check_field(item["product"] == item["package"], "release_version_mismatch")
    advance_record(ledger, "sequence", release_raw, item["sequence"])
    return item


def fetch_components(item, destination):
    """No remote filenames or extraction. The zip assets are verified as opaque data."""
    files = {}
    for name in UPDATE_FILES:
        desc = item["files"][name]
        data = update_get(item["origin"], item["package"] + "/" + name, desc["size"])
        check_field(
            len(data) == desc["size"] and sha256_hex(data) == desc["sha256"],
            "component_checksum_mismatch",
        )
        files[name] = data
    check_field(describe_assets(files) == item["files"], "invalid_bundle")
    for name, data in files.items():
        with (destination / name).open("xb") as out:
            out.write(data)
