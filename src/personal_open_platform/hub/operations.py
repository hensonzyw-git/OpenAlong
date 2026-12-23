"""Client for the local operations service. No access to audit storage or signing keys."""

import fcntl
import hashlib
import json
import logging
import os
import re
import secrets
import socket
import stat
import time
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .store import Fault

MAINTENANCE = {
    "upgrade-schema",
    "initialize",
    "migrate",
    "rotate",
    "restore",
    "backup",
    "cleanup",
    "rollback",
    "inspect",
}
ACCOUNT = {"account.enable", "account.disable", "account.reconcile"}
SERVER_APPLIED = {"grant.issue", "audit.expire", "audit.resolve", "account.reconcile"}
DIAGNOSTICS = {"diagnostics.read", "diagnostics.export", "diagnostics.readiness"}
AUDIT = {"audit.read", "audit.export"}
ROLES = {
    "support": DIAGNOSTICS,
    "review": AUDIT | {"audit.resolve"},
    "maintenance": MAINTENANCE,
    "account": ACCOUNT,
    "retention": {"audit.expire"},
    "monitor": {"health"},
}
IDENT = re.compile(r"[0-9a-f]{32}")
PUB = re.compile(r"[0-9a-f]{64}")
MAX_REPLY = 8_388_608
ALERTS = {
    "emergency_change_pending",
    "emergency_queue_unavailable",
    "emergency_needs_review",
    "completion_unverified",
    "authorization_unavailable",
    "audit_integrity_failed",
    "backup_failed",
    "storage_integrity_failed",
    "operations_channel_interrupted",
    "operation_unverified",
    "diagnostic_projection_failed",
    "recovery_point_at_risk",
    "audit_retention_overdue",
    "diagnostic_cleanup_failed",
    "emergency_authority_pending",
    "authority_revocation_failed",
}


def canonical(data):
    return json.dumps(
        data, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode()


def code(value):
    return hashlib.sha256(value.encode()).hexdigest()[:32]


def binding(actor, data):
    return hashlib.sha256(canonical([actor, data])).hexdigest()


def instance(root):
    # Local names are never sent to the service.
    return code(str(Path(root).resolve()))


def private_file(path, *, witness=False):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or info.st_mode & (0o027 if witness else 0o077)
            or info.st_nlink != 1
        ):
            raise PermissionError("private credentials required")
        return f.read()


def create_key(path):
    key = Ed25519PrivateKey.generate()
    with os.fdopen(
        os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb"
    ) as f:
        f.write(key.private_bytes_raw())
        f.flush()
        os.fsync(f.fileno())
    return key.public_key().public_bytes_raw().hex()


def sign(key, body):
    return {"body": body, "signature": key.sign(canonical(body)).hex()}


def verify(pub, packet):
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub)).verify(
        bytes.fromhex(packet["signature"]), canonical(packet["body"])
    )
    return packet["body"]


def receive(stream, limit=32768):
    raw = stream.readline(limit + 1)
    if len(raw) > limit or not raw.endswith(b"\n"):
        raise ValueError("broken channel")
    return json.loads(raw)


def alert(message):
    logging.getLogger(__name__).critical("OpenAlong operations: %s", message)


@dataclass
class Receipt:
    id: str
    rows: tuple = ()
    count: int = 0
    before: int | None = None
    after: int | None = None


def _holder():
    return Ed25519PrivateKey.from_private_bytes(
        private_file(os.environ["OPENALONG_OPS_CREDENTIAL"])
    )


def revocations(path, root, issuer, uid):
    """Read the independent, issuer-controlled revocation snapshot."""
    info = path.lstat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != uid
        or info.st_mode & 0o027
        or info.st_nlink != 1
    ):
        raise PermissionError()
    data = verify(issuer, json.loads(path.read_bytes()))
    if (
        data["instance"] != instance(root)
        or not 0 <= time.time() - data["refreshed"] < 86400
    ):
        raise ValueError("stale revocation source")
    if not isinstance(data["keys"], list) or any(
        not PUB.fullmatch(key) for key in data["keys"]
    ):
        raise ValueError("invalid revocation source")
    return data


def update_revocations(root, *, initialize=False, key=None):
    """Only the issuer writes here. Stop access even when the audit process is down."""
    path = Path(os.environ["OPENALONG_OPS_REVOCATIONS"])
    directory = path.parent
    info = directory.lstat()
    if (
        not path.is_absolute()
        or not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.getuid()
        or info.st_mode & 0o027
    ):
        raise PermissionError()
    signer = _holder()
    pub = signer.public_key().public_bytes_raw().hex()
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    tmp = directory / ("." + secrets.token_hex(16))
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        if initialize:
            if path.exists() or key is not None:
                raise FileExistsError()
            data = {"instance": instance(root), "keys": [], "stops": {}}
        else:
            data = verify(pub, json.loads(path.read_bytes()))
            if data["instance"] != instance(root):
                raise ValueError()
        if key is not None:
            if not PUB.fullmatch(key) or key == pub:
                raise ValueError()
            if key not in data["keys"]:
                data["keys"].append(key)
                data["stops"][key] = {
                    "id": secrets.token_hex(16),
                    "at": int(time.time()),
                }
        data["refreshed"] = int(time.time())
        data["stops"] = {
            k: v
            for k, v in data["stops"].items()
            if v["at"] > data["refreshed"] - 90 * 86400
        }
        with os.fdopen(
            os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o640), "wb"
        ) as f:
            os.fchmod(f.fileno(), 0o640)
            f.write(canonical(sign(signer, data)))
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        os.fsync(fd)
    finally:
        tmp.unlink(missing_ok=True)
        os.close(fd)


@contextmanager
def _channel(root, request):
    """Both parties sign a fresh challenge. A replaced socket cannot grant access."""
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(5)
        sock.connect(os.environ["OPENALONG_OPS_SOCKET"])
        with sock.makefile("rwb") as stream:
            key = _holder()
            public = os.environ["OPENALONG_OPS_PUBLIC"]
            client_nonce = secrets.token_hex(32)
            stream.write(canonical({"nonce": client_nonce}) + b"\n")
            stream.flush()
            greeting = verify(public, receive(stream))
            if greeting["client"] != client_nonce or greeting["instance"] != instance(
                root
            ):
                raise ValueError("wrong service")
            nonce = greeting["nonce"]

            def exchange(data):
                body = {
                    "nonce": nonce,
                    "actor": key.public_key().public_bytes_raw().hex(),
                    "data": data,
                }
                stream.write(canonical(sign(key, body)) + b"\n")
                stream.flush()
                reply = verify(public, receive(stream, MAX_REPLY))
                if (
                    reply["nonce"] != nonce
                    or reply["id"] != request["id"]
                    or reply["binding"] != binding(body["actor"], data)
                ):
                    raise ValueError("wrong response")
                if reply["status"] == "denied":
                    raise Fault("operations_denied", 403)
                if reply["status"] == "failed":
                    raise Fault("operations_query_failed", 503)
                if reply["status"] != "ok":
                    raise ValueError("wrong response")
                return reply

            first = exchange(request)
            yield (
                first,
                None
                if first.get("settled") and request["action"] in SERVER_APPLIED
                else exchange,
            )


def _queue_directory():
    directory = Path(os.environ["OPENALONG_OPS_QUEUE"])
    info = directory.lstat()
    if (
        not directory.is_absolute()
        or not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.getuid()
        or info.st_mode & 0o077
    ):
        raise PermissionError()
    return directory


def _queue(request):
    """Outage path of the trusted executor. Never a source of new authority."""
    alert("emergency_change_pending")
    try:
        directory = _queue_directory()
        if not IDENT.fullmatch(request["id"]):
            raise PermissionError()
        path = directory / request["id"]
        with os.fdopen(
            os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb"
        ) as f:
            f.write(canonical(sign(_holder(), request)))
            f.flush()
            os.fsync(f.fileno())
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        return path
    except (KeyError, ValueError, TypeError, OSError):
        alert("emergency_queue_unavailable")
        return None


@contextmanager
def privileged(
    root: Path,
    action: str,
    target: str = "",
    *,
    emergency=False,
    actor=None,
    filters=None,
    grant=None,
):
    """Run exactly once, only after the service confirms durable authorization.

    The caller is the trusted executor. Completion failures after execution
    are explicitly uncertain and must never trigger another execution.
    """
    request = {
        "id": secrets.token_hex(16),
        "action": action,
        "target": code(target) if target else "",
        "at": int(time.time()),
        "instance": instance(root),
        "principal": code(actor) if actor else "",
        "filters": filters or {},
        "grant": grant,
    }
    tx = Receipt(request["id"])
    with ExitStack() as stack:
        try:
            reply, finish = stack.enter_context(_channel(root, request))
        except Fault:
            # A verified denial is authoritative, even for an emergency stop.
            raise
        except (OSError, InvalidSignature, KeyError, ValueError, TypeError):
            emergency_stop = emergency and action == "account.disable"
            alert("authorization_unavailable")
            if not emergency_stop:
                raise Fault("operations_unavailable", 503) from None
            # The Hub has authenticated the administrator independently.
            # Revocations of operations grants are enforced by the issuer.
            pending = _queue(request)
            try:
                yield tx
            except Fault as exc:
                # Account validation rejected before mutation. An uncertain
                # commit (including I/O failure) must remain for reconciliation.
                if pending and 400 <= exc.status < 500 and tx.before is None:
                    try:
                        pending.unlink(missing_ok=True)
                    except OSError:
                        alert("emergency_needs_review")
                raise
            return
        tx.rows = tuple(reply.get("rows", ()))
        status = "unknown"
        try:
            yield tx
            status = "ok"
        except (GeneratorExit, KeyboardInterrupt, BrokenPipeError):
            status = "interrupted"
            raise
        except Fault as exc:
            status = "denied" if exc.status in (401, 403) else "failed"
            raise
        except OSError:
            # An I/O error may follow the durable commit.
            status = "unknown" if action in MAINTENANCE | ACCOUNT else "failed"
            raise
        except Exception:
            status = "failed"
            raise
        finally:
            try:
                if finish:
                    finish(
                        {
                            "id": tx.id,
                            "status": status,
                            "count": tx.count,
                            "before": tx.before,
                            "after": tx.after,
                        }
                    )
            except (OSError, Fault, InvalidSignature, KeyError, ValueError, TypeError):
                alert("completion_unverified")
                if emergency and action == "account.disable" and tx.before is not None:
                    _queue(request)
                elif status == "ok":
                    raise Fault("operation_outcome_unknown", 503) from None


def reconcile(root, db):
    """Match an outage report to a committed, immutable account event by id."""
    directory = os.environ.get("OPENALONG_OPS_QUEUE")
    if not directory:
        return
    key = _holder().public_key().public_bytes_raw().hex()
    for file in _queue_directory().iterdir():
        if not IDENT.fullmatch(file.name):
            continue
        try:
            item = verify(key, json.loads(private_file(file)))
            if (
                item["id"] != file.name
                or item["instance"] != instance(root)
                or item["action"] != "account.disable"
            ):
                raise ValueError()
            row = db.execute(
                "SELECT actor,target FROM events WHERE id=? AND action='disable' AND result='ok'",
                (item["id"],),
            ).fetchone()
            if (
                not row
                or code(row[0]) != item["principal"]
                or code(row[1]) != item["target"]
            ):
                alert("emergency_needs_review")
                continue
            with privileged(
                root,
                "account.reconcile",
                row[1],
                actor=row[0],
                filters={"original": item["id"], "at": item["at"]},
            ) as receipt:
                receipt.count = 1
            file.unlink()
        except (OSError, ValueError, TypeError, KeyError, InvalidSignature, Fault):
            alert("emergency_needs_review")
