"""Single-writer operations service. Run as a dedicated OS identity.

Use a private state directory and a separately protected, independently
persistent witness directory. Only the restricted socket is shared. Neither
directory belongs to the Hub, its operators, or its backup set.
"""

import argparse
import ctypes
import fcntl
import hashlib
import hmac
import json
import os
import secrets
import socket
import socketserver
import stat
import struct
import sys
import threading
import time
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from . import operations as ops

RETENTION = 90 * 86400
ZERO = "0" * 64
ALL = set.union(*ops.ROLES.values(), {"grant.issue", "grant.revoke"})


class Denied(Exception):
    """Only a verified, durably recorded policy denial is reported as such."""


class QueryFailed(Exception):
    """The ledger recorded a failed query without losing audit integrity."""


def check(ok):
    if not ok:
        raise ValueError("operations check failed")


def digest(data):
    return hashlib.sha256(ops.canonical(data)).hexdigest()


def atomic(path, data, *, witness=False):
    tmp = path.with_name("." + secrets.token_hex(16))
    try:
        with os.fdopen(
            os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb"
        ) as f:
            if witness:
                os.fchmod(f.fileno(), 0o640)
            f.write(ops.canonical(data))
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        fd = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        tmp.unlink(missing_ok=True)


def private_dir(path, *, witness=False):
    check(
        path.is_dir()
        and not path.is_symlink()
        and path.stat().st_uid == os.getuid()
        and not path.stat().st_mode & (0o027 if witness else 0o077)
    )


def peer_uid(conn):
    if hasattr(socket, "SO_PEERCRED"):
        return struct.unpack(
            "3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        )[1]
    uid, gid = ctypes.c_uint(), ctypes.c_uint()
    result = ctypes.CDLL(None).getpeereid(
        conn.fileno(), ctypes.byref(uid), ctypes.byref(gid)
    )
    check(result == 0)
    return uid.value


def integer(n):
    return type(n) is int and 0 <= n < 2**63


def grant_valid(g, now):
    check(
        set(g)
        == {
            "key",
            "uid",
            "role",
            "actions",
            "expires",
            "since",
            "until",
            "target",
            "delegator",
            "kind",
            "case",
        }
    )
    check(ops.PUB.fullmatch(g["key"]) and integer(g["uid"]))
    check(
        g["role"] in ops.ROLES
        and type(g["actions"]) is list
        and 0 < len(g["actions"]) <= len(ops.ROLES[g["role"]])
    )
    check(set(g["actions"]) <= ops.ROLES[g["role"]])
    check(all(integer(g[k]) for k in ("expires", "since", "until")))
    check(
        g["since"] < g["until"] <= g["expires"] <= now + RETENTION
        and g["expires"] > now
    )
    check(g["target"] == "*" or ops.IDENT.fullmatch(g["target"]))
    check(g["kind"] in ("agent", "person", "task") and ops.IDENT.fullmatch(g["case"]))
    if g["kind"] == "agent":
        check(
            ops.IDENT.fullmatch(g["delegator"]) and g["delegator"] != ops.code(g["key"])
        )
    else:
        check(g["delegator"] == "")


class Ledger:
    def __init__(self, state, witness, root, *, issuer=None, uid=None, projection=None):
        self.path = state / "ledger.json"
        self.head = witness / "head.json"
        self.instance = ops.instance(root)
        self.root = root
        self.revocations = Path(os.environ["OPENALONG_OPS_REVOCATIONS"])
        check(self.revocations.is_absolute())
        self.projection = projection or Path(root) / ".diagnostics.sqlite3"
        self.lock = threading.RLock()
        private_dir(state)
        private_dir(witness, witness=True)
        check(state.resolve() != witness.resolve())
        keyfile = state / "server.key"
        if issuer:
            check(
                ops.PUB.fullmatch(issuer)
                and integer(uid)
                and not self.path.exists()
                and not self.head.exists()
            )
            ops.revocations(self.revocations, root, issuer, uid)
            ops.create_key(keyfile)
        self.key = Ed25519PrivateKey.from_private_bytes(ops.private_file(keyfile))
        self.pub = self.key.public_key().public_bytes_raw().hex()
        self.mac = hmac.digest(
            self.key.private_bytes_raw(), b"openalong.audit/v1", "sha256"
        )
        if issuer:
            data = {
                "issuer": issuer,
                "uid": uid,
                "grants": {},
                "retired": [],
                "refreshed": 0,
                "events": [],
                "sequence": 0,
                "base": ZERO,
                "tail": ZERO,
            }
            self._save(data)
        self.previous = None
        self.load(sync=False)

    def _tag(self, row):
        return hmac.digest(self.mac, ops.canonical(row), "sha256").hex()

    def _save(self, data):
        # A crash between these two durable operations is a detected gap.
        atomic(self.path, data)
        self._anchor(data)

    def _anchor(self, data):
        h = {
            "sequence": data["sequence"],
            "tail": data["tail"],
            "digest": digest(data),
            "instance": self.instance,
            "heartbeat": int(time.time()),
        }
        atomic(self.head, ops.sign(self.key, h), witness=True)
        self.previous = h

    def load(self, *, sync=True, require_fresh=False):
        h = ops.verify(self.pub, json.loads(ops.private_file(self.head, witness=True)))
        check(h["instance"] == self.instance and h["heartbeat"] <= time.time() + 2)
        if require_fresh:
            check(time.time() - h["heartbeat"] < 90)
        if self.previous is not None:
            check(h == self.previous)
        data = json.loads(ops.private_file(self.path))
        check(
            h["digest"] == digest(data)
            and data["sequence"] == h["sequence"]
            and h["tail"] == data["tail"]
        )
        prev = data["base"]
        seq = data["sequence"] - len(data["events"])
        for event in data["events"]:
            seq += 1
            check(event["sequence"] == seq and event["previous"] == prev)
            prev = self._tag(event)
        check(hmac.compare_digest(prev, data["tail"]))
        self.previous = h
        current = ops.revocations(
            self.revocations, self.root, data["issuer"], data["uid"]
        )
        keys = current["keys"]
        count = len(data["retired"])
        check(
            current["refreshed"] >= data["refreshed"]
            and keys[:count] == data["retired"]
        )
        if not sync:
            return data
        for key in keys[count:]:
            grant = data["grants"].pop(key, {})
            data["retired"].append(key)
            change = current["stops"].get(key)
            if not change:
                # No retention extension when the process has been offline for >90 days.
                ops.alert("emergency_needs_review")
                continue
            check(ops.IDENT.fullmatch(change["id"]) and integer(change["at"]))
            fields = {
                "id": change["id"],
                "effective": change["at"],
                "actor": ops.code(data["issuer"]),
                "uid": data["uid"],
                "action": "grant.revoke",
                "purpose": "issuer",
                "authority": grant.get("id", ""),
                "target": ops.code(key),
                "status": "applied",
                "source": "revocations",
            }
            self.append(data, fields)
        if current["refreshed"] != data["refreshed"]:
            data["refreshed"] = current["refreshed"]
            self._save(data)
        return data

    def heartbeat(self):
        with self.lock:
            data = self.load()
            if data["events"] and data["events"][0]["at"] <= time.time() - RETENTION:
                ops.alert("audit_retention_overdue")
            self._anchor(data)

    def recover_pending(self):
        """A restart ends all old channels. Preserve unsettled changes for review."""
        data = self.load()
        last = {
            e["id"]: e
            for e in data["events"]
            if e["status"] != "denied" or "scope" in e
        }
        for event in last.values():
            if event["status"] != "started":
                continue
            fields = {
                k: v
                for k, v in event.items()
                if k not in {"at", "sequence", "previous"}
            }
            fields["status"] = (
                "interrupted"
                if event["action"] in ops.AUDIT | ops.DIAGNOSTICS
                else "unknown"
            )
            self.append(data, fields)
            ops.alert("completion_unverified")

    def append(self, data, fields):
        data["sequence"] += 1
        event = {
            **fields,
            "at": int(time.time()),
            "sequence": data["sequence"],
            "previous": data["tail"],
        }
        data["events"].append(event)
        data["tail"] = self._tag(event)
        self._save(data)

    def expire(self, data, now):
        # One ordered segment ends at each event. Retain only the authenticated boundary.
        events = data["events"]
        expired = 0
        for event in events:
            if event["at"] > now - RETENTION:
                break
            data["base"] = self._tag(event)
            expired += 1
        del events[:expired]
        data["grants"] = {k: g for k, g in data["grants"].items() if g["expires"] > now}
        return expired

    def _validate(self, data, actor, uid, req, now):
        check(
            set(req)
            == {
                "id",
                "action",
                "target",
                "at",
                "instance",
                "principal",
                "filters",
                "grant",
            }
        )
        action, filters = req["action"], req["filters"]
        check(req["instance"] == self.instance and type(filters) is dict)
        check(integer(req["at"]) and abs(now - req["at"]) <= 30)
        check(not any(r["id"] == req["id"] for r in data["events"]))
        check(req["target"] == "" or ops.IDENT.fullmatch(req["target"]))
        if action == "grant.issue":
            check(
                actor == data["issuer"]
                and uid == data["uid"]
                and not req["principal"]
                and not filters
                and not req["target"]
            )
            g = req["grant"]
            check(g["key"] != actor)
            grant_valid(g, now)
            check(g["key"] not in data["grants"] and g["key"] not in data["retired"])
            return
        # Only a signed issuer update may retire a key. A socket call cannot
        # bypass the independently persisted revocation source.
        grant = data["grants"].get(actor)
        check(
            grant
            and uid == grant["uid"]
            and action in grant["actions"]
            and grant["expires"] > now
        )
        check(req["grant"] is None)
        if action == "upgrade-schema":
            check(
                req["target"]
                and grant["target"] == req["target"]
                and not filters
                and not req["principal"]
            )
        if action in ops.ACCOUNT:
            check(ops.IDENT.fullmatch(req["principal"]) and req["target"])
        else:
            check(not req["principal"])
        if action in ops.DIAGNOSTICS | ops.AUDIT:
            from .diagnostics import ACTIONS

            check(set(filters) <= {"request_id", "since", "until", "action"})
            check(not req["target"])
            since = filters.get("since", grant["since"])
            until = filters.get("until", grant["until"])
            request = filters.get("request_id", "")
            check(
                integer(since)
                and integer(until)
                and grant["since"] <= since < until <= grant["until"]
            )
            check("request_id" not in filters or ops.IDENT.fullmatch(request))
            check(
                "action" not in filters
                or filters["action"] in (ACTIONS if action in ops.DIAGNOSTICS else ALL)
            )
            only = grant["target"]
            check(only == "*" or request == only)
            if action == "diagnostics.readiness":
                check(not filters and only == "*")
            filters.update(since=since, until=until)
            return
        check(grant["since"] <= now < grant["until"])
        if action == "audit.resolve":
            check(set(filters) == {"request_id", "conclusion"} and not req["target"])
            original = filters["request_id"]
            check(ops.IDENT.fullmatch(original) and grant["target"] in ("*", original))
            check(filters["conclusion"] in ("applied", "not_applied"))
            check(
                any(
                    e["id"] == original
                    and e["status"] == "unknown"
                    and e["actor"] != ops.code(actor)
                    and grant["since"] <= e["at"] < grant["until"]
                    and e["at"] > now - RETENTION
                    for e in data["events"]
                )
            )
            check(
                not any(
                    e["action"] == action
                    and e["status"] == "applied"
                    and e["scope"]["request_id"] == original
                    for e in data["events"]
                )
            )
        elif action == "account.reconcile":
            check(
                set(filters) == {"original", "at"}
                and ops.IDENT.fullmatch(filters["original"])
                and integer(filters["at"])
            )
            check(now - RETENTION < filters["at"] <= now)
            check(grant["target"] in ("*", req["target"]))
        else:
            check(not filters and grant["target"] in ("*", req["target"]))

    def begin(self, actor, uid, req):
        with self.lock:
            data = self.load(require_fresh=True)
            now = int(time.time())
            grant = data["grants"].get(actor, {})
            action = req.get("action")
            check(ops.IDENT.fullmatch(req["id"]))
            base = {
                "id": req["id"],
                "actor": ops.code(actor),
                "uid": uid,
                "action": action if action in ALL else "unknown",
                "purpose": grant.get(
                    "role", "issuer" if actor == data["issuer"] else "unknown"
                ),
                "delegator": grant.get("delegator", ""),
                "kind": grant.get("kind", ""),
                "case": grant.get("case", ""),
                "authority": grant.get("id", ""),
            }
            try:
                self._validate(data, actor, uid, req, now)
            except (ValueError, KeyError, TypeError):
                for field in ("target", "principal"):
                    value = req.get(field)
                    if isinstance(value, str) and ops.IDENT.fullmatch(value):
                        base[field] = value
                self.append(data, dict(base, status="denied"))
                raise Denied() from None
            filters = req["filters"]
            base.update(target=req["target"], principal=req["principal"], scope=filters)
            if action == "account.reconcile" and any(
                r["action"] == action
                and r["status"] in ("applied", "ok")
                and r.get("scope", {}).get("original") == filters["original"]
                and r.get("target") == req["target"]
                and r.get("principal") == req["principal"]
                for r in data["events"]
            ):
                # Already folded into the audit log. A lost ACK must not duplicate it.
                return None, []
            if action == "grant.issue":
                key = req["grant"]["key"]
                base.update(target=ops.code(key))
                base["change"] = {k: v for k, v in req["grant"].items() if k != "key"}
            self.append(data, dict(base, status="started"))
            rows = []
            try:
                if action == "grant.issue":
                    data["grants"][key] = {**req["grant"], "id": req["id"]}
                if action == "audit.expire":
                    base["cleared"] = self.expire(data, now)
                if action in ops.DIAGNOSTICS:
                    from .diagnostics import query_projection

                    rows = query_projection(
                        self.projection,
                        filters,
                        identity=self.instance,
                        readiness=action == "diagnostics.readiness",
                    )
                if action in ops.AUDIT:
                    rows = [
                        r
                        for r in data["events"]
                        if r["at"] > now - RETENTION
                        and filters["since"] <= r["at"] < filters["until"]
                        and (
                            not filters.get("action")
                            or r["action"] == filters["action"]
                        )
                        and (
                            not filters.get("request_id")
                            or r["id"] == filters["request_id"]
                        )
                    ]
                check(len(ops.canonical(rows)) < ops.MAX_REPLY - 1024)
                if action in ops.AUDIT | ops.DIAGNOSTICS:
                    base["offered"] = len(rows)
                if action in ops.SERVER_APPLIED:
                    self.append(data, dict(base, status="applied"))
                    return None, []
            except Exception as exc:
                self.append(self.load(), dict(base, status="failed"))
                if action in ops.AUDIT | ops.DIAGNOSTICS:
                    raise QueryFailed() from exc
                raise
            return base, rows

    def finish(self, base, receipt):
        with self.lock:
            self.append(self.load(require_fresh=True), {**base, **receipt})


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        ledger = self.server.ledger
        self.request.settimeout(5)
        challenge = secrets.token_hex(32)

        def send(**fields):
            self.wfile.write(
                ops.canonical(ops.sign(ledger.key, {"nonce": challenge, **fields}))
                + b"\n"
            )

        def read(actor=None):
            packet = ops.receive(self.rfile)
            pub = packet["body"]["actor"]
            check(ops.PUB.fullmatch(pub) and (actor is None or actor == pub))
            message = ops.verify(pub, packet)
            check(message["nonce"] == challenge)
            return pub, message["data"]

        client = ops.receive(self.rfile)["nonce"]
        check(ops.PUB.fullmatch(client))
        send(client=client, instance=ledger.instance)
        actor, request = read()
        binding = ops.binding(actor, request)
        try:
            base, rows = ledger.begin(actor, peer_uid(self.request), request)
        except Denied:
            send(id=request["id"], status="denied", binding=binding)
            return
        except QueryFailed:
            send(id=request["id"], status="failed", binding=binding)
            return
        except (OSError, ValueError, KeyError, TypeError, InvalidSignature):
            ops.alert("audit_integrity_failed")
            return
        if base is None:
            send(status="ok", id=request["id"], rows=[], settled=True, binding=binding)
            return
        result = {
            "status": "interrupted"
            if base["action"] in ops.AUDIT | ops.DIAGNOSTICS
            else "unknown"
        }
        try:
            send(status="ok", id=base["id"], rows=rows, binding=binding)
            self.request.settimeout(1800)
            _, finish = read(actor)
            check(
                set(finish) == {"status", "count", "before", "after", "id"}
                and finish["id"] == base["id"]
            )
            check(
                finish["status"] in {"ok", "denied", "interrupted", "unknown", "failed"}
            )
            check(
                integer(finish["count"])
                and all(
                    finish[k] is None or integer(finish[k]) for k in ("before", "after")
                )
            )
            if "offered" in base:
                check(finish["count"] <= base["offered"])
                if finish["status"] == "ok":
                    check(finish["count"] == base["offered"])
            result = finish
        finally:
            ledger.finish(base, result)
        send(status="ok", id=base["id"], binding=ops.binding(actor, finish))


class Server(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True

    def __init__(self, path, ledger):
        self.ledger = ledger
        self.guard = os.open(ledger.path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(self.guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
            ledger.recover_pending()
            ledger.heartbeat()
            self.beat = time.monotonic()
            if path.exists():
                info = path.lstat()
                check(stat.S_ISSOCK(info.st_mode) and info.st_uid == os.getuid())
                path.unlink()
            super().__init__(str(path), Handler)
            os.chmod(path, 0o660)
        except Exception:
            self.release()
            raise

    def release(self):
        if self.guard is not None:
            os.close(self.guard)
            self.guard = None

    def server_close(self):
        super().server_close()
        self.release()

    def service_actions(self):
        if time.monotonic() - self.beat > 30:
            self.beat = time.monotonic()
            try:
                self.ledger.heartbeat()
            except (OSError, ValueError, TypeError, KeyError, InvalidSignature):
                ops.alert("audit_integrity_failed")

    def handle_error(self, request, client_address):
        # socketserver's default prints tracebacks, including client input.
        ops.alert("operations_channel_interrupted")


def monitor(head, pub, root, checkpoint=None):
    body = ops.verify(pub, json.loads(Path(head).read_bytes()))
    check(
        body["instance"] == ops.instance(root)
        and 0 <= time.time() - body["heartbeat"] < 90
    )
    if checkpoint:
        private_dir(checkpoint.parent)
        if checkpoint.exists():
            last = json.loads(ops.private_file(checkpoint))
            check(
                last["instance"] == body["instance"]
                and last["heartbeat"] <= body["heartbeat"]
            )
            check(
                last["sequence"] < body["sequence"]
                or (
                    last["sequence"] == body["sequence"]
                    and last["tail"] == body["tail"]
                )
            )
        atomic(checkpoint, body)
    return body["sequence"]


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument(
        "command",
        choices=[
            "key",
            "revocations-init",
            "refresh",
            "init",
            "serve",
            "monitor",
            "issue",
            "revoke",
            "audit",
            "resolve",
            "expire",
        ],
    )
    p.add_argument("--root", type=Path, required=True)
    p.add_argument("--state", type=Path)
    p.add_argument("--witness", type=Path)
    p.add_argument("--socket", type=Path)
    p.add_argument("--credential", type=Path)
    p.add_argument("--issuer")
    p.add_argument("--uid", type=int)
    p.add_argument("--grant", type=Path)
    p.add_argument("--projection", type=Path)
    p.add_argument("--checkpoint", type=Path)
    p.add_argument("--since", type=int)
    p.add_argument("--until", type=int)
    p.add_argument("--request-id")
    p.add_argument("--conclusion", choices=["applied", "not_applied"])
    p.add_argument("--action", choices=sorted(ALL))
    args = p.parse_args()
    try:
        if args.command == "key":
            print(ops.create_key(args.credential))
        elif args.command in ("revocations-init", "refresh"):
            ops.update_revocations(
                args.root, initialize=args.command == "revocations-init"
            )
        elif args.command == "monitor":
            check(args.checkpoint and args.witness)
            print(
                monitor(
                    args.witness / "head.json",
                    os.environ["OPENALONG_OPS_PUBLIC"],
                    args.root,
                    args.checkpoint,
                )
            )
        elif args.command in ("init", "serve"):
            setup = args.command == "init"
            check(args.state and args.witness)
            directories = [
                args.root.resolve(),
                args.state.resolve(),
                args.witness.resolve(),
                Path(os.environ["OPENALONG_OPS_REVOCATIONS"]).resolve().parent,
            ]
            for index, path in enumerate(directories):
                for other in directories[:index]:
                    check(
                        not path.is_relative_to(other)
                        and not other.is_relative_to(path)
                    )
            if setup:
                check(args.issuer is not None)
            else:
                check(args.socket and args.projection)
                private_dir(args.socket.parent, witness=True)
                check(not args.projection.resolve().is_relative_to(args.root.resolve()))
            ledger = Ledger(
                args.state,
                args.witness,
                args.root,
                issuer=args.issuer if setup else None,
                uid=args.uid,
                projection=args.projection,
            )
            if setup:
                print(ledger.pub)
                return
            with Server(args.socket, ledger) as server:
                server.serve_forever()
        else:
            grant = json.loads(args.grant.read_bytes()) if args.grant else None
            if args.command == "revoke":
                check(set(grant) == {"key"})
                # The signed deny list remains independent of the audit process.
                ops.update_revocations(args.root, key=grant["key"])
                ops.alert("emergency_authority_pending")
                return
            action = {
                "issue": "grant.issue",
                "revoke": "grant.revoke",
                "audit": "audit.export",
                "resolve": "audit.resolve",
                "expire": "audit.expire",
            }[args.command]
            filters = {
                k: v
                for k, v in vars(args).items()
                if k in ("since", "until", "request_id", "action", "conclusion")
                and v is not None
            }
            with ops.privileged(
                args.root, action, grant=grant, filters=filters
            ) as receipt:
                for row in receipt.rows:
                    print(json.dumps(row), flush=True)
                    receipt.count += 1
    except (OSError, InvalidSignature, TypeError, ValueError, KeyError, ops.Fault):
        ops.alert(
            "audit_integrity_failed"
            if args.command == "monitor"
            else "operation_unverified"
        )
        sys.exit(1)


if __name__ == "__main__":
    main()
