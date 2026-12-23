"""Fixed-revision archive reads using the existing scoped Provider path."""

import asyncio
import re

from . import daily_resolution, services
from .daily_project import access
from .store import Fault, digest, encode, require

COPY = "daily_project_copy_v1"


async def verify(hub, host, endpoints, identifier, arguments, client, entry):
    require(
        not arguments.get("offset") and not arguments.get("line_start"),
        "invalid_arguments",
        400,
    )
    with hub.db() as db:
        access(db, hub, host, entry)
        s, ep, action = services.resolve(db, host, endpoints, identifier, arguments)
        require(
            action == "kb.read_page"
            and ep.provider == "kb"
            and not ep.listing
            and bool(arguments.get("page_ref")) != bool(arguments.get("source_ref")),
            "source_unverified",
            400,
        )
    args = dict(arguments)
    args.pop("line_start", None)
    out = None
    identity = None
    text = ""
    try:
        async with asyncio.timeout(30):
            for _ in range(16):
                with hub.db() as db:
                    access(db, hub, host, entry)
                    current, provider, _ = services.resolve(
                        db, host, endpoints, identifier, args
                    )
                    require(
                        current["id"] == s["id"]
                        and provider.fingerprint == s["contract"]
                    )
                page = await services.read(
                    hub, host, endpoints, identifier, args, client
                )
                body = page["result"]
                locator = {
                    "repository_id": ep.resource,
                    "path": body.get("path"),
                    "commit": body.get("commit"),
                }
                require(
                    all(isinstance(v, str) and v for v in locator.values())
                    and re.fullmatch("[0-9a-f]{40}|[0-9a-f]{64}", locator["commit"])
                    and body.get("repository_id", ep.resource) == ep.resource
                    and locator
                    == body.get("source_ref", locator)
                    == arguments.get("source_ref", locator)
                    and isinstance(body.get("text"), str)
                    and body["text"]
                    and type(body.get("offset", 0)) is int
                    and body.get("offset", 0) == args.get("offset", 0)
                    and services.read_success(body),
                    "source_unverified",
                    409,
                )
                key = dict(**locator, blob_oid=body.get("blob_oid"))
                require(identity is None or identity == key, "source_unverified", 409)
                identity = key
                text += body["text"]
                require(len(text.encode()) <= 262144, "source_unverified", 409)
                out = out or page
                if daily_resolution.ended(body):
                    break
                offset = body.get("next_offset")
                require(
                    type(offset) is int
                    and offset > args.get("offset", 0)
                    and body.get("has_more") is not False,
                    "source_unverified",
                    409,
                )
                args["offset"] = offset
            else:
                raise Fault("source_unverified", 409)
    except (Fault, TimeoutError):
        return {
            "action": action,
            "result": {"status": "source_unavailable"},
            "evidence": daily_resolution.evidence("partial" if out else "unreadable"),
        }
    with hub.db() as db:
        current, provider, _ = services.resolve(
            db, host, endpoints, identifier, arguments
        )
        require(current["id"] == s["id"] and provider.fingerprint == s["contract"])
        a = access(db, hub, host, entry)
        source = dict(
            **identity,
            service_id=s["id"],
            provider="kb",
            contract=ep.fingerprint,
            body_sha256=digest(text),
            byte_length=len(text.encode()),
            copy_policy=ep.copy_policy,
        )
        out["result"].update(text=text, next_offset=None, has_more=False)
        out["evidence"] = daily_resolution.archive(action, arguments, out["result"])
        out["archive_match_proof"] = a.proof("match", source)
        if ep.copy_policy == COPY and "submit" in a.rights:
            out["source_proof"] = a.proof("copy", source)
        return out


def binding(db, a, endpoints, proof, *, copy=False):
    source = a.open("copy" if copy else "match", proof)
    for s, ep, action in services.permitted(db, a.host, endpoints):
        if (
            action == "kb.read_page"
            and s["id"] == source["service_id"]
            and ep.provider == "kb"
            and ep.fingerprint == source["contract"]
            and ep.resource == source["repository_id"]
            and (not copy or ep.copy_policy == COPY)
        ):
            return encode(source)
    raise Fault("copy_not_permitted")


def match(db, a, endpoints, args):
    if proof := args.get("archive_match_proof"):
        try:
            return binding(db, a, endpoints, proof)
        except Fault:
            return None
