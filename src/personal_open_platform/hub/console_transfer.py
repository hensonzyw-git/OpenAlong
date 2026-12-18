"""Browser-only adapter for an owner's private drafts and portable copies."""

import json

from fastapi import Request
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import FormData, UploadFile
from starlette.formparsers import MultiPartException, MultiPartParser
from starlette.responses import Response

from . import consolidation, memory, memory_review, semantic, transfer
from .store import Fault, encode, require


def pending(db, owner):
    """Count only decisions that are not already represented by model advice."""
    batches = db.execute(
        """SELECT id FROM import_batches b WHERE owner=? AND EXISTS (
          SELECT 1 FROM import_items WHERE batch=b.id AND state='pending')""",
        (owner,),
    )
    return sum(
        1
        for (batch,) in batches
        for g in consolidation.groups(
            db, owner, batch, consolidation._pending(db, batch, None)
        )
        if g["status"] in ("overwrite", "conflict", "rebuild", "blocked", "unreviewed")
        and not g.get("suggestions")
    )


def _materials(db, owner, batch, exclude=(), drafts_only=False):
    """Compare by collection and effective audience, never by keyword overlap."""
    consolidation._batch(db, owner, batch)
    catalog = semantic._catalog(db, owner, batch)
    excluded = set(exclude)
    drafts = {
        k: v
        for k, v in catalog.items()
        if k.startswith("d:") and v["allowed"] and k not in excluded
    }
    audiences = {v["audience"] for v in drafts.values()}
    old = {
        k: v
        for k, v in catalog.items()
        if not drafts_only
        and k.startswith("m:")
        and v["allowed"]
        and v["audience"] in audiences
        and k not in excluded
    }
    return drafts, old


def _download(hub, owner, selected):
    require(0 < len(selected) <= 500, "invalid_selection", 400)
    ids = [key.partition(".")[0] for key in selected]
    with hub.db() as db:
        data = memory.export_rows(db, owner, ids, "pop.memory/2")
        for entry in data["entries"]:
            mid = entry["id"]
            current = memory.owned(db, owner, mid)
            require(
                memory.impact(db, hub, current)["token"] in selected
                and current["version"] == entry["version"]
                and memory.effective(db, current),
                "version_conflict",
                409,
            )
            # No raw account, connection, device, memory or original file identifiers.
            entry["id"] = consolidation.portable_ref(owner, mid)
            source = current["source"] or ""
            entry["source"] = (
                "OpenAlong 本人填写"
                if source == "owner"
                else "OpenAlong 迁入副本"
                if source.startswith("import")
                else "OpenAlong Agent 保存"
            )
            evidence = db.execute(
                """SELECT i.payload FROM import_items i JOIN import_results r
                ON i.batch=r.batch AND i.gid=r.gid
                JOIN import_batches b ON b.id=r.batch
                WHERE b.owner=? AND r.memory=? AND r.version=? AND i.state IN ('added','updated')
                AND i.payload IS NOT NULL ORDER BY i.rowid DESC LIMIT 1""",
                (owner, mid, current["version"]),
            ).fetchone()
            if evidence:
                proof = json.loads(evidence[0])
                for key in ("expressed_at", "timezone", "time_basis", "acquired"):
                    if key in proof:
                        entry[key] = proof[key]
    raw = encode(data).encode()
    require(len(raw) <= 1_000_000, "file_too_large", 400)
    return Response(
        raw,
        media_type="application/json",
        headers={"Content-Disposition": 'attachment; filename="memories.json"'},
    )


def action(site, token, owner, f):
    from . import console_memory

    require(site.memory_console and f.get("tab") == "memory")
    hub = console_memory.SessionHub(site.hub, token, owner, f.get("csrf", ""))
    op = f["op"]
    if op == "tr_export":
        return _download(hub, owner, f.getlist("mid"))
    if op == "tr_quote":
        batch = f.get("batch", "")
        with hub.db() as db:
            drafts, old = _materials(
                db, owner, batch, f.getlist("exclude"), f.get("drafts_only") == "yes"
            )
        require(drafts, "invalid_selection", 400)
        return console_memory.quote(
            site, token, owner, f, batch=batch, ids=[*drafts, *old]
        )
    require(
        op
        in (
            "tr_stage",
            "tr_commit",
            "tr_discard",
            "tr_edit",
            "tr_sensitive",
            "tr_open",
        ),
        "invalid_action",
        400,
    )
    if op == "tr_stage":
        require(
            f.get("format", "json") in ("lines", "json", "missing"),
            "invalid_bundle",
            400,
        )
    if op == "tr_discard":
        require(f.get("confirm") == "yes", "confirmation_required", 409)
    if op == "tr_commit":
        require(not f.getlist("row") and f.get("batch"), "invalid_selection", 400)
    command = {"tr_stage": "preview", "tr_commit": "import"}.get(op, op)
    if op == "tr_edit" and (f.get("date") or f.get("clear")):
        expiry = (
            "" if f.get("clear") == "yes" else str(memory_review._after_day(f["date"]))
        )
        f = FormData([*f.multi_items(), ("expires", expiry)])
    reply = transfer.action(hub, owner, command, f, f.get("bundle", ""))
    migration = reply.pop("preview", None)
    if migration:
        with hub.db() as db:
            if migration["groups"] and hub.organizer:
                migration["drafts"], migration["old"] = _materials(
                    db, owner, migration["id"]
                )
            for result in migration["results"]:
                row = memory.owned(db, owner, result["id"])
                result["hosts"] = list(
                    memory.sharing(db, owner, row["collection"], row["id"]).values()
                )
    return site.page(token, "memory", migration=migration, **reply)


def install(app, site, token):
    @app.post("/actions/transfer")
    async def transfer_form(request: Request):
        require(
            site.memory_console
            and request.headers.get("origin") == site.origin
            and not request.url.query
            and request.headers.get("content-type", "").split(";")[0]
            == "multipart/form-data"
        )

        async def bounded():
            size = 0
            async for chunk in request.stream():
                size += len(chunk)
                require(size <= 1_048_576, "file_too_large", 400)
                yield chunk

        parser = MultiPartParser(
            request.headers,
            bounded(),
            max_files=1,
            max_fields=1200,
            max_part_size=1_000_000,
        )
        try:
            form = await parser.parse()
            try:
                require(
                    form.get("tab") == "memory"
                    and form.get("op")
                    in ("tr_stage", "tr_commit", "tr_quote", "tr_export")
                    and all(len(form.getlist(k)) == 1 for k in ("csrf", "op", "tab"))
                )
                fields = []
                for name, value in form.multi_items():
                    if isinstance(value, UploadFile):
                        require(
                            name == "file"
                            and form.get("op") == "tr_stage"
                            and form.get("format", "json") == "json",
                            "invalid_bundle",
                            400,
                        )
                        if value.filename or value.size:
                            require(
                                not form.get("bundle", "").strip(),
                                "invalid_bundle",
                                400,
                            )
                            fields.append(
                                ("bundle", (await value.read()).decode("utf-8-sig"))
                            )
                    elif name != "bundle" or value.strip():
                        fields.append((name, value))
            finally:
                await form.close()
        except (MultiPartException, ValueError):
            raise Fault("invalid_input", 400) from None
        return await run_in_threadpool(site.post, token(request), FormData(fields))
