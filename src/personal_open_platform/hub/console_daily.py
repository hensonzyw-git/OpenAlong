"""Owner-only daily settings, fold recovery and impact-bound deletion."""

import hmac
import json
import re

from . import accounts, continuous
from . import daily_model as model
from . import daily_project as dp
from . import daily_schema as schema
from .daily_maintenance import remove
from .protected import derive
from .store import Fault, digest, encode, now, require, uid


def query(params):
    allowed = {"view", "conversation", "version", "page", "q"}
    require(
        params.keys() <= allowed and all(len(params.getlist(k)) == 1 for k in params),
        "invalid_input",
        400,
    )
    view = params.get("view", "list")
    required = {"conversation": "conversation", "delivery": "version"}
    fields = {"view", "page"} if view in ("list", "folds", "conversation") else {"view"}
    if view == "list":
        fields.add("q")
    if view in required:
        name = required[view]
        fields.add(name)
        require(
            re.fullmatch("[0-9a-f]{32}", params.get(name, "")), "invalid_input", 400
        )
    require(
        view in ("list", "conversation", "delivery", "settings", "folds")
        and params.keys() <= fields
        and len(params.get("q", "")) <= 128
        and re.fullmatch("[1-9][0-9]{0,5}", params.get("page", "1")),
        "invalid_input",
        400,
    )
    return {**params, "view": view, "page": int(params.get("page", 1))}


def connections(db, hub, owner):
    for row in db.execute(
        continuous.JOIN + " WHERE h.owner=? AND h.revoked IS NULL", (owner,)
    ):
        try:
            dp.binding(db, hub.continuous, owner, row["id"])
        except Fault:
            continue
        status = "可用"
        if row["expires"] <= now():
            status = "已闲置过期"
        elif row["checked_until"] <= now():
            status = "角色待核验"
        grant = db.execute(
            "SELECT rights FROM daily_access WHERE owner=? AND host=?",
            (owner, row["id"]),
        ).fetchone()
        yield {
            "name": row["name"],
            "host": row["id"],
            "version": row["version"],
            "status": status,
            "rights": json.loads(grant[0]) if grant else [],
        }


def require_account(db, hub, owner):
    require(
        schema.installed(db)
        and hub.continuous.multi
        and dp.allowed_account(db, hub.continuous, owner),
        "not_found",
        404,
    )


def snapshot(db, hub, owner, params):
    require_account(db, hub, owner)
    p = dp.project(db, owner)
    result = {
        "dp": p,
        "params": params,
        "connections": list(connections(db, hub, owner)),
        "billing_ready": bool(model.billing() and model.ready()),
        "reasons": model.REASONS,
    }
    if not p:
        return result
    pid = p["project"]
    result.update(
        model_enabled=db.execute(
            "SELECT 1 FROM daily_model_grants WHERE owner=?", (owner,)
        ).fetchone(),
        runtime=db.execute(
            "SELECT paused_reason FROM daily_model_runtime WHERE owner=?", (owner,)
        ).fetchone(),
        attempts=db.execute(
            "SELECT started,status,reserved,cost FROM daily_attempts WHERE owner=? ORDER BY rowid DESC LIMIT 20",
            (owner,),
        ).fetchall(),
    )
    view = params["view"]
    offset = (params["page"] - 1) * 20
    if view in ("list", "delivery", "conversation"):
        clause = {
            "list": " AND (instr(d.title,?) OR instr(d.body,?))",
            "delivery": " AND d.version=?",
            "conversation": " AND c.id=?",
        }
        extra = (
            [params.get("q", "")] * 2
            if view == "list"
            else [params.get("version") or params.get("conversation")]
        )
        rows = db.execute(
            """SELECT d.title,d.version,d.filename,d.body,s.stored_at,c.expires,c.id AS cid
                 FROM daily_deliveries d JOIN daily_snapshots s ON s.id=d.snapshot
                 JOIN daily_conversations c ON c.id=s.conversation WHERE c.project=? AND c.expires>?"""
            + clause[view]
            + " ORDER BY s.stored_at DESC,d.rowid DESC LIMIT 21 OFFSET ?",
            (pid, now(), *extra, offset),
        ).fetchall()
        require(view == "list" or rows or offset, "not_found", 404)
        result.update(deliveries=rows[:20], more=len(rows) > 20)
    if view in ("conversation", "folds"):
        condition = " AND c.id=?" if view == "conversation" else " AND f.id IS NOT NULL"
        args = [params["conversation"]] if view == "conversation" else []
        rows = db.execute(
            """SELECT m.*,f.id AS fold,f.reason,f.revision,f.folded_at,f.restored_at,c.expires
            FROM daily_messages m JOIN daily_conversations c ON m.conversation=c.id
            LEFT JOIN daily_folds f ON f.message=m.id WHERE c.project=? AND c.expires>?"""
            + condition
            + " ORDER BY c.created DESC,c.id,m.seq LIMIT 21 OFFSET ?",
            (pid, now(), *args, offset),
        ).fetchall()
        result.update(messages=rows[:20], more=result.get("more") or len(rows) > 20)
    return result


def impact(db, hub, user, token, p, cid, expiry):
    require(now() < expiry <= now() + 300, "stale_preview", 409)
    require(
        db.execute(
            "SELECT 1 FROM daily_conversations WHERE id=? AND project=? AND expires>?",
            (cid, p["project"], now()),
        ).fetchone(),
        "not_found",
        404,
    )

    def rows(sql):
        return [tuple(r) for r in db.execute(sql, (cid,))]

    versions = rows("""SELECT d.version,d.title,s.id FROM daily_deliveries d JOIN daily_snapshots s
        ON d.snapshot=s.id WHERE s.conversation=? ORDER BY s.through_seq,d.slot""")
    folds = rows("SELECT id,revision FROM daily_folds WHERE conversation=? ORDER BY id")
    jobs = rows("""SELECT j.id,j.state FROM daily_jobs j JOIN daily_snapshots s ON j.snapshot=s.id
                  WHERE s.conversation=? ORDER BY j.id""")
    dependencies = rows("""WITH RECURSIVE children(id) AS (
        SELECT version FROM daily_deliveries d JOIN daily_snapshots s ON d.snapshot=s.id WHERE s.conversation=?
        UNION SELECT v.id FROM daily_versions v JOIN children t ON v.parent_id=t.id)
        SELECT v.id,v.retired FROM daily_versions v JOIN children t ON t.id=v.id ORDER BY v.id""")
    count = db.execute(
        "SELECT count(*) FROM daily_messages WHERE conversation=?", (cid,)
    ).fetchone()[0]
    payload = [
        user["owner"],
        digest(token),
        user["generation"],
        p["project"],
        cid,
        p["revision"],
        p["access_epoch"],
        hub.storage.term,
        [
            tuple(r)
            for r in db.execute(
                "SELECT host,revision FROM daily_access WHERE project=? ORDER BY host",
                (p["project"],),
            )
        ],
        versions,
        folds,
        jobs,
        dependencies,
        count,
        expiry,
    ]
    stamp = hmac.digest(
        derive(hub.storage.key, "daily-delete"), encode(payload).encode(), "sha256"
    ).hex()
    return {
        "proof": stamp,
        "expires": expiry,
        "versions": versions,
        "folds": folds,
        "jobs": jobs,
        "cid": cid,
        "count": count,
        "descendants": len(dependencies) - len(versions),
    }


def restore(db, pid, fid, revision):
    row = db.execute(
        """SELECT f.* FROM daily_folds f JOIN daily_conversations c ON c.id=f.conversation
        WHERE f.id=? AND c.project=? AND c.expires>?""",
        (fid, pid, now()),
    ).fetchone()
    require(row)
    if row["restored_at"] is not None:
        return "该片段已经恢复"
    require(str(row["revision"]) == revision, "stale_revision", 409)
    with schema.restricted(db, "restore"):
        require(
            db.execute(
                "UPDATE daily_folds SET revision=2,restored_at=? WHERE id=? AND revision=1",
                (now(), fid),
            ).rowcount
            == 1
        )
    schema.check_integrity(db)
    return "原文已恢复"


def manage(db, hub, owner, p, op, f):
    if op in ("enable", "pause", "resume", "close"):
        dp.change(db, owner, op)
        return
    require(p and p["state"] != "closed")
    if op in ("grant", "revoke"):
        rights = set(f.getlist("rights")) if op == "grant" else set()
        dp.grant(db, hub.continuous, owner, f.get("host"), rights)
    elif op in ("model_enable", "model_disable"):
        dp.cancel(db, p["project"])
        db.execute("DELETE FROM daily_model_grants WHERE owner=?", (owner,))
        if op == "model_enable":
            require(
                p["state"] == "active"
                and model.billing()
                and model.ready()
                and f.get("confirm") == "yes",
                "billing_unverified",
                409,
            )
            epoch = uid()
            db.execute(
                "INSERT INTO daily_model_grants VALUES(?,?,?,?,?,?,?)",
                (
                    owner,
                    p["project"],
                    epoch,
                    model.MODEL,
                    model.billing(),
                    model.RUN_CAP,
                    now(),
                ),
            )
            db.execute(
                """INSERT INTO daily_model_runtime VALUES(?,?,?,NULL,NULL,?)
                 ON CONFLICT(owner) DO UPDATE SET grant_epoch=excluded.grant_epoch,
                 paused_reason=NULL,changed=excluded.changed""",
                (owner, p["project"], epoch, now()),
            )
    else:
        raise Fault("invalid_action", 400)
    db.execute(
        "UPDATE daily_projects SET revision=?,changed=? WHERE owner=?",
        (uid(), now(), owner),
    )


def action(site, token, owner, f, until):
    hub = site.hub
    op = f["op"][3:]
    if op == "model_review":
        return site.page(
            token, "daily-project", daily_query={"view": "settings", "page": 1}
        )
    version = None
    if op == "grant":
        with hub.db() as db:
            require_account(db, hub, owner)
            row = dp.binding(db, hub.continuous, owner, f.get("host"))
            old = db.execute(
                "SELECT rights FROM daily_access WHERE host=?", (row["id"],)
            ).fetchone()
            version = row["version"]
        if not old or not set(f.getlist("rights")) <= set(json.loads(old[0])):
            hub.continuous.check_current(row)
    extra = {}
    with hub.db(op != "delete_preview") as db:
        user = accounts.session(db, token, f.get("csrf", ""))
        require(until > now() and user["owner"] == owner)
        require_account(db, hub, owner)
        p = dp.project(db, owner)
        require(
            f.get("revision", "") == (p["revision"] if p else ""), "stale_revision", 409
        )
        if version is not None:
            require(
                dp.binding(db, hub.continuous, owner, f["host"])["version"] == version
            )
        if op in ("delete_preview", "delete_confirm"):
            require(p)
            cid = f.get("conversation")
            exp = f.get("expires", "")
            require(
                op == "delete_preview" or re.fullmatch("[0-9]{1,12}", exp),
                "stale_preview",
                409,
            )
            change = impact(
                db,
                hub,
                user,
                token,
                p,
                cid,
                now() + 300 if op == "delete_preview" else int(exp),
            )
            if op == "delete_preview":
                extra["impact"] = change
            else:
                require(
                    hmac.compare_digest(
                        change["proof"].encode(), f.get("proof", "").encode()
                    ),
                    "stale_preview",
                    409,
                )
                with schema.restricted(db, "delete"):
                    remove(db, p["project"], cid, now())
                extra["notice"] = "已彻底删除该对话及其交付"
        elif op == "restore_fold":
            require(p)
            extra["notice"] = restore(
                db, p["project"], f.get("fold_id"), f.get("fold_revision")
            )
        else:
            with schema.restricted(db, "manage"):
                manage(db, hub, owner, p, op, f)
    if extra:
        return site.page(token, "daily-project", **extra)
    from .website import redirect

    return redirect("/console/daily-project")
