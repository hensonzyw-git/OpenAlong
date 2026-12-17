"""Migrate the existing read-only services and registrations under one DB lock.

Run offline with a matching authorization checkpoint. The caller installs the
returned config and checks the checkpoint before restarting. Session scopes,
tokens and object grants only change in the separate consent and grant flows.
"""

from dataclasses import replace

from personal_open_platform.hub.continuous import JOIN
from personal_open_platform.hub.entry import WRITE_SCOPES
from personal_open_platform.hub.services import (
    PERSONAL,
    READ,
    WRITE,
    action_scope,
)
from personal_open_platform.hub.store import digest, encode, require


def scopes(audience, expanded):
    if audience == "hub":
        return ["platform.use", *(WRITE_SCOPES if expanded else ("memory.write",))]
    actions = READ[audience] | WRITE[audience] if expanded else PERSONAL[audience][1]
    return sorted({action_scope(a) for a in actions})


def stage_write_access(
    db, owner, audience, clients, names, endpoints, schemas, *, rollback=False
):
    require(db.in_transaction and audience in ("hub", *PERSONAL))
    providers = set(PERSONAL) if audience == "hub" else {audience}
    require(len(names) == len(set(names)) == (4 if audience == "hub" else 1))
    require(
        len(endpoints) == len(providers)
        and {e.provider for e in endpoints} == providers
    )
    require(
        not db.execute(
            "SELECT 1 FROM requests WHERE state IN ('pending', 'in_progress', 'sent_for_review', 'unknown')"
        ).fetchone()
    )
    result = clients.copy()
    for name in names:
        app = clients[name]
        delegated = audience != "hub"
        require(bool(app.get("secret_hash")) == delegated)
        require(app["scopes"] == scopes(audience, rollback))
        rows = db.execute(
            JOIN + "WHERE s.client=? AND h.revoked IS NULL", (name,)
        ).fetchall()
        require(len(rows) == 1)
        row = rows[0]
        require(
            row["owner"] == owner
            and row["audience"] == audience
            and row["delegated"] == delegated
            and row["scopes"] == encode(sorted(scopes(audience, False)))
            and row["registration"] == digest(encode(app))
        )
        result[name] = {**app, "scopes": scopes(audience, not rollback)}
        require(
            db.execute(
                """UPDATE sessions SET registration=? WHERE host=? AND registration=?
            AND host IN (SELECT id FROM hosts WHERE revoked IS NULL AND expires>unixepoch())""",
                (digest(encode(result[name])), row["id"], row["registration"]),
            ).rowcount
            == 1
        )
    updated = []
    for ep in endpoints:
        k = ep.provider
        require(bool(ep.delegation) == (audience == "hub"))
        require(set(schemas[k]) == READ[k] | WRITE[k])
        minimal = {a: schemas[k][a] for a in PERSONAL[k][1]}
        require(ep.schemas == (schemas[k] if rollback else minimal))
        new = replace(ep, schemas=minimal if rollback else schemas[k])
        require(
            db.execute(
                """UPDATE services SET contract=?,actions=? WHERE owner=? AND audience=?
            AND provider=? AND resource=? AND contract=? AND actions=? AND status='active'""",
                (
                    new.fingerprint,
                    encode(sorted(new.schemas)),
                    owner,
                    audience,
                    k,
                    ep.resource,
                    ep.fingerprint,
                    encode(sorted(ep.schemas)),
                ),
            ).rowcount
            == 1
        )
        updated.append(new)
    return result, updated
