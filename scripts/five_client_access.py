"""One-time registration change for the three existing desktop installations.

The caller stops the hub, verifies its checkpoint, owns the write transaction
and replaces the config before restarting. No token or grant is issued here.
"""

from personal_open_platform.hub.continuous import JOIN
from personal_open_platform.hub.store import digest, encode, require


def stage_desktops(db, clients, names, *, rollback=False):
    read = ["platform.use"]
    write = [*read, "memory.write"]
    before, after = (write, read) if rollback else (read, write)
    require(db.in_transaction and len(names) == len(set(names)) == 3)
    result = clients.copy()
    for name in names:
        app = clients[name]
        require(
            set(app) == {"name", "redirect_uri", "scopes"}
            and app["scopes"] == before
            and app["redirect_uri"].startswith("http://127.0.0.1:")
        )
        rows = db.execute(
            JOIN + "WHERE s.client=? AND h.revoked IS NULL", (name,)
        ).fetchall()
        require(len(rows) == 1)
        row = rows[0]
        require(
            row["audience"] == "hub"
            and not row["delegated"]
            and row["scopes"] == encode(read)
            and row["registration"] == digest(encode(app))
        )
        result[name] = {**app, "scopes": after}
        require(
            db.execute(
                """UPDATE sessions SET registration=?
                WHERE host=? AND registration=? AND version=? AND scopes=?
                AND host IN (SELECT id FROM hosts WHERE revoked IS NULL AND expires>unixepoch())""",
                (
                    digest(encode(result[name])),
                    row["id"],
                    row["registration"],
                    row["version"],
                    row["scopes"],
                ),
            ).rowcount
            == 1
        )
    return result
