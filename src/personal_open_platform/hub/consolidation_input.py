"""Validate owner-selected material before it can enter a draft."""

import json
import re
from datetime import UTC, datetime, timedelta
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from . import memory
from .store import Fault, clean, digest, encode, require


def unpack(raw, lines):
    require(
        isinstance(raw, str) and len(raw.encode()) <= 1_000_000, "file_too_large", 400
    )
    fmt = ""
    if lines:
        rows = []
        for line, text in enumerate(raw.splitlines(), 1):
            if text.strip():
                topic, sep, value = text.partition("｜")
                if not sep:
                    topic, value = text.strip()[:24], text
                rows.append((line, {"topic": topic, "value": value}))
    else:
        try:
            data = json.loads(raw)
        except (ValueError, RecursionError):
            raise Fault("invalid_bundle", 400) from None
        if isinstance(data, dict):
            fmt = data.get("format")
            require(fmt in ("pop.memory/1", "pop.memory/2"), "invalid_bundle", 400)
            data = data.get("entries" if fmt == "pop.memory/2" else "items")
        require(isinstance(data, list), "invalid_bundle", 400)
        rows = list(enumerate(data, 1))
    require(0 < len(rows) <= 500, "invalid_bundle", 400)
    return fmt, rows


def ordinary(text):
    norm = memory.normal(text)
    require(not memory.SECRET.search(norm), "secret_rejected", 400)
    require(not memory.SENSITIVE.search(norm), "sensitive", 400)
    return text


def _zone(name):
    if not name:
        return None
    if re.fullmatch(r"[+-]\d\d:\d\d", name):
        return datetime.fromisoformat("2000-01-01T00:00" + name).tzinfo
    if name in ("Z", "UTC"):
        return UTC
    return ZoneInfo(name)


def _time(raw, zone, basis):
    # A date is an interval in its original timezone. Do not use the server's
    # timezone or a package's 'changed' timestamp as evidence of intent.
    if raw == "":
        return {}
    clean(raw, 40)
    if zone != "":
        ordinary(clean(zone, 64))
    require(
        re.fullmatch(
            r"\d{4}-\d\d-\d\d(?:[T ]\d\d:\d\d(?::\d\d)?(?:Z|[+-]\d\d:\d\d)?)?", raw
        ),
        "invalid_time",
        400,
    )
    precision = (
        "day" if len(raw) == 10 else ("second" if raw[16:17] == ":" else "minute")
    )
    evidence = {
        "expressed_at": raw,
        "timezone": zone,
        "time_basis": basis,
        "precision": precision,
    }
    try:
        start = datetime.fromisoformat(raw)
        tz = _zone(zone)
        if start.tzinfo is None:
            start = start.replace(tzinfo=tz)
            if start.utcoffset() != start.replace(fold=1).utcoffset():
                return evidence
        elif tz and start.astimezone(tz).utcoffset() != start.utcoffset():
            return evidence
        if start.tzinfo and basis == "owner":
            end = start + timedelta(**{precision + "s": 1})
            evidence["interval"] = [int(start.timestamp()), int(end.timestamp())]
    except ZoneInfoNotFoundError:
        return evidence
    except (ValueError, OverflowError, OSError):
        raise Fault("invalid_time", 400) from None
    return evidence


def _optional(value):
    return "" if value == "" else clean(value)


def validate(item, *, collection="", fmt=""):
    require(isinstance(item, dict), "invalid_input", 400)
    v2 = fmt == "pop.memory/2"
    aliases = item.get("aliases", [])
    require(isinstance(aliases, list) and len(aliases) <= 64, "invalid_aliases", 400)
    aliases = [clean(a) for a in aliases]
    scene = _optional(item.get("scene", ""))
    topic = clean(item.get("topic"))
    if v2:
        require(
            all(k in item for k in ("aliases", "scene", "base", "expires")),
            "invalid_bundle",
            400,
        )
        require(not scene or item.get("base"), "invalid_scene", 400)
    base = _optional(item.get("base", "")) or topic
    if not scene:
        require(memory.normal(base) == memory.normal(topic), "invalid_scene", 400)
        base = topic
    elif not v2 and memory.normal(base) == memory.normal(topic):
        topic = clean(f"{base}（{scene}）")
    collection, topic, value, sensitive = memory.preference(
        collection or item.get("collection") or "个人", topic, item.get("value")
    )
    raw_id = _optional(item.get("id", ""))
    source_id = _optional(item.get("source_id", ""))
    ordinary(" ".join([base, scene, *aliases]))
    for identifier in (source_id, raw_id):
        if not re.fullmatch("[a-f0-9]{32}", identifier):
            ordinary(identifier)
    require(type(item.get("sensitive", False)) is bool, "sensitive", 400)
    require(
        not (sensitive or item.get("sensitive") or item.get("confirm_sensitive")),
        "sensitive",
        400,
    )
    require(
        not memory.transient(" ".join([topic, base, scene, *aliases]), value),
        "transient",
        400,
    )
    norm = {memory.normal(a) for a in aliases}
    require(
        len(norm) == len(aliases)
        and memory.normal(topic) not in norm
        and memory.normal(base) not in norm,
        "invalid_aliases",
        400,
    )
    expires = item.get("expires")
    acquired = item.get("acquired")
    for stamp in (expires, acquired):
        require(
            stamp is None or (type(stamp) is int and 0 < stamp < 2**35),
            "invalid_time",
            400,
        )
    time = _time(
        item.get("expressed_at", ""),
        item.get("timezone", ""),
        "owner" if item.get("time_basis") == "owner" else "unknown",
    )
    return dict(
        collection=collection,
        topic=topic,
        value=value,
        base=base,
        scene=scene,
        aliases=aliases,
        expires=expires,
        acquired=acquired,
        ref=raw_id,
        source_id=source_id,
        **time,
    )


def identity(source, payload):
    # Do not interpret download time, package version or mtime as a change.
    data = {
        k: memory.normal(v) if isinstance(v, str) else v
        for k, v in payload.items()
        if k not in ("acquired", "source_id", "ref")
    }
    fingerprint = digest(encode(data))
    key = payload["source_id"] or payload["ref"] or fingerprint
    return digest(encode([memory.normal(source), key])), fingerprint


def winner(rows):
    """Return the only value supported by the latest non-overlapping evidence."""
    ordered = sorted(rows, key=lambda r: (r["topic"], r["value"], r["source"], r["id"]))
    if len({r["value"] for r in rows}) == 1:
        return ordered[0]
    reliable = [r for r in ordered if r.get("interval")]
    if reliable:
        latest = max(reliable, key=lambda r: r["interval"][0])
        # An undated copy of the same source item supplies no new ordering
        # evidence. Unknown dates on distinct opposing records still block.
        dated = {(r["source_key"], r["value"]) for r in reliable}
        if all(
            r["value"] == latest["value"]
            or (not r.get("expressed_at") and (r["source_key"], r["value"]) in dated)
            or (r.get("interval") and r["interval"][1] <= latest["interval"][0])
            for r in rows
        ):
            return latest
    return None
