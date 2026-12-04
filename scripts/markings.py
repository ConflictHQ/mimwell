#!/usr/bin/env python3
"""Typed properties and property-level markings (#588, first slice).

A kind may declare typed properties, each with an optional marking. This module
holds the closed vocabularies and one pure function, `redact_record`, that
removes the properties a reader's clearance does not cover. It fails closed: a
marking that is not one of the four known levels is treated as the most
restrictive level, and a reader whose clearance is not a known level is treated
as having the least.

`redact_record` reads no files, the clock or the network. `load_clearance` and
`clearance_for` map a reader to a level (#588, second slice): the MCP server
enforces redaction with them; the publication feed, publish-up and the compile
step do not yet.
"""
from __future__ import annotations

import json
from pathlib import Path

# Ordered from least to most restrictive. The order is the decision.
MARKINGS = ("public", "internal", "confidential", "client-restricted")

PROPERTY_TYPES = ("string", "number", "boolean", "date", "enum", "reference", "money")

MOST_RESTRICTIVE = MARKINGS[-1]
LEAST_RESTRICTIVE = MARKINGS[0]


def _rank(level, fallback: str) -> int:
    """Rank of a known level; an unknown or malformed value ranks as `fallback`."""
    if isinstance(level, str) and level in MARKINGS:
        return MARKINGS.index(level)
    return MARKINGS.index(fallback)


def normal(level) -> str:
    """A declared marking as a known level: anything else is the most restrictive."""
    return level if level in MARKINGS else MOST_RESTRICTIVE


def record_hidden(record, clearance) -> bool:
    """Whether the record's own `marking` (any present value, null included) is above `clearance`."""
    return isinstance(record, dict) and "marking" in record and _rank(record["marking"], MOST_RESTRICTIVE) > _rank(clearance, LEAST_RESTRICTIVE)


def redact_record(record: dict, properties: list, clearance, markings: dict | None = None, default=None) -> dict:
    """Return a copy of `record` without the properties above `clearance`.

    `properties` is the kind's declared list of {name, type, marking?}. A
    property with no marking is unrestricted. A property whose marking is
    present but not a known level (null included) is treated as the most
    restrictive level. A
    record key that is not declared passes through unchanged. The input is
    never mutated. `markings` is the kind's optional name-to-marking map, applied
    to every key it names whether or not the key is in `properties`; when a
    property has both, the more restrictive applies. A `markings` value that is
    not a dict is malformed and hides the whole record. `default` is the kind's
    default marking (a known level, see `normal`): above the reader, every key
    that no property or `markings` entry marks is removed, except id, kind and
    marking.
    """
    if not isinstance(record, dict):
        return {}
    if markings is not None and not isinstance(markings, dict):
        return {}
    reader = _rank(clearance, LEAST_RESTRICTIVE)
    hidden = set()
    for prop in properties if isinstance(properties, list) else []:
        if not isinstance(prop, dict) or not isinstance(prop.get("name"), str):
            continue
        # Only an absent key means unmarked; a present null or odd value fails closed.
        if "marking" in prop and _rank(prop["marking"], MOST_RESTRICTIVE) > reader:
            hidden.add(prop["name"])
    # The map is applied to any key it names, declared or not, so a marking the
    # gate never saw (a federated or published schema) is still honoured.
    for name, level in (markings or {}).items():
        if _rank(level, MOST_RESTRICTIVE) > reader:
            hidden.add(name)
    if default is not None and _rank(default, MOST_RESTRICTIVE) > reader:
        own = {p["name"] for p in properties if isinstance(p, dict) and isinstance(p.get("name"), str) and "marking" in p} \
            if isinstance(properties, list) else set()
        own |= set(markings or {})
        hidden |= {key for key in record if key not in own and key not in ("id", "kind", "marking")}
    return {key: value for key, value in record.items() if key not in hidden}


def load_clearance(path) -> dict:
    """The reader-to-level mapping at `path`: {level: [reader, ...]}.

    A missing, unreadable or malformed file, or an entry that is not a known
    level naming a list of strings, grants nothing: every reader is then at the
    least-restrictive level.
    """
    try:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(raw, dict):
        return {}
    out = {}
    for level, readers in raw.items():
        if level in MARKINGS and isinstance(readers, list):
            out[level] = [r.strip().lower() for r in readers if isinstance(r, str) and r.strip()]
    return out


def clearance_for(mapping: dict, email) -> str:
    """The highest level `mapping` grants the reader; `public` when none.

    A reader entry with an `@` is the whole address; one without matches the
    local part, as in the access block's owner lists. Case is ignored.
    """
    identity = email.strip().lower() if isinstance(email, str) else ""
    if not identity:
        return LEAST_RESTRICTIVE
    best = LEAST_RESTRICTIVE
    for level, readers in (mapping or {}).items():
        if level not in MARKINGS or _rank(level, LEAST_RESTRICTIVE) <= _rank(best, LEAST_RESTRICTIVE):
            continue
        if any(r == identity or ("@" not in r and r == identity.split("@")[0]) for r in readers):
            best = level
    return best
