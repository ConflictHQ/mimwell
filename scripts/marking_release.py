#!/usr/bin/env python3
"""Marking-aware release of records that leave the well (#588, third slice).

The publication feed, the publish-up export and the served compiled artifacts
carry records to readers the well does not identify. This module cuts each
record down to the properties a given level covers, with the same fail-closed
`markings.redact_record` the MCP server uses.

`release_level` decides the level a parent is entitled to: the `ceiling` its
enrollment carries (federation_enrollment), `public` when there is none or it is
not a known level. The caller passes an enrollment whose ceiling it has verified
(enrollment_ceiling.trusted); the feed and publish-up cut at that level and
audit every release above `public`. A well that declares no markings is
unchanged (same objects).

Two more levels of marking apply through the same path (#588, fourth slice).
A kind may declare a default `marking`: it covers every property of the kind
that carries no marking of its own (declared or not, so a key the schema never
named still fails closed), and a property's own marking, or an entry in the
kind's `markings` map, overrides it. A record may carry a `marking` of its own
that covers the whole record: above the reader, only `id` and `kind` stay. A
`marking` that is not a known level, null included, is `client-restricted`.
Both are applied by `redact_node`, so every caller of `redact_nodes` has them.

Pass `audit` to `redact_node` or `redact_nodes` to emit one audit line per
record that loses a property: capabilities.audit_entry() shape, one JSON line
on stderr (the host's feed) and a copy in the local audit buffer when
BRAIN_AUDIT_BUFFER is set (audit_buffer.py). Names of withheld keys are logged,
never values. Without `audit` nothing is emitted.

Reads no files and no clock; `audit` writes only to stderr and the buffer.
"""
from __future__ import annotations

import json
import sys

import audit_buffer
import capabilities
import kind_map
import markings

_ID_KEYS = ("id", "kind")


class Declaration(tuple):
    """A (properties, markings) pair that also carries the kind's default marking, or None."""

    default = None
    unranked = False  # the kind's marking is present but not a known level

    def __new__(cls, props, marks, default=None, unranked=False):
        self = super().__new__(cls, (props, marks))
        self.default = default
        self.unranked = unranked
        return self


def release_level(enrollment=None) -> str:
    """The level a parent may be given: the enrollment's ceiling, else public."""
    ceiling = enrollment.get("ceiling") if isinstance(enrollment, dict) else None
    return ceiling if ceiling in markings.MARKINGS else markings.LEAST_RESTRICTIVE


def declarations(schema) -> dict:
    """Folded node kind -> (properties, markings) for kinds of `schema` that declare either.

    A kind with a null node declares under its id (kind_map.node_kinds). Kinds
    sharing a node kind are combined: every property list applies and each
    named marking takes the more restrictive level. Look one up with `declaration`."""
    out = {}
    kinds = schema.get("kinds") if isinstance(schema, dict) else None
    for kind in kinds if isinstance(kinds, list) else []:
        if not isinstance(kind, dict):
            continue
        props, marks = kind.get("properties"), kind.get("markings")
        default = markings.normal(kind["marking"]) if "marking" in kind else None
        if props in (None, []) and marks in (None, {}) and default is None:
            continue
        for node_kind in kind_map.node_kinds(kind):
            key = kind_map.fold(node_kind)
            unranked = "marking" in kind and kind["marking"] not in markings.MARKINGS
            new = Declaration(props if props is not None else [], marks, default, unranked)
            out[key] = _combine(out[key], new) if key in out else new
    return out


def _combine(a, b):
    props = [p for decl in (a, b) for p in (decl[0] if isinstance(decl[0], list) else [])]
    defaults = [d.default for d in (a, b) if d.default is not None]
    default = max(defaults, key=_rank) if defaults else None
    unranked = a.unranked or b.unranked
    ma, mb = a[1], b[1]
    if ma is not None and not isinstance(ma, dict) or mb is not None and not isinstance(mb, dict):
        return Declaration(props, ma if ma is not None and not isinstance(ma, dict) else mb, default, unranked)  # malformed hides the record
    if ma is None and mb is None:
        return Declaration(props, None, default, unranked)
    marks = dict(ma or {})
    for name, level in (mb or {}).items():
        if name not in marks or _rank(level) > _rank(marks[name]):
            marks[name] = level
    return Declaration(props, marks, default, unranked)


def _rank(level) -> int:
    """Restrictiveness of a marking; an unknown value ranks as the most restrictive."""
    return markings.MARKINGS.index(level) if level in markings.MARKINGS else len(markings.MARKINGS)


def declaration(decls: dict, node_kind):
    """The (properties, markings) `decls` holds for a node kind, or None."""
    return decls.get(kind_map.fold(node_kind)) if isinstance(node_kind, str) else None


def _cut(node: dict, decls: dict, level):
    """`node` cut to `level` by its record marking, its kind's declarations and default marking."""
    if markings.record_hidden(node, level):
        return {k: node[k] for k in _ID_KEYS if k in node}
    decl = declaration(decls, node.get("kind"))
    if decl is None:
        return node
    kept = markings.redact_record(node, decl[0], level, decl[1], getattr(decl, "default", None))
    return {**kept, **{k: node[k] for k in _ID_KEYS if k in node}}


def restricts(node, decls: dict) -> bool:
    """Whether redaction can change `node` at all: its kind declares something or it carries a marking."""
    return isinstance(node, dict) and ("marking" in node or declaration(decls, node.get("kind")) is not None)


def redaction_entry(node: dict, cut: dict, level, *, surface: str, principal: dict, now) -> dict | None:
    """The audit entry for a record `cut` lost properties of, or None when nothing was withheld."""
    withheld = sorted(str(k) for k in set(node) - set(cut))
    if not withheld:
        return None
    decision = {"capability": "read", "allowed": True, "reason": f"redacted:{level}", "surface": surface}
    return {**capabilities.audit_entry(decision, principal, now), "event": "redaction",
            "record": node.get("id"), "clearance": level, "withheld": withheld}


def emit(entry: dict, *, stream=None, buffer=None) -> None:
    """One JSON line on stderr (the host's feed), and the local buffer when BRAIN_AUDIT_BUFFER is set."""
    print(json.dumps(entry, sort_keys=True), file=stream if stream is not None else sys.stderr, flush=True)
    buffer = buffer if buffer is not None else audit_buffer.AuditBuffer.from_environment()
    if buffer is not None:
        buffer.append(entry)


def redact_node(node, decls: dict, level: str, audit: dict | None = None):
    """`node` cut to `level`; the very object when nothing applies. id and kind stay.

    `audit` is {surface, principal, now}, plus optional `stream` and `buffer` for the sinks; with
    it, a record that lost properties emits one audit entry (see `emit`)."""
    if not isinstance(node, dict):
        return node
    cut = _cut(node, decls, level)
    if audit is not None and cut is not node:
        entry = redaction_entry(node, cut, level, surface=audit["surface"], principal=audit["principal"], now=audit["now"])
        if entry is not None:
            emit(entry, stream=audit.get("stream"), buffer=audit.get("buffer"))
    return cut


def redact_nodes(nodes, schema, level: str | None = None, audit: dict | None = None) -> list:
    """Every node of `nodes` cut to `level` (default: public) under `schema`'s declarations."""
    decls = declarations(schema)
    level = markings.LEAST_RESTRICTIVE if level is None else level
    return [redact_node(n, decls, level, audit) for n in nodes]
