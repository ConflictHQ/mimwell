"""One rule for matching a schema kind to the node kinds compiled records carry.

A schema kind's `id` ("raid-item", "glossary-term") often differs from the node
kind its compiled records carry ("Risk", "Term"). `node` is a string, a list of
strings, or absent (null). Consumers use these functions instead of comparing
ids and node kinds themselves, so a mismatch cannot silently find nothing (or,
for markings, fail open).

Two decisions, made once here:

* Comparison depends on the direction of the error. Where a miss would reveal
  data (marking declarations, redaction: marking_release, object_sets) kinds
  are compared folded (`fold`): case and hyphens are ignored, so "OpenQuestion"
  and "open-question" are the same kind, and a spelling drift fails closed.
  Where a match would release or count records (population counts, release
  selectors, publication allow-sets, admit) the declared `node` is compared
  literally against the compiled kind. That `node` is enum-validated by
  check-brain-schema, so a drifted spelling is rejected at check time instead
  of being papered over; folding there would widen what is released or counted.
* A kind with `node: null` has three meanings, each a named function and each
  used where a mistake fails safe (owner decision, 2026-11-18). Where a miss
  would reveal data (marking declarations, redaction) the records carry the
  kind's id, folded: `node_kinds`. Where a match would release or count records
  (publication allow-sets, population counts, record kinds listed to a caller) a
  null node means no compiled records, compared literally: `declared_node_kinds`.
  Where functions read records they query the kind's TitleCase storage name
  ("open-question" -> "OpenQuestion", the form compiled records carry):
  `stored_node_kinds`. Kinds such as `doc` and `wiki-page` are never compiled, so
  a null node must not publish or count a compiled node that merely shares their
  name.

marking_release (the MCP path, feeds, publish-up) and object_sets both use
`node_kinds`, folded, so they redact the same records. The release, count and
publication consumers use `declared_node_kinds`, compared literally. Functions
(ontology_functions) use `stored_node_kinds` to choose what to read.

Readers that check the shape of `node` rather than mapping it keep their own
check on purpose, because they refuse a drifted declaration and map nothing:
check-brain-schema (the enum-validated list-of-strings rule), the collection
contract in knowledge_store (a collection kind needs one explicit string, never a
list or null) and collection_authority (a malformed declaration is refused).
"""
from __future__ import annotations

import re


def fold(kind) -> str:
    """Comparison key. Node kinds are TitleCase ("OpenQuestion"), schema ids are
    hyphenated lower case ("open-question"); both fold to "openquestion"."""
    return str(kind).lower().replace("-", "")


def node_kinds(kind) -> list[str]:
    """The node kinds of a schema kind: its `node` (string or list), else its id."""
    if not isinstance(kind, dict):
        return []
    node = kind.get("node")
    names = [n for n in (node if isinstance(node, list) else [node]) if isinstance(n, str) and n]
    if names:
        return names
    return [kind["id"]] if isinstance(kind.get("id"), str) and kind["id"] else []


def declared_node_kinds(kind) -> list[str]:
    """Only the node kinds the kind explicitly declares (string or list); a null
    or absent node declares none. Use where a match would release or count records."""
    if not isinstance(kind, dict):
        return []
    node = kind.get("node")
    return [n for n in (node if isinstance(node, list) else [node]) if isinstance(n, str) and n]


def stored_node_kinds(kind) -> list[str]:
    """The node kinds a function queries for a schema kind: its declared `node` (string or
    list), else its id in TitleCase ("open-question" -> "OpenQuestion"), the form compiled
    records carry. Use where functions read records."""
    if not isinstance(kind, dict):
        return []
    declared = declared_node_kinds(kind)
    if declared:
        return declared
    name = "".join(w.capitalize() for w in re.split(r"[-._]", kind["id"]) if w) if isinstance(kind.get("id"), str) else ""
    return [name] if name else []


def schema_kinds(node_kind, schema) -> list[dict]:
    """The schema kinds whose node kinds include `node_kind` (compared folded)."""
    if not isinstance(node_kind, str):
        return []
    key = fold(node_kind)
    kinds = (schema or {}).get("kinds") if isinstance(schema, dict) else None
    return [k for k in kinds or [] if isinstance(k, dict) and any(fold(n) == key for n in node_kinds(k))]


def by_node_kind(schema) -> dict[str, list[dict]]:
    """Folded node kind -> every schema kind of `schema` that maps to it.

    Several kinds may share a node kind (user-story and spec-node both carry
    Story); a consumer must apply all of them, never just one.
    """
    out: dict[str, list[dict]] = {}
    kinds = (schema or {}).get("kinds") if isinstance(schema, dict) else None
    for kind in kinds or []:
        for name in node_kinds(kind):
            out.setdefault(fold(name), []).append(kind)
    return out
