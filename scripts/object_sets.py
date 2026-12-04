#!/usr/bin/env python3
"""Object-set queries over the brain accessor (#590, first slice).

A query is a small declarative JSON document (schemas/object-set-query.schema.json):
start from a kind, filter on properties, follow links, sort, page, or aggregate.
There is no expression language. `run` executes it ONLY through the brain_store
accessor verbs (search, neighbors, subgraph), so it answers identically on the
json and sqlite stores.

Policy comes before results. Every record is read through `Reader` first: a
record the reader may not read does not exist for the query, so it cannot be
counted, grouped, traversed through or used to reach another record. A property
above the reader's clearance is removed from the record before any filter, sort
or group sees it, so a filter on it behaves as if the property were absent. A
link counts only when both ends and the link itself are readable.

Nothing here reads files, the clock or the network; the store and the property
schema are passed in.
"""
from __future__ import annotations

import base64
import hashlib
import json

import kind_map
import markings

DEFAULT_LIMIT = 100
MAX_LIMIT = 1000
MAX_STEPS = 5
_DIRECTIONS = ("in", "out", "both")
_RANGE_KEYS = ("gt", "gte", "lt", "lte")
_OPERATORS = ("eq", "in", "range", "exists")


class QueryError(ValueError):
    """The query, or its cursor, is malformed."""


class Reader:
    """Who is asking: a clearance level and, optionally, an access gate.

    `gate` is an access_gate.Gate and `email` the identity it is asked about.
    With no gate, record paths are not restricted; property markings still apply.
    """

    def __init__(self, clearance="public", email=None, gate=None):
        self.clearance = clearance
        self.email = email
        self.gate = gate


def _cls(value) -> str:
    if isinstance(value, bool):
        return "b"
    if isinstance(value, (int, float)):
        return "n"
    if isinstance(value, str):
        return "s"
    return "o"


def _canon(value) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":"))


def _sort_key(value) -> tuple:
    cls = _cls(value)
    if cls == "n":
        return (0, value)
    if cls == "s":
        return (1, value)
    if cls == "b":
        return (2, value)
    return (3, _canon(value))


# ----------------------------------------------------------------------------
# Validation
# ----------------------------------------------------------------------------


def _only(obj, allowed, where):
    if not isinstance(obj, dict):
        raise QueryError(f"{where} must be an object")
    extra = sorted(set(obj) - set(allowed))
    if extra:
        raise QueryError(f"{where}: unknown key {extra[0]!r}")


def _name(value, where):
    if not isinstance(value, str) or not value or value != value.strip():
        raise QueryError(f"{where} must be a non-empty string without surrounding space")
    return value


def _check_where(where, path):
    if not isinstance(where, list):
        raise QueryError(f"{path} must be a list")
    for i, flt in enumerate(where):
        at = f"{path}[{i}]"
        _only(flt, ("property",) + _OPERATORS, at)
        _name(flt.get("property"), f"{at}.property")
        ops = [op for op in _OPERATORS if op in flt]
        if len(ops) != 1:
            raise QueryError(f"{at} needs exactly one of {', '.join(_OPERATORS)}")
        op = ops[0]
        if op == "in" and not (isinstance(flt["in"], list) and flt["in"]):
            raise QueryError(f"{at}.in must be a non-empty list")
        if op == "exists" and not isinstance(flt["exists"], bool):
            raise QueryError(f"{at}.exists must be true or false")
        if op == "range":
            rng = flt["range"]
            _only(rng, _RANGE_KEYS, f"{at}.range")
            if not rng:
                raise QueryError(f"{at}.range needs at least one bound")
            for key, bound in rng.items():
                if _cls(bound) not in ("n", "s"):
                    raise QueryError(f"{at}.range.{key} must be a number or a string")
            if len({_cls(b) for b in rng.values()}) > 1:
                raise QueryError(f"{at}.range bounds must all be numbers or all be strings")


def validate_query(query) -> dict:
    """Return the query when well formed; raise QueryError otherwise."""
    _only(query, ("from", "traverse", "sort", "limit", "cursor", "aggregate"), "query")
    start = query.get("from")
    _only(start, ("kind", "where"), "from")
    _name(start.get("kind"), "from.kind")
    _check_where(start.get("where", []), "from.where")
    steps = query.get("traverse", [])
    if not isinstance(steps, list) or len(steps) > MAX_STEPS:
        raise QueryError(f"traverse must be a list of at most {MAX_STEPS} steps")
    for i, step in enumerate(steps):
        at = f"traverse[{i}]"
        _only(step, ("link", "direction", "kind", "where"), at)
        _name(step.get("link"), f"{at}.link")
        if step.get("direction", "out") not in _DIRECTIONS:
            raise QueryError(f"{at}.direction must be one of {', '.join(_DIRECTIONS)}")
        if "kind" in step:
            _name(step["kind"], f"{at}.kind")
        _check_where(step.get("where", []), f"{at}.where")
    sort = query.get("sort", [])
    if not isinstance(sort, list):
        raise QueryError("sort must be a list")
    for i, spec in enumerate(sort):
        _only(spec, ("property", "order"), f"sort[{i}]")
        _name(spec.get("property"), f"sort[{i}].property")
        if spec.get("order", "asc") not in ("asc", "desc"):
            raise QueryError(f"sort[{i}].order must be asc or desc")
    if "limit" in query:
        limit = query["limit"]
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= MAX_LIMIT:
            raise QueryError(f"limit must be an integer from 1 to {MAX_LIMIT}")
    if "cursor" in query and not isinstance(query["cursor"], str):
        raise QueryError("cursor must be a string")
    agg = query.get("aggregate")
    if agg is not None:
        _only(agg, ("group_by",), "aggregate")
        if "group_by" in agg:
            _name(agg["group_by"], "aggregate.group_by")
        for key in ("sort", "limit", "cursor"):
            if key in query:
                raise QueryError(f"{key} cannot be combined with aggregate")
    return query


# ----------------------------------------------------------------------------
# Cursor
# ----------------------------------------------------------------------------


def _fingerprint(query: dict) -> str:
    body = {k: v for k, v in query.items() if k not in ("cursor", "limit")}
    return hashlib.sha256(_canon(body).encode("utf-8")).hexdigest()[:16]


def _encode_cursor(query: dict, offset: int) -> str:
    raw = _canon({"q": _fingerprint(query), "o": offset}).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _decode_cursor(query: dict, cursor: str) -> int:
    try:
        raw = base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4))
        body = json.loads(raw.decode("utf-8"))
        offset = body["o"]
        if body["q"] != _fingerprint(query) or isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
            raise ValueError
    except (ValueError, KeyError, TypeError):
        raise QueryError("cursor is not valid for this query") from None
    return offset


# ----------------------------------------------------------------------------
# Execution
# ----------------------------------------------------------------------------


def _prop(record: dict, name: str):
    """The value of property `name` on a record, or None.

    A compiled brain keeps a node's typed values under node["data"]; a flat
    record keeps them on the top level. Both are read here, so filter, sort
    and group agree. The container "data" itself is never a property.
    """
    if name == "data":
        return None
    if record.get(name) is not None:
        return record[name]
    data = record.get("data")
    return data.get(name) if isinstance(data, dict) else None


def _matches(record: dict, flt: dict) -> bool:
    value = _prop(record, flt["property"])
    have = value is not None
    if "exists" in flt:
        return have == flt["exists"]
    if not have:
        return False
    if "eq" in flt:
        return _cls(value) == _cls(flt["eq"]) and value == flt["eq"]
    if "in" in flt:
        return any(_cls(value) == _cls(v) and value == v for v in flt["in"])
    bounds = flt["range"]
    if _cls(value) != _cls(next(iter(bounds.values()))) or _cls(value) not in ("n", "s"):
        return False
    return ((("gt" not in bounds) or value > bounds["gt"])
            and (("gte" not in bounds) or value >= bounds["gte"])
            and (("lt" not in bounds) or value < bounds["lt"])
            and (("lte" not in bounds) or value <= bounds["lte"]))


def readable_record(node, reader, declarations):
    """Apply native record and property visibility to one projected node."""
    gate, email = reader.gate, reader.email
    if gate is not None and not gate.filter_graph({"nodes": [node], "edges": []}, email)["nodes"]:
        return None
    # Every schema kind sharing this node kind applies; each hides what it
    # marks, so a property is hidden when any of them hides it.
    if markings.record_hidden(node, reader.clearance):
        return {k: node[k] for k in ("id", "kind") if k in node}
    rec = node
    for decl in declarations:
        default = markings.normal(decl["marking"]) if "marking" in decl else None
        args = (decl.get("properties"), reader.clearance, decl.get("markings"), default)
        rec = markings.redact_record(rec, *args)
        # Typed values of a compiled node live under "data": redact that too.
        if "data" in rec and not isinstance(rec["data"], dict):
            del rec["data"]
        elif "data" in rec:
            rec["data"] = markings.redact_record(rec["data"], *args)
    # A record that lost its identity or kind to redaction is not readable.
    if not isinstance(rec.get("id"), str) or not isinstance(rec.get("kind"), str):
        return None
    return rec


class _Run:
    def __init__(self, store, reader, schema):
        self.store = store
        self.reader = reader or Reader()
        # Declarations are found by the NODE kind compiled records carry.
        self.kinds = kind_map.by_node_kind(schema)
        self._seen = {}

    def record(self, node):
        """The reader's view of a node, or None when it may not read it."""
        nid = node.get("id") if isinstance(node, dict) else None
        if not isinstance(nid, str):
            return None
        if nid not in self._seen:
            self._seen[nid] = self._read(node)
        return self._seen[nid]

    def _read(self, node):
        return readable_record(node, self.reader, self.kinds.get(kind_map.fold(node.get("kind", "")), [{}]))

    def start(self, spec):
        kind = spec["kind"]
        out = {}
        # A store that can list a kind directly does (an indexed query); otherwise search
        # matches the kind field by substring, so it returns every node of the kind. The
        # exact comparison is made on the reader's view either way.
        by_kind = getattr(self.store, "nodes_of_kind", None)
        named = [f["eq"] for f in spec.get("where", []) if f.get("property") == "id" and isinstance(f.get("eq"), str)]
        if named:
            # A filter on the record's own id can only match that record: read it alone
            # instead of every record of the kind. The filters still run on the reader's view.
            node = self.store.get_node(named[0])
            candidates = [node] if isinstance(node, dict) else []
        else:
            candidates = by_kind(kind) if callable(by_kind) else self.store.search(kind)
        for node in candidates:
            rec = self.record(node)
            if rec is not None and rec["kind"] == kind:
                out[rec["id"]] = rec
        return self._filter(out, spec.get("where", []))

    @staticmethod
    def _filter(recs, where):
        return {i: r for i, r in recs.items() if all(_matches(r, f) for f in where)}

    def _edge_readable(self, src, dst, edge):
        gate = self.reader.gate
        if gate is None:
            return True
        graph = {"nodes": [src, dst], "edges": [edge]}
        return bool(gate.filter_graph(graph, self.reader.email)["edges"])

    def hop(self, frontier, step):
        link, direction = step["link"], step.get("direction", "out")
        found = {}
        many = getattr(self.store, "neighbors_many", None)
        adjacent = many(sorted(frontier), direction, link) if callable(many) else None
        for sid in sorted(frontier):
            cands = {}
            for node in (adjacent[sid] if adjacent is not None else self.store.neighbors(sid, direction, link)):
                rec = self.record(node)
                if rec is not None:
                    cands[rec["id"]] = node
            if cands and self.reader.gate is not None:
                cands = self._linked(sid, cands, link, direction)
            for cid in cands:
                found[cid] = self._seen[cid]
        if "kind" in step:
            found = {i: r for i, r in found.items() if r["kind"] == step["kind"]}
        return self._filter(found, step.get("where", []))

    def _linked(self, sid, cands, link, direction):
        """Keep the candidates joined to `sid` by at least one readable link."""
        src = self.store.get_node(sid)
        graph = self.store.subgraph([sid, *cands])
        keep = {}
        for edge in graph["edges"]:
            if edge.get("rel") != link:
                continue
            a, b = edge["source"], edge["target"]
            if direction in ("out", "both") and a == sid and b in cands:
                other = b
            elif direction in ("in", "both") and b == sid and a in cands:
                other = a
            else:
                continue
            if other not in keep and self._edge_readable(src, cands[other], edge):
                keep[other] = cands[other]
        return keep


def _order(recs, sort):
    items = [recs[i] for i in sorted(recs)]
    for spec in reversed(sort):
        prop = spec["property"]
        have = [r for r in items if _prop(r, prop) is not None]
        lack = [r for r in items if _prop(r, prop) is None]
        have.sort(key=lambda r: _sort_key(_prop(r, prop)), reverse=spec.get("order", "asc") == "desc")
        items = have + lack
    return items


def run(query: dict, reader: Reader | None = None, *, schema: dict | None = None, store=None) -> dict:
    """Execute `query` and return the reader's view of the answer.

    A row result is {"records": [...], "next_cursor": str | None}; records are
    the reader's redacted view. An aggregate result is {"count": n} or
    {"count": n, "groups": [{"value": v, "count": c}, ...]}. `schema` is the
    composed brain-schema (its kinds' properties and markings). `store` is
    anything with the accessor verbs; it defaults to the configured brain_store.
    """
    validate_query(query)
    if store is None:
        import brain_store as store
    ctx = _Run(store, reader, schema)
    current = ctx.start(query["from"])
    for step in query.get("traverse", []):
        current = ctx.hop(current, step)
    agg = query.get("aggregate")
    if agg is not None:
        if "group_by" not in agg:
            return {"count": len(current)}
        groups: dict[str, list] = {}
        for rec in current.values():
            value = _prop(rec, agg["group_by"])
            groups.setdefault(_canon(value), [value, 0])[1] += 1
        ordered = sorted(groups.values(), key=lambda g: (g[0] is None, _sort_key(g[0])))
        return {"count": len(current), "groups": [{"value": v, "count": c} for v, c in ordered]}
    offset = _decode_cursor(query, query["cursor"]) if "cursor" in query else 0
    limit = query.get("limit", DEFAULT_LIMIT)
    rows = _order(current, query.get("sort", []))
    page = rows[offset:offset + limit]
    more = offset + limit < len(rows)
    return {"records": page, "next_cursor": _encode_cursor(query, offset + limit) if more else None}
