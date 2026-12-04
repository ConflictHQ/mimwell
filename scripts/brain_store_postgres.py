#!/usr/bin/env python3
"""Postgres compiled read store for the brain_store accessor (#601, #626).

A projection of the compiled app/brain.json into Postgres, answering every
accessor verb (get_node, search, neighbors, path, subgraph) with results
identical to the json backend: same order, same shapes. Like the sqlite store it
is derived and disposable: `sync` replaces it wholesale from the compiled graph,
and edits go to the sources or the authority, never here. It is separate from
the record authority (brain.authority).

The driver is the optional psycopg 3 the authority stores already use
(requirements-store-postgres.txt), imported only when a connection opens. The
connection string is never stored in this repository: it is resolved by
knowledge_store.resolve_store_dsn from the `brain.stores[]` entry whose id is
"read" (or the id given), whose `dsn.env` names the environment variable. That
is the same resolver the authority stores use, so the adopted-authority
validation of client.config.json is not skipped. Everything lives in one schema
(default `brain_read`) so a shared database is left alone.

Select it with `brain.store = "postgres"` in client.config.json; brain_store.backend()
then returns a PostgresBackend. Text the database cannot hold (a NUL byte, a lone
surrogate) is refused at sync with the node or edge named, because storing a
substitute would make search answer differently from the json backend.

Ordering matches the json backend because text keys use COLLATE "C" (byte order
of UTF-8, which is code point order, as Python sorts) and edges are sorted with
brain_store.edge_sort_key after the query, as the sqlite backend does.

Usage:  python3 scripts/brain_store_postgres.py sync [--brain app/brain.json]
                                                     [--store-id read] [--schema brain_read]
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections import deque
from collections.abc import Mapping

from brain_store import (_DIRS, _Backend, _JsonBackend, _like_escape, _read_stats, _trace,
                         edge_sort_key, search_haystack)
from sql_dialect import PostgresDialect

READ_STORE_ID = "read"
DEFAULT_SCHEMA = "brain_read"
_IDENT = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")

_SCHEMA = """
CREATE SCHEMA {s};
CREATE TABLE {s}.node (
  id          TEXT COLLATE "C" PRIMARY KEY,
  search_text TEXT NOT NULL,
  json        TEXT NOT NULL
);
CREATE TABLE {s}.edge (
  id   BIGINT PRIMARY KEY,
  src  TEXT COLLATE "C" NOT NULL,
  dst  TEXT COLLATE "C" NOT NULL,
  type TEXT COLLATE "C",
  json TEXT NOT NULL
);
CREATE TABLE {s}.meta (
  id   INTEGER PRIMARY KEY CHECK (id = 1),
  json TEXT NOT NULL
);
CREATE INDEX edge_src ON {s}.edge(src, type);
CREATE INDEX edge_dst ON {s}.edge(dst, type);
"""


class PostgresStoreError(RuntimeError):
    """The Postgres read store cannot be reached or configured."""


def _schema_name(schema: str) -> str:
    if not _IDENT.match(schema or ""):
        raise PostgresStoreError("schema must match [a-z_][a-z0-9_]* (at most 63 characters)")
    return schema


def _thaw(value):
    """A plain dict/list copy of the frozen config (MappingProxyType and tuples), which the
    authority resolver's JSON-schema validation requires."""
    if isinstance(value, Mapping):
        return {k: _thaw(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_thaw(v) for v in value]
    return value


def resolve_dsn(store_id: str = READ_STORE_ID, settings=None) -> str:
    """The read store's DSN, through knowledge_store.resolve_store_dsn."""
    from knowledge_store import StoreError, resolve_store_dsn
    if settings is None:
        from config import settings as loaded
        settings = loaded.raw() if callable(getattr(loaded, "raw", None)) else loaded
    try:
        return resolve_store_dsn(_thaw(settings), store_id)
    except StoreError as exc:
        raise PostgresStoreError(str(exc)) from exc


def _connect(dsn: str):
    return PostgresDialect.module().connect(dsn, autocommit=True)


def _dumps(obj: dict) -> str:
    return json.dumps(obj, ensure_ascii=False, allow_nan=False)


_UNSTORABLE = re.compile("[\x00\ud800-\udfff]")


def _refuse_unstorable(label: str, values) -> None:
    for value in values:
        if isinstance(value, str) and _UNSTORABLE.search(value):
            raise PostgresStoreError(
                "%s holds a NUL byte or a lone surrogate, which Postgres text cannot store; "
                "fix the source text, or use the json or sqlite store" % label)


def sync(dsn: str, brain_path: str, schema: str = DEFAULT_SCHEMA) -> dict:
    """Replace the read store's schema with the compiled graph at `brain_path`.

    One transaction: readers see the old store or the new one, never a mix. The
    node and edge rows are exactly those the json backend would hold.
    """
    schema = _schema_name(schema)
    try:
        with open(brain_path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError) as exc:
        raise PostgresStoreError("cannot read the compiled graph %s: %s" % (brain_path, exc)) from exc
    if not isinstance(data, dict):
        raise PostgresStoreError("compiled graph %s is not a JSON object" % brain_path)
    graph = _JsonBackend(data=data)
    nodes = [(i, search_haystack(n), _dumps(n)) for i, n in sorted(graph._nodes.items())]
    edges = sorted((e for rows in graph._out.values() for e in rows), key=edge_sort_key)
    edge_rows = [(i, e["source"], e["target"], e.get("rel"), _dumps(e)) for i, e in enumerate(edges)]
    meta = _dumps(_read_stats(os.path.join(os.path.dirname(brain_path), "brain-meta.json"), brain_path))
    for row in nodes:
        _refuse_unstorable("node %r" % row[0], row)
    for row in edge_rows:
        _refuse_unstorable("edge %s -> %s" % (row[1], row[2]), row[1:])
    with _connect(dsn) as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute("DROP SCHEMA IF EXISTS %s CASCADE" % schema)
                cur.execute(_SCHEMA.format(s=schema))
                cur.executemany("INSERT INTO %s.node (id, search_text, json) VALUES (%%s, %%s, %%s)" % schema, nodes)
                cur.executemany("INSERT INTO %s.edge (id, src, dst, type, json) VALUES (%%s, %%s, %%s, %%s, %%s)"
                                % schema, edge_rows)
                cur.execute("INSERT INTO %s.meta (id, json) VALUES (1, %%s)" % schema, (meta,))
    return {"schema": schema, "nodes": len(nodes), "edges": len(edge_rows)}


class PostgresBackend(_Backend):
    def __init__(self, dsn: str, schema: str = DEFAULT_SCHEMA):
        self._s = _schema_name(schema)
        self._conn = _connect(dsn)

    def close(self) -> None:
        self._conn.close()

    def _rows(self, sql: str, params: tuple = ()) -> list[tuple]:
        return self._conn.execute(sql.format(s=self._s), params).fetchall()

    def stats(self) -> dict:
        """The meta brain_store.stats() read from the compiled files when the store was synced."""
        rows = self._rows("SELECT json FROM {s}.meta WHERE id = 1")
        return json.loads(rows[0][0]) if rows else {}

    def _nodes(self, ids) -> list[dict]:
        rows = self._rows("SELECT json FROM {s}.node WHERE id = ANY(%s) ORDER BY id", (list(ids),))
        return [json.loads(r[0]) for r in rows]

    def get_node(self, nid: str) -> dict | None:
        if _UNSTORABLE.search(nid or ""):  # sync refuses such ids, so none is stored
            return None
        rows = self._rows("SELECT json FROM {s}.node WHERE id = %s", (nid,))
        return json.loads(rows[0][0]) if rows else None

    def search(self, text: str) -> list[dict]:
        q = (text or "").strip().lower()
        if not q or _UNSTORABLE.search(q):  # nothing stored can contain a NUL or lone surrogate
            return []
        rows = self._rows("SELECT json FROM {s}.node WHERE search_text LIKE %s ESCAPE '\\' ORDER BY id",
                          ("%" + _like_escape(q) + "%",))
        return [json.loads(r[0]) for r in rows]

    def neighbors(self, nid: str, direction: str = "both", type: str | None = None) -> list[dict]:
        if direction not in _DIRS:
            raise ValueError(f"dir must be one of {_DIRS}, got {direction!r}")
        if _UNSTORABLE.search(nid or "") or (type is not None and _UNSTORABLE.search(type)):
            return []  # nothing stored can hold a NUL or lone surrogate
        clause = "" if type is None else " AND type = %s"
        extra = () if type is None else (type,)
        ids: set[str] = set()
        if direction in ("out", "both"):
            ids.update(r[0] for r in self._rows("SELECT dst FROM {s}.edge WHERE src = %s" + clause, (nid,) + extra))
        if direction in ("in", "both"):
            ids.update(r[0] for r in self._rows("SELECT src FROM {s}.edge WHERE dst = %s" + clause, (nid,) + extra))
        return self._nodes(ids) if ids else []

    def nodes_of_kind(self, kind: str) -> list[dict]:
        """Every node whose kind is exactly `kind`, by id: one query instead of a substring search."""
        if _UNSTORABLE.search(kind or ""):
            return []
        rows = self._rows("SELECT json FROM {s}.node WHERE (json::jsonb)->>'kind' = %s ORDER BY id", (kind,))
        return [json.loads(r[0]) for r in rows]

    def neighbors_many(self, ids: list[str], direction: str = "both",
                       type: str | None = None) -> dict[str, list[dict]]:
        """`neighbors` of each id with one indexed query per direction instead of one per id."""
        if direction not in _DIRS:
            raise ValueError(f"dir must be one of {_DIRS}, got {direction!r}")
        ids = list(dict.fromkeys(ids))
        adjacent: dict[str, set[str]] = {nid: set() for nid in ids}
        stored = [nid for nid in ids if not _UNSTORABLE.search(nid or "")]
        if stored and not (type is not None and _UNSTORABLE.search(type)):
            clause = "" if type is None else " AND type = %s"
            extra = () if type is None else (type,)
            if direction in ("out", "both"):
                for key, nb in self._rows("SELECT src, dst FROM {s}.edge WHERE src = ANY(%s)" + clause, (stored,) + extra):
                    adjacent[key].add(nb)
            if direction in ("in", "both"):
                for key, nb in self._rows("SELECT dst, src FROM {s}.edge WHERE dst = ANY(%s)" + clause, (stored,) + extra):
                    adjacent[key].add(nb)
        wanted = set().union(*adjacent.values()) if adjacent else set()
        found = {node["id"]: node for node in self._nodes(wanted)} if wanted else {}
        return {nid: [found[n] for n in sorted(adjacent[nid]) if n in found] for nid in ids}

    def path(self, a: str, b: str) -> list[str] | None:
        if self.get_node(a) is None or self.get_node(b) is None:
            return None
        if a == b:
            return [a]
        prev: dict[str, str] = {a: a}
        q = deque([a])
        while q:
            cur = q.popleft()
            rows = self._rows(
                "SELECT n.id FROM {s}.edge e JOIN {s}.node n ON n.id = e.dst WHERE e.src = %s "
                "UNION SELECT n.id FROM {s}.edge e JOIN {s}.node n ON n.id = e.src WHERE e.dst = %s "
                "ORDER BY 1", (cur, cur))
            for (nxt,) in rows:
                if nxt in prev:
                    continue
                prev[nxt] = cur
                if nxt == b:
                    return _trace(prev, a, b)
                q.append(nxt)
        return None

    def subgraph(self, ids: list[str]) -> dict:
        want = [i for i in dict.fromkeys(ids) if not _UNSTORABLE.search(i or "")]
        if not want:
            return {"nodes": [], "edges": []}
        edges = [json.loads(r[0]) for r in self._rows(
            "SELECT json FROM {s}.edge WHERE src = ANY(%s) AND dst = ANY(%s)", (want, want))]
        edges.sort(key=edge_sort_key)
        return {"nodes": self._nodes(want), "edges": edges}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("verb", choices=["sync"])
    parser.add_argument("--brain", default=None, help="compiled graph (default app/brain.json)")
    parser.add_argument("--store-id", default=READ_STORE_ID, help="brain.stores id whose dsn.env names the DSN")
    parser.add_argument("--schema", default=DEFAULT_SCHEMA)
    args = parser.parse_args()
    from brain_store import BRAIN_JSON
    try:
        result = sync(resolve_dsn(args.store_id), args.brain or BRAIN_JSON, args.schema)
    except PostgresStoreError as error:
        sys.exit(str(error))
    print(json.dumps(result))


if __name__ == "__main__":
    main()
