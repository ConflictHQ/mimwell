"""Host verb over object-set queries (#590): object.query.

The knowledge-operations host (format v15, request and response v17) answers a typed question about a
well's records: `object.query` runs scripts/object_sets.py and re-implements none of it. The caller is the
host's authenticated actor, never a name in the request. The reader is built from the well's own
`client.config.json` access block: the actor's access gate (which records and links it may read) and the
clearance that gate grants it (which marked properties it may see). Both are applied by object_sets before a
record is filtered, sorted, counted or followed, so the answer is exactly what the actor could read.

The verb needs an explicit per-actor grant under an authority's `grants`, like every other operation. The
query reads the well's compiled graph through the store its own `brain.store` names, with the property
markings of its `brain-schema.json`: json (also "both") reads `app/brain.json`; sqlite reads `app/brain.db`;
postgres reads the "read" store of `brain.stores` (DSN from its environment variable); d1 reads through the
handle that `d1_handle_factory(root)` returns, and with no factory reads the json file, as brain_store does
in-process. A store that is named but cannot be opened is refused, never answered as empty. A well that declares no access block is closed and denies every reader.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import sqlite3
import stat
from pathlib import Path

import access_gate
import brain_store
import object_sets
from context_bundle import encode
from knowledge_policy import fingerprint, timestamp
from knowledge_store import StoreError, encoded
from sql_dialect import SQLiteDialect

MAX_READ = 64 * 1024 * 1024
STORES = ("json", "both", "sqlite", "d1", "postgres")

# The embedder of a d1 well (the edge or a test) sets this to a callable taking the well root and
# returning a D1-shaped handle: `handle.prepare(sql).bind(*params).all()`.
d1_handle_factory = None


def validate_arguments(operation, args):
    if operation != "object.query" or not isinstance(args, dict) or set(args) != {"query"}:
        raise StoreError("Invalid object query request")
    try:
        object_sets.validate_query(args["query"])
    except object_sets.QueryError as exc:
        raise StoreError("Invalid object query") from exc


def _read(root, relative):
    path = Path(root) / relative
    try:
        info = os.lstat(path)
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_READ:
            raise StoreError("The well's compiled records cannot be read")
        return path.read_bytes()
    except OSError as exc:
        raise StoreError("The well's compiled records cannot be read") from exc


def _document(raw):
    try:
        value = json.loads(raw)
    except ValueError as exc:
        raise StoreError("The well's compiled records cannot be read") from exc
    if not isinstance(value, dict):
        raise StoreError("The well's compiled records cannot be read")
    return value


def _json_needed(config):
    brain = config.get("brain")
    store = brain.get("store", "json") if isinstance(brain, dict) else "json"
    return store in ("json", "both") or store == "d1" and d1_handle_factory is None or store not in STORES


@contextlib.contextmanager
def _open_store(root, config, graph_raw):
    """The accessor over the store the well's own config selects, closed on exit."""
    brain = config.get("brain")
    store = brain.get("store", "json") if isinstance(brain, dict) else "json"
    if store not in STORES:
        raise StoreError("The well's configured store is not supported")
    if store == "sqlite":
        path = Path(root) / "app/brain.db"
        if not path.is_file():
            raise StoreError("The well's compiled records cannot be read")
        try:
            dialect = SQLiteDialect.open(str(path), readonly=True)
        except sqlite3.Error as exc:
            raise StoreError("The well's compiled records cannot be read") from exc
        try:
            # A projection that cannot be read is refused here: the backend itself answers empty on error.
            dialect.execute("SELECT json FROM node LIMIT 1").fetchall()
            dialect.execute("SELECT json FROM edge LIMIT 1").fetchall()
        except sqlite3.Error as exc:
            dialect.close()
            raise StoreError("The well's compiled records cannot be read") from exc
        try:
            yield brain_store._SqliteBackend(str(path), dialect=dialect)
        finally:
            dialect.close()
    elif store == "postgres":
        import brain_store_postgres as pg
        try:
            backend = pg.PostgresBackend(pg.resolve_dsn(settings=config))
        except Exception as exc:
            raise StoreError("The well's compiled records cannot be read") from exc
        try:
            yield backend
        finally:
            backend.close()
    elif store == "d1" and d1_handle_factory is not None:
        yield brain_store._D1Backend(d1_handle_factory(Path(root)))
    else:
        yield brain_store._JsonBackend(data=_document(graph_raw))


def run_object_operation(root, host_config, host, selected, request, *, actor, clock, authorize,
                         max_response_bytes, load_host):
    """Run object.query. The caller has already checked the request shape and the actor's grant."""
    from knowledge_operations import MAX_RESPONSE_BYTES
    del selected
    if type(max_response_bytes) is not int or not 1 <= max_response_bytes <= MAX_RESPONSE_BYTES:
        raise StoreError("Invalid operations response bound")
    initial = timestamp(clock())

    def guard(not_before=initial):
        if authorize is not None and authorize() != actor:
            raise StoreError("Operation identity changed")
        if load_host(root, host_config) != host or timestamp(clock()) < not_before:
            raise StoreError("Operation host selection changed")

    guard()
    at = clock()
    schema_raw = _read(root, "brain-schema.json")
    schema = _document(schema_raw)
    config = _document(_read(root, "client.config.json"))
    graph_raw = _read(root, "app/brain.json") if _json_needed(config) else b"{}"
    gate = access_gate.Gate(config.get("access"))
    reader = object_sets.Reader(clearance=gate.clearance_for(actor), email=actor, gate=gate)
    try:
        with _open_store(root, config, graph_raw) as store:
            native = object_sets.run(request["arguments"]["query"], reader, schema=schema, store=store)
    except object_sets.QueryError as exc:
        raise StoreError("Invalid object query") from exc
    except NotImplementedError as exc:
        raise StoreError("The well's compiled records cannot be read") from exc
    final_at = clock()
    if timestamp(final_at) < timestamp(at):
        raise StoreError("Operation clock moved backwards")
    raw = encode({
        "format": "knowledge-operation/v17", "authority": request["authority"], "operation": request["operation"],
        "contract": hashlib.sha256(schema_raw).hexdigest(), "requestWire": encoded(request),
        "requestSha256": fingerprint(request),
        "authorization": {"principal": actor, "evaluatedAt": at, "revalidatedAt": final_at},
        "state": "completed", "native": native, "nativeWire": encoded(native),
        "nativeSha256": fingerprint(native)})
    if len(raw) > max_response_bytes:
        raise StoreError("Operation response exceeds its limit")
    guard(not_before=timestamp(final_at))
    return raw
