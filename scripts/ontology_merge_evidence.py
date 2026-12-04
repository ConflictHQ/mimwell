"""Merge-check evidence for ontology proposals (#571), for ontology-merge-checks.py to use.

Two pieces the merge checks lack, kept in their own module because the scripts that would host them are
pinned by recipes:

  relation_problems(registry, graph)   relation domain and range, evaluated edge by edge whether or not
                                       any record failed its own validation (the registry's graph
                                       validation stops at the first failing record).
  merge_relation_problems(found, ...)  folds those problems into check 2's list of named records.
  authority_conformance(root, scratch) the before/after conformance evidence ontology-merge.py records in
                                       its receipt, made on a copy of the adopted SQLite authority behind
                                       the fences check 2 uses, never on the live file. A well with no
                                       adopted authority returns {"adopted": false}.

A major proposal needs the evidence; it raises when the evidence cannot be produced or the migration would
change a record or event.
"""
from __future__ import annotations

import importlib.util
import json
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))


class EvidenceError(ValueError):
    pass


def edge_label(edge: dict) -> str:
    return f"{edge.get('source')} -[{edge.get('rel')}]-> {edge.get('target')}"


def relation_problems(registry, graph: dict) -> list[tuple[str, str]]:
    """(record label, problem) for each edge whose endpoints break its relation's domain or range.

    Same rules as Registry.validate_graph: an unresolved source is a problem, an unresolved target is one
    unless the relation is a join, and a declared domain or range must share a semantic kind with the
    endpoint."""
    by_id = {n["id"]: n for n in graph["nodes"] if isinstance(n, dict) and isinstance(n.get("id"), str)}
    found = []
    for edge in graph["edges"]:
        rel = edge.get("rel")
        if rel not in registry.edges:
            continue
        for side, field in (("domain", "source"), ("range", "target")):
            endpoint = by_id.get(edge.get(field))
            if endpoint is None:
                if not (field == "target" and rel in registry.joins):
                    found.append((edge_label(edge), f"edge {rel}: unresolved {field} {edge.get(field)!r}"))
                continue
            permitted = registry.edges[rel].get(side, [])
            if (permitted and isinstance(endpoint.get("kind"), str)
                    and not set(permitted).intersection(registry.semantic_kinds(endpoint))):
                found.append((edge_label(edge), f"edge {rel}: {side} rejects {endpoint['kind']}"))
    return found


def merge_relation_problems(found: list[dict], registry, graph: dict) -> list[dict]:
    """`found` (check 2's {record, problems} entries) plus the relation problems, one entry per edge."""
    by_record = {f["record"]: f for f in found}
    for label, problem in relation_problems(registry, graph):
        if label in by_record:
            by_record[label]["problems"].append(problem)
        else:
            by_record[label] = {"record": label, "problems": [problem]}
            found.append(by_record[label])
    return found


def authority_conformance(root: Path, scratch: Path) -> dict:
    """Conformance evidence for the authority the well at `root` adopts, made on a copy under `scratch`.

    The copy holds the well's client.config.json and the authority file (with its write-ahead log) at the
    same relative path, so ontology-merge.py's own migration step runs on it unchanged."""
    from knowledge_store import adopted_authority, authority_class, private_path, resolve_store_dsn
    config_path = root / "client.config.json"
    settings = json.loads(config_path.read_text(encoding="utf-8")) if config_path.is_file() else {}
    config = adopted_authority(settings)
    if config is None:
        return {"adopted": False}
    dsn = resolve_store_dsn(settings, config["store"])
    adapter = authority_class(dsn)
    driver = getattr(adapter, "driver", None) or adapter.dialect_class.driver
    if driver != "sqlite":
        raise EvidenceError(f"the adopted authority runs on {driver}; only a sqlite authority is described")
    live = private_path(root, dsn, driver)
    try:
        relative = live.relative_to(root)
    except ValueError as exc:
        raise EvidenceError("the adopted authority file is outside the well") from exc
    scratch.mkdir(parents=True, exist_ok=True)
    (scratch / "client.config.json").write_text(config_path.read_text(encoding="utf-8"), encoding="utf-8")
    for suffix in ("", "-wal"):
        source = live.with_name(live.name + suffix)
        if source.is_file():
            target = scratch / relative.with_name(relative.name + suffix)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, target)
    if not (HERE / "ontology-merge.py").is_file():
        raise EvidenceError("this installation does not ship ontology-merge.py, which makes the evidence")
    spec = importlib.util.spec_from_file_location("ontology_merge_for_evidence", HERE / "ontology-merge.py")
    merge = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(merge)
    return {"adopted": True, **merge._migrate_authority(scratch, settings)}
