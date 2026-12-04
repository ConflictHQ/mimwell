#!/usr/bin/env python3
"""Preview an ontology branch against the current records, without touching the live writer (#572).

    python3 scripts/ontology-preview.py <branch-ref> [--base REF] [--plan FILE] [--keep] [--output FILE]

The current authority is captured with brain-snapshot's `capture` and restored with
its `restore` into a standby copy in a temporary directory. The registry is composed
at the base ref (default `main`) and at the branch ref, exactly as ontology-propose.py
composes it, and the brain is recompiled from the standby copy twice, once under each
registry (gen-brain.py's `build`, with the registry's own record checks collected
instead of raised). The report (schemas/ontology-preview.schema.json) lists, for each
side, the ontology sha256, node counts per kind, edge counts per relation, and every
node or edge that fails validation with the reason, so a reviewer sees what the data
looks like under a schema before approving it. A side that cannot compile at all
reports `compiled: false` and the error.

The plan (`--plan`, the same file `brain-snapshot.py capture --plan` takes) names the
authorities to capture, so a SQLite authority is copied from a consistent standby
image. Without a plan, the working tree is captured, no authority is declared, and
every git-ignored path (caches, node_modules, a derived app/brain.db) is excluded
from the standby copy.

Records held only in an adopted SQLite authority (`brain.authority` in client.config.json)
are read from a COPY of its file (`authority_records`: the live file is never opened,
the copy is opened read-only), projected to nodes and edges through the authority's own
contract, and added to each side's graph beside the file-held records (a file record
with the same id keeps its place), so a record that only the authority holds is counted
and named when it fails. A kind mapping that the branch changes is not followed: the
authority's own mapping projects its records. An authority that is adopted but cannot be
read (another driver, an unset dsn, a schema that needs migration) is stated in the report's
`authorityUnread`, and its records are then not part of the compile.
The live files are only read: capture never writes to its sources, and every
compile and registry swap happens inside the standby copy. The standby copy is deleted
unless `--keep` is given. The report carries no clock; the same inputs give the same
bytes. A preview is evidence on a proposal, not an approval: it grants nothing.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import json_numbers as numeric_json
import os
import re
import shutil
import sqlite3
from ontology_git import run as git_run
import sys
import tempfile
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

FORMAT = "ontology-preview/v1"
_RECORD_PREFIX = re.compile(r"^(?:node|edge)\[\d+\]/?")


class PreviewError(ValueError):
    pass


def _load(name: str, alias: str):
    spec = importlib.util.spec_from_file_location(alias, HERE / name)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _failure(category: str, ident: str, error) -> list[dict]:
    """One failure per validation message, with the positional prefix dropped (the id names the record)."""
    lines = [line for line in str(error).splitlines() if line.strip()]
    return [{"category": category, "id": ident, "reason": _RECORD_PREFIX.sub("", line) or line} for line in lines]


def collect_failures(declaration: dict, graph: dict) -> list[dict]:
    """Every node and edge of `graph` that the strict registry rejects, with its reason."""
    from ontology import OntologyError, Registry
    registry = Registry(declaration)
    by_id = {n["id"]: n for n in graph["nodes"] if isinstance(n, dict) and isinstance(n.get("id"), str)}
    out: list[dict] = []
    for node in graph["nodes"]:
        try:
            registry.validate_records([node], [])
        except OntologyError as exc:
            out += _failure("node", str(node.get("id", "(no id)")), exc)
    for edge in graph["edges"]:
        label = f"{edge.get('source')} -{edge.get('rel')}-> {edge.get('target')}"
        try:
            registry.validate_records([], [edge])
        except OntologyError as exc:
            out += _failure("edge", label, exc)
            continue
        declared = registry.edges.get(edge.get("rel"))
        if declared is None:
            out += _failure("edge", label, f"relation {edge.get('rel')!r} is not declared")
            continue
        for side, field in (("domain", "source"), ("range", "target")):
            endpoint = by_id.get(edge.get(field))
            if endpoint is None:
                if not (field == "target" and edge.get("rel") in registry.joins):
                    out += _failure("edge", label, f"unresolved {field} {edge.get(field)!r}")
                continue
            permitted = declared.get(side, [])
            if permitted and not set(permitted).intersection(registry.semantic_kinds(endpoint)):
                out += _failure("edge", label, f"{side} rejects {endpoint['kind']}")
    return sorted(out, key=lambda f: (f["category"], f["id"], f["reason"]))


class AuthorityUnreadable(PreviewError):
    pass


class AuthorityNeedsMigration(AuthorityUnreadable):
    """The store's schema is older than the engine's: only an explicit migration can open it."""


def authority_records(root: Path, scratch: Path) -> tuple[list, list]:
    """Nodes and edges of the records held in the SQLite authority the well at `root` adopts (none: empty).

    The authority file (and its write-ahead log, if any) is copied into `scratch`, and only the copy is
    opened, read-only: the live file is never opened, so its bytes cannot change."""
    from knowledge_store import StoreError, adopted_authority, authority_class, private_path, resolve_store_dsn
    config_path = root / "client.config.json"
    settings = json.loads(config_path.read_text(encoding="utf-8")) if config_path.is_file() else {}
    try:
        config = adopted_authority(settings)
        if config is None:
            return [], []
        dsn = resolve_store_dsn(settings, config["store"])
        adapter = authority_class(dsn)
        driver = getattr(adapter, "driver", None) or adapter.dialect_class.driver
        if driver != "sqlite":
            raise AuthorityUnreadable(f"the adopted authority runs on {driver}; only a sqlite authority is read")
        live = private_path(root, dsn, driver)
        scratch.mkdir(parents=True, exist_ok=True)
        copy = scratch / "authority.db"
        shutil.copyfile(live, copy)
        wal = live.with_name(live.name + "-wal")
        if wal.is_file():
            shutil.copyfile(wal, scratch / "authority.db-wal")
        store = adapter(copy, expected_binding=config["binding"], readonly=True)
        try:
            projected = [store.contract.project(record) for record in
                         sorted(store._all_records(), key=lambda r: r["id"])]
        finally:
            store.close()
    except (StoreError, OSError, sqlite3.Error, KeyError) as exc:
        if isinstance(exc, StoreError) and "requires explicit migration" in str(exc):
            raise AuthorityNeedsMigration(f"the adopted authority cannot be read: {exc}") from exc
        raise AuthorityUnreadable(f"the adopted authority cannot be read: {type(exc).__name__}: {exc}") from exc
    return [node for node, _ in projected], [edge for _, edges in projected for edge in edges]


def with_authority(graph: dict, nodes: list, edges: list) -> dict:
    """`graph` plus the authority's records; a node `graph` already holds under the same id is kept as it is,
    and an edge it already holds (same source, rel and target: committed projections compile the authority's
    records too) is not added a second time."""
    held = {n["id"] for n in graph["nodes"] if isinstance(n, dict)}
    seen = {(e.get("source"), e.get("rel", ""), e.get("target")) for e in graph["edges"]}
    added = []
    for edge in edges:
        key = (edge.get("source"), edge.get("rel", ""), edge.get("target"))
        if key not in seen:
            seen.add(key)
            added.append(edge)
    return {**graph, "nodes": graph["nodes"] + [n for n in nodes if n["id"] not in held],
            "edges": graph["edges"] + added}


def compile_under(standby_root: Path, registry: dict, held: tuple[list, list] = ([], [])) -> dict:
    """Recompile the standby brain under `registry` (a read_registry result) and describe it."""
    from ontology import Registry
    gen_brain = _load("gen-brain.py", "gen_brain_for_preview")
    declaration = registry["composed"]
    side = {"ref": registry["ref"], "commit": registry["commit"], "ontologySha256": registry["sha256"]}

    class Collecting(Registry):
        """Compiles every record; the strict check runs afterwards, per record, in collect_failures."""

        def validate_records(self, nodes, edges):
            return None

        def validate_graph(self, graph, *, require_binding=False):
            return None

    (standby_root / "brain-schema.json").write_text(numeric_json.dumps(declaration, indent=1) + "\n", encoding="utf-8")
    gen_brain.load_registry = lambda root: Collecting(declaration)
    try:
        graph = with_authority(gen_brain.build(str(standby_root)), *held)
        failures = collect_failures(declaration, graph)
    except Exception as exc:  # a compile that cannot finish is a finding, not a crash
        return {**side, "compiled": False, "error": f"{type(exc).__name__}: {exc}"}
    return {**side, "compiled": True,
            "nodes": dict(sorted(Counter(n["kind"] for n in graph["nodes"]).items())),
            "edges": dict(sorted(Counter(e.get("rel", "") for e in graph["edges"]).items())),
            "failures": failures}


def _ignored_exclusions(top: Path) -> list[dict]:
    """Every git-ignored path of the working tree as a snapshot exclusion (no plan means no declared authority)."""
    out = git_run(top, "ls-files", "--others", "--ignored", "--exclude-standard",
                  "--directory", "-z", capture_output=True, check=True).stdout
    return [{"path": os.fsdecode(name).rstrip("/"), "reason": "git-ignored local data, not part of the compile"}
            for name in sorted(out.split(b"\0")) if name]


def preview(root: Path, base_ref: str, branch_ref: str, *, plan: dict | None = None, keep: bool = False) -> dict:
    """Build the report for `branch_ref` against `base_ref`. `root` is the engine directory."""
    from brain_snapshot import SnapshotError, capture, restore
    from knowledge_store import StoreError
    propose = _load("ontology-propose.py", "ontology_propose_for_preview")
    try:
        top = Path(propose._git(root, "rev-parse", "--show-toplevel").strip()).resolve()
        prefix = propose._git(root, "rev-parse", "--show-prefix").strip()
        base = propose.read_registry(top, base_ref, prefix, exact_numbers=True)
        branch = propose.read_registry(top, branch_ref, prefix, exact_numbers=True)
    except propose.ProposalError as exc:
        raise PreviewError(str(exc)) from exc
    plan = dict(plan) if plan else {
        "protocolVersion": "1.0", "id": "ontology-preview", "authorities": [],
        "exclusions": _ignored_exclusions(top),
        "quiescence": "Preview reads the working tree; the caller manages writer quiescence."}
    plan["repository"] = str(top)
    scratch = Path(tempfile.mkdtemp(prefix="ontology-preview-"))
    try:
        try:
            manifest = capture(plan, scratch / "snapshot")
            restore(scratch / "snapshot", scratch / "standby")
        except (SnapshotError, StoreError, sqlite3.Error) as exc:
            raise PreviewError(f"standby copy failed: {exc}") from exc
        standby_root = scratch / "standby" / prefix if prefix else scratch / "standby"
        unread = None
        try:
            held = authority_records(root, scratch / "authority")
        except AuthorityUnreadable as exc:
            held, unread = ([], []), str(exc)
        sides = {name: compile_under(standby_root, reg, held) for name, reg in (("base", base), ("branch", branch))}
        standby = {"kept": keep, "snapshotSha256": manifest["sha256"]}
        if keep:
            standby["path"] = str(scratch / "standby")
            shutil.rmtree(scratch / "snapshot")
    except BaseException:
        shutil.rmtree(scratch, ignore_errors=True)
        raise
    if not keep:
        shutil.rmtree(scratch, ignore_errors=True)
    report = {"format": FORMAT, "proposalId": propose._sha([base["sha256"], branch["sha256"]])[:16],
              "base": sides["base"], "branch": sides["branch"], "standby": standby,
              "authorities": [{"id": a["id"], "kind": a["kind"]} for a in manifest["authorities"]]}
    if unread:
        report["authorityUnread"] = unread
    return report


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("branch_ref")
    parser.add_argument("--base", default="main", help="the ref the branch is compared with (default: main)")
    parser.add_argument("--plan", type=Path, help="a brain-snapshot plan naming the authorities to capture")
    parser.add_argument("--keep", action="store_true", help="keep the standby copy and print where it is")
    parser.add_argument("--output", type=Path, help="write the report here instead of standard output")
    parser.add_argument("--root", type=Path, default=ROOT, help="the engine directory (default: this one)")
    args = parser.parse_args(argv)
    try:
        plan = json.loads(args.plan.read_text(encoding="utf-8")) if args.plan else None
        report = preview(args.root, args.base, args.branch_ref, plan=plan, keep=args.keep)
    except (PreviewError, OSError, ValueError) as exc:
        print(f"ontology-preview: {exc}", file=sys.stderr)
        return 1
    text = json.dumps(report, indent=1, ensure_ascii=False) + "\n"
    if args.output:
        args.output.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
