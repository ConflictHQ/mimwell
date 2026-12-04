#!/usr/bin/env python3
"""Check ownership coverage for every indexed path beneath a template/scaffold root."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

from template_ownership import (classify, declined_pattern, engine_only_paths, load_claims, load_declined,
                                load_declined_paths, load_local_paths, local_path_conflict, with_claims)

ROOT = Path(__file__).resolve().parents[1]


def pairs(items):
    value = {}
    for key, item in items:
        if key in value:
            raise ValueError(f"duplicate manifest key: {key}")
        value[key] = item
    return value


def validate_manifest(manifest):
    if not isinstance(manifest, dict) or type(manifest.get("version")) is not int or manifest["version"] != 1:
        raise ValueError("ownership manifest must have version 1")
    for owner in ("template", "engagement", "ignore"):
        section = manifest.get(owner)
        paths = section.get("paths") if isinstance(section, dict) else None
        if not isinstance(paths, list) or any(not isinstance(p, str) or not p.strip() for p in paths):
            raise ValueError(f"{owner}.paths must be an array of nonempty patterns")
        if len(paths) != len(set(paths)):
            raise ValueError(f"{owner}.paths contains duplicate patterns")
        for pattern in paths:
            if pattern.startswith("/") or "\\" in pattern or any(p in (".", "..") for p in pattern.split("/")):
                raise ValueError(f"{owner}: pattern must be relative to the scaffold: {pattern!r}")
    migration = manifest.get("migration", {})
    triggers = migration.get("trigger_paths", []) if isinstance(migration, dict) else None
    if not isinstance(triggers, list) or any(not isinstance(p, str) or not p for p in triggers):
        raise ValueError("migration.trigger_paths must be an array of paths")
    return triggers


def _version(text):
    return tuple(int(part) for part in str(text).split(".") if part.isdigit())


def _pinned_engine_only(root, manifest):
    """An engine-only path that the latest version of a catalog component pins would be missing from every
    instance, and its recipe pin check would fail there (#562): refuse it here, in the engine, first."""
    try:
        from brain_recipes import assemble_catalog, _tree_reader  # noqa: PLC0415
        patterns = [pattern for pattern, _, _ in engine_only_paths(manifest)]
        catalog = assemble_catalog(*_tree_reader(root)) or {}
    except (OSError, ValueError):
        return []
    latest = {}
    for component in catalog.get("components") or []:
        if not isinstance(component, dict) or "id" not in component:
            continue
        held = latest.get(component["id"])
        if held is None or _version(component.get("version")) > _version(held.get("version")):
            latest[component["id"]] = component
    found = []
    for component in latest.values():
        for entry in (component.get("implementation") or {}).get("files") or []:
            path = entry.get("path") if isinstance(entry, dict) else entry
            if isinstance(path, str) and declined_pattern(path, [(p, "", ()) for p in patterns]):
                found.append(f"engine-only path is pinned by {component['id']}@{component.get('version')}: "
                             f"{path!r}; ship it (remove it from engineOnly.paths) or drop the pin")
    return sorted(found)


def inspect(root):
    root = Path(root).resolve(strict=True)
    raw = (root / "template-ownership.json").read_bytes()
    manifest = json.loads(raw, object_pairs_hook=pairs)
    triggers = validate_manifest(manifest)
    base_manifest = manifest
    try:
        # Instance paths classify the instance's own files; they apply to every
        # tracked path below. Claims are checked separately at the end.
        local_paths = load_local_paths(root)
        manifest = with_claims(manifest, {}, local_paths)
        local_error = None
    except ValueError as exc:
        local_paths, local_error = [], str(exc)
    # No shell, text quoting or filesystem walk: staged additions/deletions are
    # visible and ignored caches/untracked private files are not enumerated.
    run = subprocess.run(["git", "-C", str(root), "ls-files", "--stage", "-z", "--", "."],
                         capture_output=True, check=True)
    records, errors = [], []
    for entry in run.stdout.split(b"\0"):
        if not entry:
            continue
        metadata, name = entry.split(b"\t", 1)
        mode, blob, stage = metadata.decode("ascii").split()
        path = name.decode("utf-8", errors="surrogateescape")
        owner = classify(path, manifest)
        if local_paths and local_path_conflict(path, {**manifest, "claims": {}}):
            errors.append(f"instance path pattern covers engine file without a claim: {path!r}")
        records.append({"path": path, "owner": owner, "mode": mode, "blob": blob, "stage": int(stage)})
        if stage != "0":
            errors.append(f"unresolved index entry: {path!r}")
        if owner == "untracked":
            errors.append(f"unclassified tracked path: {path!r}")
        if owner == "ignore":
            errors.append(f"tracked path excluded by ignore rules: {path!r}")
    if not records:
        errors.append("no tracked paths beneath the selected root")
    paths = {r["path"] for r in records}
    if "template-ownership.json" not in paths:
        errors.append("ownership manifest must be tracked beneath the selected root")
    for path in triggers:
        if path not in paths or classify(path, manifest) != "template":
            errors.append(f"migration trigger must name a tracked template-owned path: {path!r}")
    counts = {owner: sum(r["owner"] == owner for r in records)
              for owner in ("template", "engagement", "ignore", "untracked")}
    if local_error:
        errors.append(local_error)
    # Instance claims must stay valid: each names a tracked template-owned file.
    try:
        claims = load_claims(root, base_manifest)
    except ValueError as exc:
        claims = {}
        errors.append(str(exc))
    try:
        declined = load_declined(root, base_manifest)
    except ValueError:
        declined = set()
    errors.extend(f"claimed path is not tracked: {path!r}" for path in sorted(claims)
                  if path not in paths and path not in declined)
    errors.extend(f"declined engine file is tracked: {path!r}" for path in sorted(declined) if path in paths)
    # Declined patterns: the engine must not be delivering anything they cover.
    # The sync stamp lists exactly the engine files the instance carries.
    try:
        declined_paths = engine_only_paths(base_manifest) + load_declined_paths(root)
    except ValueError as exc:
        declined_paths = []
        errors.append(str(exc))
    errors.extend(_pinned_engine_only(root, base_manifest))
    stamp = root / "app" / ".template-sync.json"
    if declined_paths and stamp.exists():
        carried = json.loads(stamp.read_text(encoding="utf-8")).get("files", {})
        for path in sorted(carried):
            hit = declined_pattern(path, declined_paths)
            if hit:
                errors.append(f"declined engine path is still carried: {path!r} ({hit[0]}); "
                              "run make template-update ARGS=--apply to remove it")
    return {"protocolVersion": "1.0", "passed": not errors, "scope": "git-index-paths",
            "manifestSha256": hashlib.sha256(raw).hexdigest(), "counts": counts,
            "claims": claims, "files": records, "errors": errors}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    try:
        report = inspect(args.root)
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"check-template-ownership: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(f"check-template-ownership: {'OK' if report['passed'] else 'FAIL'} — {report['counts']}")
        for error in report["errors"]:
            print(f"  {error}")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
