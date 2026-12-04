#!/usr/bin/env python3
"""Ontology gate (#54, slice 1): brain-schema.json must round-trip against the
repo it describes.

The schema is the DECLARED ontology — kinds, classes, mutability, storage,
pages, edge vocabulary. The declaration stays honest through this gate: every declared artifact, storage root, and page must
actually exist, and every enum value must be legal. A schema that drifts from
the repo is worse than no schema.

Checks:
  1. Envelope: version is an int; profile is a non-empty string; classes
     declares the three enums (kind / mutability / source).
  2. Kinds: non-empty; ids unique; class/mutability/source values within the
     declared enums; title + description present; each kind declares at least
     one of artifact/storage; declared artifacts are files that exist; declared
     storage roots are directories that exist; declared pages resolve (a
     directory with index.html, or a literal file path).
  3. Edges: non-empty; ids unique; description present.
  4. Compiled node mappings: every non-null bridge maps to a kind accepted by
     schemas/brain-node.schema.json, even when no records of that kind exist yet.
  5. Purpose-neutral core (#204): no description of a kind or edge declared in
     profiles/core.json may name a kind declared by another shipped engine
     profile (its id,
     hyphens read as spaces, or its title, or any single word of a multi-word
     id or title; whole words, plural allowed). A word core itself declares (a
     class facet or value, a taxonomy scheme, a word of a core kind's id or
     title) is core vocabulary, not a leak, and so is a generic noun in
     GENERIC_WORDS. An overlay refines a core description through
     `patches` / `edgePatches` instead. Instance overlays do not define the
     engine's vocabulary. Skipped when profiles/core.json is absent
     (a hand-maintained schema); `--strict-core` makes its absence an error.

Empty-state template passes: everything declared ships with the scaffold.

Run from repo root:  python3 scripts/check-brain-schema.py [--strict-core]
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

from ontology import OntologyError, Registry

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = ROOT / "brain-schema.json"


def _requires_projection(root: Path, kind: dict) -> bool:
    """A committed authority projection is required only when selected by config.

    Generated projection kinds may be part of an overlay before an instance
    adopts that authority. Their declared file remains required for a committed
    publication; `live` and files-authority instances need no delivered copy.
    """
    artifact = kind.get("artifact")
    if kind.get("source") != "generated" or not isinstance(artifact, str) \
            or not artifact.startswith("app/projections/"):
        return True
    try:
        config = json.loads((root / "client.config.json").read_text(encoding="utf-8"))
    except FileNotFoundError:
        return False
    except (OSError, ValueError):
        return True
    brain = config.get("brain") if isinstance(config, dict) else None
    if not isinstance(brain, dict) or "authority" not in brain:
        return False
    authority = brain["authority"]
    return not isinstance(authority, dict) or authority.get("projections") == "committed"


def check(root: Path, schema_path: Path) -> list[str]:
    errors: list[str] = []
    try:
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return [f"missing: {schema_path.name} (the ontology declaration, #54)"]
    except json.JSONDecodeError as e:
        return [f"invalid JSON in {schema_path.name}: {e}"]

    # 1) envelope
    if not isinstance(schema.get("version"), int):
        errors.append("envelope: 'version' must be an integer")
    if not (isinstance(schema.get("profile"), str) and schema["profile"].strip()):
        errors.append("envelope: 'profile' must be a non-empty string")
    classes = schema.get("classes") or {}
    enums: dict[str, list[str]] = {}
    for facet in ("kind", "mutability", "source"):
        vals = classes.get(facet)
        if not (isinstance(vals, list) and vals and all(isinstance(v, str) for v in vals)):
            errors.append(f"classes: '{facet}' must be a non-empty list of strings")
            vals = []
        enums[facet] = vals

    # 2) kinds
    kinds = schema.get("kinds") or []
    if not kinds:
        errors.append("kinds: must declare at least one kind")
    node_kinds = None
    if any(k.get("node") is not None for k in kinds):
        node_path = root / "schemas" / "brain-node.schema.json"
        try:
            node_schema = json.loads(node_path.read_text(encoding="utf-8"))
            node_kinds = node_schema["properties"]["kind"]["enum"]
            if not (isinstance(node_kinds, list) and node_kinds
                    and all(isinstance(n, str) and n for n in node_kinds)):
                raise ValueError("kind.enum must be a non-empty list of strings")
        except (OSError, ValueError, KeyError, TypeError) as exc:
            errors.append(f"compiled node contract: cannot read {node_path.name}: {exc}")
            node_kinds = None
    seen: set[str] = set()
    for k in kinds:
        kid = k.get("id") or "<missing id>"
        if kid in seen:
            errors.append(f"kind {kid}: duplicate id")
        seen.add(kid)
        bridge = k.get("node")
        if bridge is not None:
            mapped = bridge if isinstance(bridge, list) else [bridge]
            if not (mapped and all(isinstance(n, str) and n for n in mapped)):
                errors.append(f"kind {kid}: 'node' must be a non-empty string, list of strings, or null")
            elif node_kinds is not None:
                for node in mapped:
                    if node not in node_kinds and "registry" not in schema:
                        errors.append(f"kind {kid}: compiled node {node!r} is not accepted by brain-node.schema.json")
        for field in ("id", "title", "description"):
            if not (isinstance(k.get(field), str) and k[field].strip()):
                errors.append(f"kind {kid}: '{field}' is required")
        for facet, key in (("kind", "class"), ("mutability", "mutability"), ("source", "source")):
            if enums[facet] and k.get(key) not in enums[facet]:
                errors.append(f"kind {kid}: '{key}' must be one of {enums[facet]} (got {k.get(key)!r})")
        if not (k.get("artifact") or k.get("storage")):
            errors.append(f"kind {kid}: declare at least one of 'artifact' / 'storage'")
        if k.get("artifact") and not (root / k["artifact"]).is_file() \
                and _requires_projection(root, k):
            errors.append(f"kind {kid}: artifact does not exist: {k['artifact']}")
        # storage: a root dir, or a list of candidate roots of which at least one
        # must exist (instances differ across scaffold generations, e.g. memory/
        # at repo root vs knowledge/memory).
        storage = k.get("storage")
        if storage:
            roots = storage if isinstance(storage, list) else [storage]
            if not any((root / s).is_dir() for s in roots):
                errors.append(f"kind {kid}: no storage root exists among: {roots}")
        page = k.get("page")
        if page and not ((root / page / "index.html").is_file() or (root / page).is_file()):
            errors.append(f"kind {kid}: page does not resolve: {page}")

    # 3) edges
    edges = schema.get("edges") or []
    if not edges:
        errors.append("edges: must declare at least one relation")
    eseen: set[str] = set()
    for e in edges:
        eid = e.get("id") or "<missing id>"
        if eid in eseen:
            errors.append(f"edge {eid}: duplicate id")
        eseen.add(eid)
        if not (isinstance(e.get("id"), str) and e["id"].strip()):
            errors.append("edge <missing id>: 'id' is required")
        if not (isinstance(e.get("description"), str) and e["description"].strip()):
            errors.append(f"edge {eid}: 'description' is required")

    # 4) contract (#60) — optional section; when present it must be coherent:
    #    a version, an address grammar, every declared kind in EXACTLY ONE id
    #    convention (and no convention naming an undeclared kind), and every
    #    join edge resolving to a declared relation.
    contract = schema.get("contract")
    if contract is not None:
        if not (isinstance(contract.get("version"), str) and contract["version"].strip()):
            errors.append("contract: 'version' must be a non-empty string")
        if not ((contract.get("address") or {}).get("grammar") or "").strip():
            errors.append("contract: 'address.grammar' is required")
        assigned: dict[str, str] = {}
        for conv, spec in (contract.get("idConventions") or {}).items():
            for kid in (spec.get("kinds") or []):
                if kid in assigned:
                    errors.append(f"contract: kind {kid} in two id conventions ({assigned[kid]}, {conv})")
                assigned[kid] = conv
                if kid not in seen:
                    errors.append(f"contract: id convention '{conv}' names undeclared kind: {kid}")
        for kid in sorted(seen - set(assigned)):
            errors.append(f"contract: kind {kid} has no id convention")
        for je in (contract.get("joinEdges") or []):
            if je not in eseen:
                errors.append(f"contract: join edge '{je}' is not a declared relation")

    if "registry" in schema:
        try:
            Registry(schema, root / "schemas")
        except (OntologyError, OSError, ValueError) as exc:
            errors.append(f"semantic registry: {exc}")
    return errors


# Generic nouns that head or qualify multi-word kind names ("Spec Node", "RAID
# Item", "Data Source") and mean nothing purpose-specific on their own. "policy"
# is the company overlay's kind and also plain English in core ("retention and
# refresh policy" on activity-event), where it names no company record.
GENERIC_WORDS = frozenset({"artifact", "data", "field", "item", "node", "policy", "revision"})

# This gate also travels as a vendored script without template-ownership.json.
# Keep the engine vocabulary explicit: discovering arbitrary instance overlays
# makes ordinary words such as "table" and "link" into core violations (#365).
# Add a profile here when shipping a new engine overlay. Missing optional
# overlays are fine in a partial installation.
ENGINE_OVERLAYS = frozenset({
    "activity", "company", "data", "decision-lineage", "documents",
    "engagement", "topic", "tracker",
})


def _words(term) -> list[str]:
    return [w for w in re.split(r"[-\s.]+", str(term or "").lower()) if w]


def core_leaks(profiles: Path, strict: bool = False) -> list[str]:
    """Rule 5: core descriptions must not name shipped purpose-specific kinds.

    Strict mode requires core to exist; it does not let instance vocabulary
    change the engine's purpose-neutrality contract.
    """
    core_path = profiles / "core.json"
    if not core_path.is_file():
        return ["core: profiles/core.json is missing (--strict-core)"] if strict else []
    core = json.loads(core_path.read_text(encoding="utf-8"))
    vocabulary = set()
    for facet, values in (core.get("classes") or {}).items():
        vocabulary |= {facet.lower(), *(str(v).lower() for v in values)}
    vocabulary |= {str(t.get("scheme", "")).lower() for t in core.get("taxonomy") or []}
    for kind in core.get("kinds") or []:
        for term in (kind.get("id"), kind.get("title")):
            vocabulary |= set(_words(term))
    terms: dict[str, str] = {}
    for path in sorted(profiles.glob("*.json")):
        if path.stem not in ENGINE_OVERLAYS:
            continue
        layer = json.loads(path.read_text(encoding="utf-8"))
        for kind in layer.get("kinds") or []:
            for term in (kind.get("id"), kind.get("title")):
                if not isinstance(term, str) or not term.strip():
                    continue
                words = _words(term)
                candidates = [term.lower()] + (words if len(words) > 1 else [])
                for cand in candidates:
                    if cand not in vocabulary and cand not in GENERIC_WORDS:
                        terms.setdefault(cand, f"{path.stem}:{kind['id']}")
    patterns = {
        term: re.compile(r"(?<![\w-])" + r"[-\s.]".join(map(re.escape, re.split(r"[-\s.]+", term)))
                         + r"s?(?![\w-])", re.IGNORECASE)
        for term in terms
    }
    errors = []
    for section, label in (("kinds", "kind"), ("edges", "edge")):
        for item in core.get(section) or []:
            text = item.get("description") or ""
            named = {terms[term] for term, pattern in patterns.items() if pattern.search(text)}
            for kind in sorted(named):
                errors.append(f"core {label} {item.get('id')}: description names non-core kind "
                              f"{kind}; refine it in that overlay's patches")
    return errors


def main(argv: list[str] | None = None) -> int:
    strict = "--strict-core" in (sys.argv[1:] if argv is None else argv)
    errors = check(ROOT, SCHEMA) + core_leaks(ROOT / "profiles", strict)
    if errors:
        print(f"check-brain-schema: FAIL — {len(errors)} problem(s):")
        for err in errors:
            print(f"  ✗ {err}")
        return 1
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    contract = (schema.get("contract") or {}).get("version")
    suffix = f", contract v{contract}" if contract else ""
    print(f"check-brain-schema: OK — profile '{schema['profile']}', "
          f"{len(schema['kinds'])} kinds, {len(schema['edges'])} edges{suffix} round-trip.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
