#!/usr/bin/env python3
"""Propose an ontology change as a typed diff of the composed registry (#570).

    python3 scripts/ontology-propose.py <base-ref> <branch-ref> [--reviewer NAME ...]

The profiles and `client.config.json` are read at each git ref WITHOUT checking
anything out, composed with compose-schema.py's own `compose`, and compared. The
output is one proposal (schemas/ontology-proposal.schema.json) whose tasks are
typed diffs keyed by registry id: kinds, edges, taxonomy terms, payload schemas,
typed properties, id conventions and context recipes. A marking change shows up
on the kind or property that carries it and is always major. Action types,
functions and interfaces are not supported yet: the composed registry does not
carry them. An instance with no `profile.overlays` is diffed on its hand-kept
brain-schema.json. Each task is a review task: status `in-progress`, the layer
whose contribution changed (patching overlays included), the registry id, and a
semver class with the reason (docs/primitives/semantic-registry.md: removal,
identity change and narrowed values are major; added or deprecated vocabulary is
minor; wording is patch). The classifier fails closed: anything it cannot prove
wording-only or additive is major. A proposal with no tasks has status `empty`,
never `approved`.

`review()` is a pure function: it returns a new proposal with one task, or all,
approved or rejected by a reviewer. When the proposal names reviewers, any other
reviewer is refused. The output carries no clock and no randomness: the same two
refs always produce the same bytes.

Nothing here writes the brain or any profile.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json_numbers as numeric_json
from json_numbers import SourceDecimal
import importlib.util
import json
import re
from ontology_git import run as git_run
import sys
from collections import OrderedDict
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
FORMAT = "ontology-proposal/v1"
SECTION_ORDER = ("kind", "payload-schema", "property", "id-convention", "edge", "taxonomy", "context-recipe")
_WORDING = ("description", "title", "$comment", "definition", "label")
# Kind fields that are the contract: any change is an identity or authority change, reviewed as major.
_KIND_CONTRACT = ("class", "source", "mutability", "node", "idPrefixes", "adapter", "durability", "markings")
_GROWABLE = ("values",)
_MISSING = object()
INSTANCE_LAYER = "instance"


class ProposalError(ValueError):
    pass


class ReviewRefused(ProposalError):
    pass


def _compose_module():
    spec = importlib.util.spec_from_file_location("compose_schema_for_proposal", HERE / "compose-schema.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _canonical(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _sha(value) -> str:
    return hashlib.sha256(_canonical(value).encode("utf-8")).hexdigest()


def _git(root: Path, *args: str) -> str:
    done = git_run(root, *args, capture_output=True, text=True, check=False)
    if done.returncode:
        raise ProposalError(f"git {' '.join(args)} failed: {done.stderr.strip()}")
    return done.stdout



def source_json_wire(document, *, indent=1, sort_keys=False):
    return numeric_json.dumps(document, preserve_literals=True, indent=indent,
                              sort_keys=sort_keys, ensure_ascii=False, allow_nan=False)


def _show_json(root: Path, commit: str, path: str, *, exact_numbers=False):
    if not exact_numbers:
        return json.loads(_git(root, "show", f"{commit}:{path}"), object_pairs_hook=OrderedDict)
    from context_host import decode
    from mimwell.compile.ontology_source_branch import _file
    raw, _ = _file(root, commit, path)
    decode(raw)  # Reject duplicate keys and non-finite JSON before preserving literals.
    return json.loads(raw, object_pairs_hook=OrderedDict, parse_float=SourceDecimal)


def read_registry(root: Path, ref: str, prefix: str = "", *, exact_numbers=False) -> dict:
    """Compose the registry at `ref`. Returns {ref, commit, sha256, composed, layers}.

    An instance with no `profile.overlays` keeps brain-schema.json by hand
    (compose-schema.py is a no-op there), so that file IS the registry at the ref.
    """
    commit = _git(root, "rev-parse", "--verify", f"{ref}^{{commit}}").strip()
    compose_schema = _compose_module()
    config = _show_json(root, commit, f"{prefix}client.config.json", exact_numbers=exact_numbers)
    profile = config.get("profile") or {}
    base, overlays = profile.get("base", "core"), list(profile.get("overlays") or ())
    if exact_numbers and overlays:
        from mimwell.compile.ontology_source_branch import LAYER
        names = (base, *overlays)
        if (not isinstance(profile.get("overlays"), list) or not 2 <= len(names) <= 32
                or any(not isinstance(name, str) or not LAYER.fullmatch(name) for name in names)
                or len(set(names)) != len(names)):
            raise ProposalError("Select actual ontology composition layers first")
    loaded: "OrderedDict[str, OrderedDict]" = OrderedDict()
    if not overlays:
        try:
            composed = _show_json(root, commit, f"{prefix}brain-schema.json", exact_numbers=exact_numbers)
        except ProposalError as exc:
            raise ProposalError(f"{ref}: no overlays declared and no brain-schema.json to read") from exc
        return {"ref": ref, "commit": commit, "sha256": _sha(composed), "composed": composed,
                "layers": loaded, "prefix": prefix}

    def load(name):
        try:
            data = _show_json(root, commit, f"{prefix}profiles/{name}.json", exact_numbers=exact_numbers)
        except ProposalError as exc:
            raise ProposalError(f"{ref}: no such profile layer profiles/{name}.json") from exc
        if data.get("overlay") != name:
            raise ProposalError(f"{ref}: profiles/{name}.json declares overlay={data.get('overlay')!r}")
        loaded[name] = data
        return data

    try:
        composed = compose_schema.compose(base, overlays, _load_layer=load)
    except SystemExit as exc:
        raise ProposalError(f"{ref}: {exc}") from exc
    return {"ref": ref, "commit": commit, "sha256": _sha(composed), "composed": composed,
            "layers": loaded, "prefix": prefix}


def _contributions(layers: dict) -> dict:
    """{(section, id): {layer: raw contribution}}: what each layer itself says about an entry.

    Includes the patches and edgePatches a layer applies to entries other layers declare, so a
    change can be attributed to the layer whose contribution changed, not just the declarer.
    """
    out: dict = {}

    def put(key, name, value):
        out.setdefault(key, OrderedDict())[name] = value

    for name, layer in layers.items():
        for kind in layer.get("kinds", []):
            kid = kind["id"]
            put(("kind", kid), name, {k: v for k, v in kind.items() if k not in ("payloadSchema", "properties")})
            if "payloadSchema" in kind:
                put(("payload-schema", kid), name, kind["payloadSchema"])
            for prop in kind.get("properties", []):
                put(("property", f"{kid}.{prop['name']}"), name, prop)
        for kid, fields in (layer.get("patches") or {}).items():
            put(("kind", kid), name, fields)
        for edge in layer.get("edges", []):
            put(("edge", edge["id"]), name, edge)
        for eid, fields in (layer.get("edgePatches") or {}).items():
            put(("edge", eid), name, fields)
        for rule, kids in (layer.get("idConventions") or {}).items():
            for kid in kids:
                put(("id-convention", kid), name, rule)
        for key, value in (layer.get("contextRecipes") or {}).items():
            if key != "$comment":
                put(("context-recipe", key), name, value)
        for term in layer.get("taxonomy", []):
            if isinstance(term, dict) and "id" in term:
                put(("taxonomy", term["id"]), name, term)
    return out


def json_equal(before, after) -> bool:
    """JSON value equality: object order is irrelevant, arrays ordered, booleans not numbers.

    Registry loaders retain object member order for faithful source rendering.
    OrderedDict's order-sensitive equality must not create semantic review tasks.
    JSON numbers retain Python's exact numeric comparison, including int/float.
    """
    if isinstance(before, dict) or isinstance(after, dict):
        return (isinstance(before, dict) and isinstance(after, dict)
                and before.keys() == after.keys()
                and all(json_equal(value, after[key]) for key, value in before.items()))
    if isinstance(before, list) or isinstance(after, list):
        return (isinstance(before, list) and isinstance(after, list) and len(before) == len(after)
                and all(json_equal(left, right) for left, right in zip(before, after)))
    if isinstance(before, bool) or isinstance(after, bool):
        return isinstance(before, bool) and isinstance(after, bool) and before is after
    if isinstance(before, SourceDecimal) or isinstance(after, SourceDecimal):
        if not isinstance(before, (int, float)) or not isinstance(after, (int, float)):
            return False
        left, right = _numeric_pair(before, after)
        return left == right
    return before == after


def _numeric_pair(left, right):
    if isinstance(left, SourceDecimal) or isinstance(right, SourceDecimal):
        return tuple(numeric_json.decimal_value(value) for value in (left, right))
    return left, right


def _less(left, right):
    left, right = _numeric_pair(left, right)
    return left < right


def _json_contains(values, value) -> bool:
    return any(json_equal(candidate, value) for candidate in values)


def _entries(registry: dict) -> dict:
    """{(section, id): value} for everything a reviewer can be asked about, from the composed registry."""
    composed = registry["composed"]
    out: dict = {}
    for kind in composed.get("kinds", []):
        out[("kind", kind["id"])] = {k: v for k, v in kind.items() if k not in ("payloadSchema", "properties")}
        if "payloadSchema" in kind:
            out[("payload-schema", kind["id"])] = kind["payloadSchema"]
        for prop in kind.get("properties", []):
            out[("property", f"{kind['id']}.{prop['name']}")] = prop
    for edge in composed.get("edges", []):
        out[("edge", edge["id"])] = edge
    for rule, body in composed.get("contract", {}).get("idConventions", {}).items():
        for kid in body.get("kinds", []):
            out[("id-convention", kid)] = rule
    for key, value in composed.get("contextRecipes", {}).items():
        if key != "$comment":
            out[("context-recipe", key)] = value
    for term in composed.get("taxonomy", []):
        if isinstance(term, dict) and "id" in term:
            out[("taxonomy", term["id"])] = term
    return out


def _layer_of(key, old_contrib: dict, new_contrib: dict, changed: bool) -> str:
    """The layer a task belongs to: the first whose own contribution changed, else the first contributor."""
    old_c, new_c = old_contrib.get(key, {}), new_contrib.get(key, {})
    names = list(new_c) + [n for n in old_c if n not in new_c]
    if changed:
        for name in names:
            if not json_equal(old_c.get(name, _MISSING), new_c.get(name, _MISSING)):
                return name
    return names[0] if names else INSTANCE_LAYER


_UPPER = ("minimum", "exclusiveMinimum", "minLength", "minItems", "minProperties", "minContains")
_LOWER = ("maximum", "exclusiveMaximum", "maxLength", "maxItems", "maxProperties", "maxContains")


def narrowing(old, new, path="$") -> list[str]:
    """Conservative reasons `new` accepts less than `old`. Empty when none is provable.

    A heuristic over the common JSON Schema keywords, not a subsumption proof: a
    change it cannot classify as narrowing is reported as minor, and a pattern
    or const change is treated as narrowing because it cannot be shown safe.
    """
    if not isinstance(old, dict) or not isinstance(new, dict):
        return [] if json_equal(old, new) else [f"{path}: schema form changed"]
    why: list[str] = []
    if "type" in old or "type" in new:
        o = set(old["type"] if isinstance(old.get("type"), list) else [old.get("type")] if "type" in old else [])
        n = set(new["type"] if isinstance(new.get("type"), list) else [new.get("type")] if "type" in new else [])
        if "number" in o:
            o.add("integer")
        if "number" in n:
            n.add("integer")
        if (n and not o) or (o and n and not o <= n):
            why.append(f"{path}: type narrowed")
    if "enum" in new and ("enum" not in old or any(not _json_contains(new["enum"], v) for v in old["enum"])):
        why.append(f"{path}: enum narrowed")
    for key in ("pattern", "const", "format"):
        if key in new and not json_equal(old.get(key, _MISSING), new[key]):
            why.append(f"{path}: {key} changed")
    for key in _UPPER:
        if key in new and (key not in old or _less(old[key], new[key])):
            why.append(f"{path}: {key} raised")
    for key in _LOWER:
        if key in new and (key not in old or _less(new[key], old[key])):
            why.append(f"{path}: {key} lowered")
    added_required = sorted(set(new.get("required", [])) - set(old.get("required", [])))
    if added_required:
        why.append(f"{path}: now requires {added_required}")
    if old.get("additionalProperties", True) is not False and new.get("additionalProperties", True) is False:
        why.append(f"{path}: additionalProperties closed")
    closed = new.get("additionalProperties", True) is False
    for name, sub in (old.get("properties") or {}).items():
        if name in (new.get("properties") or {}):
            why += narrowing(sub, new["properties"][name], f"{path}.{name}")
        elif closed:
            why.append(f"{path}.{name}: property removed from a closed schema")
    for name, sub in (new.get("properties") or {}).items():
        if name not in (old.get("properties") or {}) and old.get("additionalProperties", True) is not False \
                and sub not in ({}, True):
            why.append(f"{path}.{name}: constraint added to a previously free property")
    if "items" in old and "items" in new:
        why += narrowing(old["items"], new["items"], f"{path}[]")
    elif "items" in new and "items" not in old:
        why.append(f"{path}: items constrained")
    return why


def _strip(value):
    if isinstance(value, dict):
        return {k: _strip(v) for k, v in value.items() if k not in _WORDING or not isinstance(v, str)}
    if isinstance(value, list):
        return [_strip(v) for v in value]
    return value


def _additive(old, new, key=None) -> bool:
    """True when `new` only adds keys (and `values` entries) to `old`; everything else is equal."""
    if isinstance(old, dict):
        return isinstance(new, dict) and all(k in new and _additive(v, new[k], k) for k, v in old.items())
    if isinstance(old, list) and key in _GROWABLE:
        return isinstance(new, list) and all(_json_contains(new, v) for v in old)
    return json_equal(old, new)


def _widening(old, new) -> bool:
    """True only when `new` provably accepts everything `old` did. Unknown keywords never qualify."""
    if new is True or old is False:
        return True
    if not isinstance(old, dict) or not isinstance(new, dict):
        return json_equal(old, new)
    for key in set(old) | set(new):
        o, n = old.get(key, _MISSING), new.get(key, _MISSING)
        if json_equal(o, n) or (key in _WORDING and isinstance(o if o is not _MISSING else n, str)):
            continue
        if key == "properties":
            o, n = (o if o is not _MISSING else {}), (n if n is not _MISSING else {})
            if not isinstance(o, dict) or not isinstance(n, dict):
                return False
            for name in set(o) | set(n):
                if name in o and name in n:
                    if not _widening(o[name], n[name]):
                        return False
                elif name in o:
                    return False
                elif old.get("additionalProperties", True) is not False and n[name] not in ({}, True):
                    return False
        elif key == "required":
            if not set(n if isinstance(n, list) else ()) <= set(o if isinstance(o, list) else ()):
                return False
        elif key == "additionalProperties":
            if not (n is _MISSING or n is True or o is False):
                return False
        elif key == "enum":
            if o is _MISSING or n is _MISSING or not all(_json_contains(n, v) for v in o):
                return False
        elif key in _UPPER:
            if o is _MISSING or n is _MISSING or isinstance(o, bool) or _less(o, n):
                return False
        elif key in _LOWER:
            if o is _MISSING or n is _MISSING or isinstance(o, bool) or _less(n, o):
                return False
        elif key == "items":
            if o is _MISSING or n is _MISSING or not _widening(o, n):
                return False
        else:
            return False
    return True


def _classify_body(section, before, after) -> tuple[str, str]:
    """(semver class, reason). Fails closed: major unless wording-only or provably additive."""
    if json_equal(_strip(before), _strip(after)):
        return "patch", "wording only"
    if section == "payload-schema":
        if _widening(_strip(before), _strip(after)):
            return "minor", "widens or adds optional vocabulary"
        why = narrowing(before, after)
        return "major", ("narrows accepted values: " + "; ".join(why[:3])) if why else \
            "payload schema changed in a way not provably widening"
    if section == "id-convention":
        return "major", f"identity convention changed {before} -> {after}"
    if section == "property":
        if before.get("type") != after.get("type"):
            return "major", f"type changed {before.get('type')} -> {after.get('type')}"
        gone = sorted(set(before.get("values", [])) - set(after.get("values", [])))
        if gone:
            return "major", f"narrows accepted values: removes {gone}"
        if not json_equal(before.get("marking"), after.get("marking")):
            return "major", f"marking changed {before.get('marking')!r} -> {after.get('marking')!r}"
    elif section == "kind":
        for field in _KIND_CONTRACT:
            if not json_equal(before.get(field), after.get(field)):
                return "major", f"contract field {field!r} changed"
    elif section == "edge":
        for field in ("domain", "range"):
            if not json_equal(before.get(field), after.get(field)):
                return "major", f"edge {field} changed"
    if _additive(_strip(before), _strip(after)):
        return "minor", "adds optional vocabulary"
    return "major", "changed in a way not provably additive"


def _classify(section, before, after) -> tuple[str, str, str]:
    """(change, semver class, reason) for a key present on both sides and different."""
    newly = isinstance(after, dict) and after.get("deprecated") and not (isinstance(before, dict) and before.get("deprecated"))
    if newly:
        before = {k: v for k, v in before.items() if k != "deprecated"}
        after = {k: v for k, v in after.items() if k != "deprecated"}
    cls, reason = _classify_body(section, before, after)
    if not newly:
        return "changed", cls, reason
    if cls == "patch":
        return "deprecated", "minor", "deprecates an identity but preserves it"
    return "changed", cls, f"{reason}; also deprecates"


def _task(change, section, ident, layer, cls, reason, before, after, *, exact_numbers=False) -> dict:
    task = OrderedDict(id=f"{section}:{ident}", status="in-progress", reviewer=None, change=change,
                       section=section, registryId=ident, layer=layer,
                       semver=OrderedDict(**{"class": cls, "reason": reason}))
    for side, value in (("before", before), ("after", after)):
        if value is not None:
            task[side] = value
            if exact_numbers:
                wire = source_json_wire(value, indent=2, sort_keys=True)
                if wire != json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False):
                    task[side + "Wire"] = wire
    return task


def diff_registries(base: dict, branch: dict, *, exact_numbers=False) -> list[dict]:
    old, new = _entries(base), _entries(branch)
    old_c, new_c = _contributions(base["layers"]), _contributions(branch["layers"])
    gone_kinds = {i for (s, i) in old if s == "kind"} - {i for (s, i) in new if s == "kind"}
    new_kinds = {i for (s, i) in new if s == "kind"} - {i for (s, i) in old if s == "kind"}
    original_kinds = {kind["id"]: kind for kind in base["composed"].get("kinds", [])}
    proposed_kinds = {kind["id"]: kind for kind in branch["composed"].get("kinds", [])}

    def belongs_to_changed_kind(section, ident):
        if section in ("payload-schema", "id-convention"):
            return ident in gone_kinds | new_kinds
        if section == "property":
            return any(ident.startswith(f"{kid}.") for kid in gone_kinds | new_kinds)
        return False

    tasks = []
    for key in sorted(set(old) | set(new), key=lambda k: (SECTION_ORDER.index(k[0]), k[1])):
        section, ident = key
        if belongs_to_changed_kind(section, ident):
            continue
        if key not in old:
            cls, reason = "minor", "adds optional vocabulary"
            if section == "payload-schema":
                # An existing kind without a payload schema accepts unconstrained payloads.
                classification, explanation = _classify_body(section, {}, new[key])
                if classification == "major":
                    cls, reason = classification, explanation
            tasks.append(_task("added", section, ident, _layer_of(key, old_c, new_c, False), cls,
                               reason, None, proposed_kinds[ident] if section == "kind" else new[key],
                               exact_numbers=exact_numbers))
        elif key not in new:
            tasks.append(_task("removed", section, ident, _layer_of(key, new_c, old_c, False), "major",
                               "removes a declared identity", original_kinds[ident] if section == "kind" else old[key], None,
                               exact_numbers=exact_numbers))
        elif not json_equal(old[key], new[key]):
            change, cls, reason = _classify(section, old[key], new[key])
            tasks.append(_task(change, section, ident, _layer_of(key, old_c, new_c, True), cls, reason,
                               old[key], new[key], exact_numbers=exact_numbers))
    return tasks


def _status(tasks: list[dict]) -> str:
    if not tasks:
        return "empty"
    states = {t["status"] for t in tasks}
    if "rejected" in states:
        return "rejected"
    return "approved" if states <= {"approved"} else "in-progress"


SYNC_STAMP = "app/.template-sync.json"


def _sync_stamp(root: Path, commit: str, prefix: str) -> dict:
    """The per-file upstream hashes `template-update` recorded at `commit` ({} without a stamp)."""
    done = git_run(root, "show", f"{commit}:{prefix}{SYNC_STAMP}",
                          capture_output=True, text=True, check=False)
    if done.returncode:
        return {}
    try:
        files = json.loads(done.stdout).get("files", {})
    except (ValueError, AttributeError):
        return {}
    return files if isinstance(files, dict) else {}


def _engine_synced(root: Path, base: dict, branch: dict, paths: list[str]) -> set[str]:
    """The changed profile files an engine sync brought: the branch's sync stamp records exactly that
    content (or, for a file the sync removed, the base's stamp recorded it). These are the engine's
    files, not an ontology change the instance proposes."""
    prefix = base["prefix"]
    old, new = _sync_stamp(root, base["commit"], prefix), _sync_stamp(root, branch["commit"], prefix)
    synced = set()
    for path in paths:
        relative = path[len(prefix):]
        done = git_run(root, "cat-file", "blob", f"{branch['commit']}:{path}",
                              capture_output=True, check=False)
        if done.returncode:
            if relative in old:
                synced.add(path)
        elif new.get(relative) == hashlib.sha256(done.stdout).hexdigest():
            synced.add(path)
    return synced


RETAINED = re.compile(r"profiles/history/(?P<layer>[^/@]+)@(?P<revision>[^/]+)\.json")


def _retained_history(root: Path, branch: dict, paths: list[str]) -> set[str]:
    """The changed profiles/history/<layer>@<revision>.json files that hold a revision this repository
    really shipped: byte for byte what profiles/<layer>.json was at some commit on the branch, declaring
    that revision. `make successors` writes these from the instance's own bytes (#897), so they match no
    sync stamp; they retain a layer revision and propose no ontology change."""
    prefix, commit = branch["prefix"], branch["commit"]
    retained = set()
    for path in paths:
        match = RETAINED.fullmatch(path[len(prefix):])
        if not match:
            continue
        held = git_run(root, "show", f"{commit}:{path}", capture_output=True, check=False)
        if held.returncode:
            continue
        try:
            declared = json.loads(held.stdout).get("revision")
        except (ValueError, AttributeError):
            continue
        if declared != match["revision"]:
            continue
        layer = f"{prefix}profiles/{match['layer']}.json"
        blob = _git(root, "rev-parse", f"{commit}:{path}").strip()
        shipped = _git(root, "log", "--format=", "--raw", "--no-abbrev", "--full-history", "-m", commit, "--", layer)
        if any(blob in line.split()[2:4] for line in shipped.splitlines() if line.startswith(":")):
            retained.add(path)
    return retained


def _refuse_uncomposed(root: Path, base: dict, branch: dict) -> None:
    """A changed profile file that neither side composes would be invisible; refuse instead,
    unless an engine sync brought it (the engine's own layers and profiles/history/) or it
    retains a layer revision this repository shipped."""
    if not base["layers"] and not branch["layers"]:
        return
    prefix = base["prefix"]
    changed = _git(root, "diff", "--name-only", base["commit"], branch["commit"], "--", f"{prefix}profiles/").split()
    composed = {f"{prefix}profiles/{n}.json" for n in set(base["layers"]) | set(branch["layers"])}
    missed = sorted(set(changed) - composed)
    missed = sorted(set(missed) - _engine_synced(root, base, branch, missed))
    missed = sorted(set(missed) - _retained_history(root, branch, missed))
    if missed:
        raise ProposalError(f"profile files changed but not composed by client.config.json: {missed}")


def build_proposal(root: Path, base_ref: str, branch_ref: str, *, prefix: str = "",
                   reviewers: list[str] | None = None, exact_numbers=False) -> dict:
    base, branch = (read_registry(root, ref, prefix, exact_numbers=exact_numbers) for ref in (base_ref, branch_ref))
    _refuse_uncomposed(root, base, branch)
    tasks = diff_registries(base, branch, exact_numbers=exact_numbers)
    proposal = OrderedDict(
        format=FORMAT,
        base=OrderedDict(ref=base["ref"], commit=base["commit"], registrySha256=base["sha256"]),
        branch=OrderedDict(ref=branch["ref"], commit=branch["commit"], registrySha256=branch["sha256"]),
        reviewers=sorted(set(reviewers or ())),
        status="empty", tasks=tasks,
    )
    if exact_numbers:
        proposal["exactNumbers"] = True
    proposal["status"] = _status(tasks)
    proposal["id"] = _sha([base["sha256"], branch["sha256"]])[:16]
    return proposal


def review(proposal: dict, reviewer: str, decision: str, task_id: str | None = None) -> dict:
    """Apply approve or reject to one task (`task_id`) or all (None). Pure: returns a copy.

    When the proposal names reviewers, a reviewer outside that list is refused.
    """
    if decision not in ("approve", "reject"):
        raise ProposalError(f"decision must be approve or reject, not {decision!r}")
    if not isinstance(reviewer, str) or not reviewer.strip():
        raise ProposalError("a review needs a named reviewer")
    named = proposal.get("reviewers") or []
    if named and reviewer not in named:
        raise ReviewRefused(f"reviewer {reviewer!r} is not named on this proposal")
    out = copy.deepcopy(proposal)
    if not out["tasks"]:
        raise ProposalError("proposal has no tasks to review")
    targets = out["tasks"] if task_id is None else [t for t in out["tasks"] if t["id"] == task_id]
    if not targets:
        raise ProposalError(f"no such task: {task_id!r}")
    for task in targets:
        task["status"] = "approved" if decision == "approve" else "rejected"
        task["reviewer"] = reviewer
    out["status"] = _status(out["tasks"])
    return out


def _submit(root: Path, top: Path, prefix: str, proposal: dict, proposer: str) -> dict:
    """Prepare the proposal against the well's policy, seal it and write it to the private store."""
    import os
    from knowledge_policy import load_policy
    from ontology_proposal_review import prepare, store_proposal
    secret = os.environ.get("KNOWLEDGE_POLICY_SECRET")
    if not secret:
        raise ProposalError("KNOWLEDGE_POLICY_SECRET is required to seal a proposal")
    governance = json.loads((root / "client.config.json").read_text()).get("authoring", {}).get("governance")
    if not governance:
        raise ProposalError("this well declares no authoring.governance policy")
    policy = load_policy(root, governance)
    prepared = prepare(top, proposal, policy, proposer, prefix=prefix)
    store_proposal(root, prepared, policy, secret)
    ontology = json.loads((root / "client.config.json").read_text()).get("authoring", {}).get("ontology") or {}
    if ontology.get("review", "direct") == "pr":  # authoring.ontology.review: the PR body is the rendered proposal
        _open_pull_request(root, top, prefix, prepared, secret)
    return prepared


def _open_pull_request(root: Path, top: Path, prefix: str, prepared: dict, secret: str) -> None:
    from ontology_proposal_pr import GhClient, PullRequestError, open_pull_request, repository_of
    spec = importlib.util.spec_from_file_location("ontology_merge_checks_for_propose", HERE / "ontology-merge-checks.py")
    checks = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(checks)
    try:
        report = checks.run_checks(top, prepared, prefix=prefix)
    except (ValueError, OSError) as exc:
        report = {"status": "unavailable", "error": f"checks did not run: {exc}"}
    try:
        repo = repository_of(_git(top, "remote", "get-url", "origin"))
        record = open_pull_request(root, prepared, secret, GhClient(), repo, report)
    except PullRequestError as exc:
        raise ProposalError(f"proposal stored, but its pull request was not opened: {exc}") from exc
    print(f"ontology-propose: opened pull request #{record['number']} in {repo}", file=sys.stderr)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("base_ref")
    parser.add_argument("branch_ref")
    parser.add_argument("--reviewer", action="append", default=[], help="a reviewer the proposal names (repeatable)")
    parser.add_argument("--root", type=Path, default=ROOT, help="the engine directory (default: this one)")
    parser.add_argument("--submit", metavar="PROPOSER",
                        help="seal the proposal for review as PROPOSER (reviewers come from the well's policy; needs "
                             "KNOWLEDGE_POLICY_SECRET) and store it for the ontology.proposal.* host verbs")
    args = parser.parse_args(argv)
    try:
        top = Path(_git(args.root, "rev-parse", "--show-toplevel").strip())
        prefix = _git(args.root, "rev-parse", "--show-prefix").strip()
        proposal = build_proposal(top, args.base_ref, args.branch_ref, prefix=prefix, reviewers=args.reviewer)
        if args.submit:
            proposal = _submit(args.root, top, prefix, proposal, args.submit)
    except (ProposalError, ValueError, OSError, KeyError) as exc:
        print(f"ontology-propose: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(proposal, indent=1, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
