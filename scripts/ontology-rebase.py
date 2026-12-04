#!/usr/bin/env python3
"""Semantic rebase of an ontology branch onto a moved main (#573).

    python3 scripts/ontology-rebase.py <base> <main> <branch> [--resolutions FILE] [--out DIR]

`base` is the commit the branch forked from, `main` is where it has to land and
`branch` is the work. Textual git merges of `profiles/*.json` can yield a
composition the composer rejects, or one it silently accepts. This merges the
COMPOSED registries instead: all three refs are read and composed with
ontology-propose.py's `read_registry` (no checkout), and every resource keyed by
registry id (kind, edge, taxonomy term, payload schema, typed property, id
convention, context recipe) is three-way merged. A kind that is added, or
removed, by either side is one resource that carries its payload schema,
properties and id convention, so two different `kind:foo` is ONE conflict, not
a JSON hunk.

  * Changed on one side only: taken, and recorded as such.
  * Changed identically on both: taken once.
  * Changed differently on both: a conflict, listed with base, main and branch
    values, each side's change class from ontology-propose, and the layers.

A resolution file (schemas/ontology-rebase-resolution.schema.json) answers each
conflict with `use-main`, `keep-branch` or `{"custom": {...}}`. Nothing is
guessed: unresolved conflicts write nothing. A resolution that would leave a
resource main deprecated undeprecated is refused, whichever choice produced it.
A branch with no ontology change rebases automatically.

The result is main's profile layers with the branch's resources transplanted into
the layer each came from (a custom value goes to the layer that declares the
resource on main, else the branch's layer). It is composed with the real
composer before it is returned, and `trace` names, for every resource, the layer
and where its final value came from. `tasks` is the proposal re-derived from main
to the rebased result, every task back in `in-progress` for review.
Without --out nothing is written; with it the layers go to DIR/profiles/ and the
report to DIR/ontology-rebase.json.

Changes to a layer's envelope (contract, version, classes, registry, joins) are
not resources: the rebase refuses a field both sides changed differently, and
carries a field only the branch changed. A layer that ends up different from main's gets
main's revision bumped by the highest semver class of the changes in it (minor for an
envelope-only change), or the branch's revision when that is higher.

Nothing here writes outside --out and nothing here touches git state, except commit_layers(), which the
host's ontology.rebase.apply calls when `authoring.ontology.commit` is "auto" (#574).
"""
from __future__ import annotations

import argparse
import copy
import importlib.util
import json
import os
from ontology_git import run as git_run
import sys
import tempfile
from collections import OrderedDict
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
FORMAT = "ontology-rebase/v1"
RESOLUTION_FORMAT = "ontology-rebase-resolution/v1"
CHOICES = ("use-main", "keep-branch")
_MISSING = object()
_RESOURCE_FIELDS = ("kinds", "edges", "taxonomy", "contextRecipes", "idConventions", "patches", "edgePatches")
_LAYER_META = ("overlay", "revision", "$comment")
_KIND_PARTS = ("payloadSchema", "properties")


def _load(name: str, alias: str):
    spec = importlib.util.spec_from_file_location(alias, HERE / name)
    module = importlib.util.module_from_spec(spec)
    sys.modules.setdefault(alias, module)
    spec.loader.exec_module(module)
    return module


propose = _load("ontology-propose.py", "ontology_propose_for_rebase")
compose_schema = propose._compose_module()


class RebaseError(propose.ProposalError):
    pass


class ResolutionRefused(RebaseError):
    pass


# --- slots: where each resource lives inside a raw profile layer -------------------------------

def _kind_entry(layer, kid):
    return next((k for k in layer.get("kinds", []) if k.get("id") == kid), None)


def _property_of(layer, ident):
    for kind in layer.get("kinds", []):
        prefix = f"{kind['id']}."
        if ident.startswith(prefix):
            for prop in kind.get("properties", []):
                if prop["name"] == ident[len(prefix):]:
                    return kind, prop
    return None, None


def _slots(layers, key) -> list:
    """[(layer, slot, value)]: what each raw layer says about `key`. `slot` is decl or patch."""
    section, ident = key
    found = []
    for name, layer in layers.items():
        if section == "kind":
            kind = _kind_entry(layer, ident)
            if kind is not None:
                found.append((name, "decl", {k: v for k, v in kind.items() if k not in _KIND_PARTS}))
            if ident in (layer.get("patches") or {}):
                found.append((name, "patch", layer["patches"][ident]))
        elif section == "payload-schema":
            kind = _kind_entry(layer, ident)
            if kind is not None and "payloadSchema" in kind:
                found.append((name, "decl", kind["payloadSchema"]))
        elif section == "property":
            _, prop = _property_of(layer, ident)
            if prop is not None:
                found.append((name, "decl", prop))
        elif section == "edge":
            for edge in layer.get("edges", []):
                if edge.get("id") == ident:
                    found.append((name, "decl", edge))
            if ident in (layer.get("edgePatches") or {}):
                found.append((name, "patch", layer["edgePatches"][ident]))
        elif section == "id-convention":
            for rule, kids in (layer.get("idConventions") or {}).items():
                if ident in kids:
                    found.append((name, "decl", rule))
        elif section == "context-recipe":
            if ident in (layer.get("contextRecipes") or {}):
                found.append((name, "decl", layer["contextRecipes"][ident]))
        elif section == "taxonomy":
            for term in layer.get("taxonomy", []):
                if isinstance(term, dict) and term.get("id") == ident:
                    found.append((name, "decl", term))
    return found


def _replace_or_append(items: list, match, value) -> None:
    for index, item in enumerate(items):
        if match(item):
            items[index] = value
            return
    items.append(value)


def _set_slot(layer, key, slot, value) -> None:
    section, ident = key
    value = copy.deepcopy(value)
    if slot == "patch":
        field = "patches" if section == "kind" else "edgePatches"
        layer.setdefault(field, OrderedDict())[ident] = value
    elif section == "kind":
        old = _kind_entry(layer, ident)
        entry = OrderedDict(value)
        for part in _KIND_PARTS:
            if old is not None and part in old:
                entry[part] = old[part]
        _replace_or_append(layer.setdefault("kinds", []), lambda k: k.get("id") == ident, entry)
    elif section in ("payload-schema", "property"):
        kind = _kind_entry(layer, ident) if section == "payload-schema" else _property_of(layer, ident)[0]
        if section == "property" and kind is None:
            kind = next((k for k in layer.get("kinds", []) if ident.startswith(f"{k['id']}.")), None)
        if kind is None:
            raise RebaseError(f"{section}:{ident} has no declaring kind in layer")
        if section == "payload-schema":
            kind["payloadSchema"] = value
        else:
            _replace_or_append(kind.setdefault("properties", []),
                               lambda p: p["name"] == value["name"], value)
    elif section == "edge":
        _replace_or_append(layer.setdefault("edges", []), lambda e: e.get("id") == ident, value)
    elif section == "id-convention":
        _del_slot(layer, key, slot)
        layer.setdefault("idConventions", OrderedDict()).setdefault(value, []).append(ident)
    elif section == "context-recipe":
        layer.setdefault("contextRecipes", OrderedDict())[ident] = value
    elif section == "taxonomy":
        _replace_or_append(layer.setdefault("taxonomy", []),
                           lambda t: isinstance(t, dict) and t.get("id") == ident, value)


def _del_slot(layer, key, slot) -> None:
    section, ident = key
    if slot == "patch":
        (layer.get("patches" if section == "kind" else "edgePatches") or {}).pop(ident, None)
    elif section == "kind":
        layer["kinds"] = [k for k in layer.get("kinds", []) if k.get("id") != ident]
    elif section == "payload-schema":
        kind = _kind_entry(layer, ident)
        if kind is not None:
            kind.pop("payloadSchema", None)
    elif section == "property":
        for kind in layer.get("kinds", []):
            prefix = f"{kind['id']}."
            if ident.startswith(prefix):
                kind["properties"] = [p for p in kind.get("properties", []) if p["name"] != ident[len(prefix):]]
    elif section == "edge":
        layer["edges"] = [e for e in layer.get("edges", []) if e.get("id") != ident]
    elif section == "id-convention":
        for kids in (layer.get("idConventions") or {}).values():
            if ident in kids:
                kids.remove(ident)
    elif section == "context-recipe":
        (layer.get("contextRecipes") or {}).pop(ident, None)
    elif section == "taxonomy":
        layer["taxonomy"] = [t for t in layer.get("taxonomy", [])
                             if not (isinstance(t, dict) and t.get("id") == ident)]


# --- resources: composed entries grouped for merging --------------------------------------------

def _folded_kinds(*registries) -> set:
    sets = [{i for (s, i) in propose._entries(r) if s == "kind"} for r in registries]
    return set.union(*sets) - set.intersection(*sets)


def _resource_of(key, folded):
    section, ident = key
    if section in ("payload-schema", "id-convention") and ident in folded:
        return ("kind", ident)
    if section == "property":
        kid = max((k for k in folded if ident.startswith(f"{k}.")), key=len, default=None)
        if kid:
            return ("kind", kid)
    return key


def _bundles(registry, folded) -> dict:
    out: dict = {}
    for key, value in propose._entries(registry).items():
        out.setdefault(_resource_of(key, folded), OrderedDict())[key] = value
    return out


def _rid(resource) -> str:
    return f"{resource[0]}:{resource[1]}"


def _sort_key(resource):
    return (propose.SECTION_ORDER.index(resource[0]), resource[1])


def _show(bundle: dict, resource):
    """The value a human or a resolution file sees for a resource (None when absent)."""
    if not bundle:
        return None
    if len(bundle) == 1 and resource in bundle:
        return bundle[resource]
    shown = OrderedDict()
    for (section, ident), value in bundle.items():
        if section == "kind":
            shown["kind"] = value
        elif section == "property":
            shown.setdefault("properties", OrderedDict())[ident[len(resource[1]) + 1:]] = value
        else:
            shown[section] = value
    return shown


def _unshow(value, resource) -> dict:
    """Inverse of _show for a custom value: {entry key: value}."""
    section, ident = resource
    if not isinstance(value, dict):
        raise RebaseError(f"custom value for {_rid(resource)} must be an object")
    if section != "kind" or "kind" not in value:
        if section == "kind" and ({"payload-schema", "properties", "id-convention"} & set(value)):
            raise RebaseError(f"custom value for {_rid(resource)} names parts without a 'kind' entry")
        return {resource: value}
    extra = sorted(set(value) - {"kind", "payload-schema", "properties", "id-convention"})
    if extra:
        raise RebaseError(f"custom value for {_rid(resource)} has unknown parts {extra}")
    out = {resource: value["kind"]}
    for part in ("payload-schema", "id-convention"):
        if part in value:
            out[(part, ident)] = value[part]
    for name, prop in (value.get("properties") or {}).items():
        out[("property", f"{ident}.{name}")] = prop
    return out


def _deprecated(value) -> bool:
    return isinstance(value, dict) and bool(value.get("deprecated"))


def _undeprecates(main_bundle: dict, final: dict) -> list:
    return sorted(_rid(k) for k, v in main_bundle.items() if _deprecated(v) and k in final
                  and not _deprecated(final[k]))


# --- resolutions ----------------------------------------------------------------------------------

def parse_resolutions(data) -> dict:
    """{resource id: 'use-main' | 'keep-branch' | {'custom': {...}}}, validated for shape."""
    if not isinstance(data, dict) or data.get("format") != RESOLUTION_FORMAT:
        raise RebaseError(f"a resolution file is an object with format {RESOLUTION_FORMAT!r}")
    extra = sorted(set(data) - {"format", "resolutions"})
    resolutions = data.get("resolutions")
    if extra or not isinstance(resolutions, dict):
        raise RebaseError(f"a resolution file has only 'format' and a 'resolutions' object (found {extra})")
    for rid, choice in resolutions.items():
        ok = choice in CHOICES or (isinstance(choice, dict) and set(choice) == {"custom"}
                                   and isinstance(choice["custom"], dict))
        if not ok:
            raise RebaseError(f"{rid}: resolution must be one of {list(CHOICES)} or {{\"custom\": {{...}}}}")
    return resolutions


# --- the merge ------------------------------------------------------------------------------------

def _sha_layers(layers) -> str:
    return propose._sha({k: v for k, v in layers.items()})


def _merge_layer_fields(base, main, branch, working) -> None:
    """Carry non-resource layer fields the branch alone changed; refuse ones both changed differently."""
    for name, layer in branch["layers"].items():
        old, mine = base["layers"].get(name, {}), main["layers"].get(name)
        target = working[name]
        refused = []
        for field in dict.fromkeys([*layer, *(mine or {}), *old]):
            if field in _RESOURCE_FIELDS or field in _LAYER_META:
                continue
            b, m, r = old.get(field, _MISSING), (mine or {}).get(field, _MISSING), layer.get(field, _MISSING)
            if propose.json_equal(r, b) or propose.json_equal(r, m):
                continue
            if propose.json_equal(m, b) or mine is None:
                if r is _MISSING:
                    target.pop(field, None)
                else:
                    target[field] = copy.deepcopy(r)
            else:
                refused.append(field)
        if refused:
            raise RebaseError(f"layer {name!r}: both sides changed {sorted(refused)}, which are not "
                              "registry resources; reconcile them by hand")


def _semver(value) -> tuple:
    return tuple(int(p) for p in str(value).split("."))


def _bump(revision, cls: str) -> str:
    major, minor, patch = _semver(revision)
    if cls == "major":
        return f"{major + 1}.0.0"
    if cls == "minor":
        return f"{major}.{minor + 1}.0"
    return f"{major}.{minor}.{patch + 1}"


def _bump_revisions(working, main, branch, prefix) -> None:
    """Give each layer that now differs from main a revision above main's, from the rebased content."""
    tasks = propose.diff_registries(main, _compose(working, main, prefix))
    for name, layer in working.items():
        mine = main["layers"].get(name)
        if mine is None:
            continue
        strip = lambda x: {k: v for k, v in x.items() if k != "revision"}  # noqa: E731
        if propose.json_equal(strip(layer), strip(mine)):
            continue
        classes = [t["semver"]["class"] for t in tasks if t["layer"] == name]
        cls = next((c for c in ("major", "minor", "patch") if c in classes), "minor")
        revs = [_bump(mine["revision"], cls)]
        if branch["layers"].get(name, {}).get("revision") is not None:
            revs.append(branch["layers"][name]["revision"])
        layer["revision"] = max(revs, key=_semver)


def _origin_layers(layers, resource, bundle) -> list:
    names = []
    for key in bundle:
        for layer, _, _ in _slots(layers, key):
            if layer not in names:
                names.append(layer)
    return names


def rebase(root: Path, base_ref: str, main_ref: str, branch_ref: str, *, prefix: str = "",
           resolutions: dict | None = None, exact_numbers=False) -> dict:
    """Three-way merge. Pure over git: returns the report, with `layers` when nothing is left to decide."""
    base, main, branch = (propose.read_registry(root, ref, prefix, exact_numbers=exact_numbers)
                          for ref in (base_ref, main_ref, branch_ref))
    if not (base["layers"] and main["layers"] and branch["layers"]):
        raise RebaseError("every ref must compose profile overlays; a hand-kept brain-schema.json has no layers")
    resolutions = dict(resolutions or {})
    folded = _folded_kinds(base, main, branch)
    b_res, m_res, r_res = (_bundles(x, folded) for x in (base, main, branch))
    m_tasks = {t["id"]: t for t in propose.diff_registries(base, main)}
    r_tasks = {t["id"]: t for t in propose.diff_registries(base, branch)}
    working = OrderedDict((n, copy.deepcopy(layer)) for n, layer in main["layers"].items())
    for name, layer in branch["layers"].items():
        if name not in working:
            working[name] = OrderedDict((k, copy.deepcopy(v)) for k, v in layer.items()
                                        if k not in _RESOURCE_FIELDS)
    _merge_layer_fields(base, main, branch, working)

    conflicts, plan, origins = [], [], {}
    for resource in sorted(set(b_res) | set(m_res) | set(r_res), key=_sort_key):
        b, m, r = (x.get(resource, {}) for x in (b_res, m_res, r_res))
        rid = _rid(resource)
        if propose.json_equal(m, r):
            origin = "unchanged" if propose.json_equal(m, b) else "both"
        elif propose.json_equal(r, b):
            origin = "main"
        elif propose.json_equal(m, b):
            origin = "branch"
            plan.append((resource, "branch", None))
        elif rid in resolutions:
            choice = resolutions.pop(rid)
            origin = choice if isinstance(choice, str) else "custom"
            plan.append((resource, "resolved", choice))
        else:
            conflicts.append(OrderedDict(
                id=rid, section=resource[0], registryId=resource[1],
                base=_show(b, resource), main=_show(m, resource), branch=_show(r, resource),
                mainLayers=_origin_layers(main["layers"], resource, m),
                branchLayers=_origin_layers(branch["layers"], resource, r),
                mainChange=_change(m_tasks, resource, m, b), branchChange=_change(r_tasks, resource, r, b),
                mayKeepBranch=not _undeprecates(m, r),
                undeprecates=_undeprecates(m, r)))
            continue
        origins[rid] = origin
    unknown = sorted(resolutions)
    if unknown:
        raise RebaseError(f"resolutions for resources that are not in conflict: {unknown}")

    report = OrderedDict(
        format=FORMAT,
        base=_side(base), main=_side(main), branch=_side(branch),
        automatic=not any(not propose.json_equal(r, b_res.get(k, {})) for k, r in r_res.items()) and set(b_res) == set(r_res)
        and _layer_fields_equal(base, branch),
        conflicts=conflicts, status="conflicts" if conflicts else "clean",
    )
    if conflicts:
        report["trace"] = []
        return report

    for resource, how, choice in plan:
        _apply(working, main, branch, resource, how, choice, m_res.get(resource, {}), r_res.get(resource, {}),
               b_res.get(resource, {}))
    resolved = OrderedDict((rid, c) for rid, c in sorted(
        (_rid(resource), choice) for resource, how, choice in plan if how == "resolved"))
    _bump_revisions(working, main, branch, prefix)
    rebased = _compose(working, main, prefix)
    final = _bundles(rebased, folded)
    for resource, m in m_res.items():
        refused = _undeprecates(m, final.get(resource, {}))
        if refused:
            raise ResolutionRefused(f"{_rid(resource)} would undo a deprecation main made: {refused}")
    report["trace"] = _trace(origins, final, working)
    report["resolutions"] = resolved
    if resolved:
        report["status"] = "resolved"
    elif report["automatic"]:
        report["status"] = "automatic"
    report["rebased"] = OrderedDict(registrySha256=rebased["sha256"], layers=list(working))
    report["tasks"] = propose.diff_registries(main, rebased, exact_numbers=exact_numbers)
    report["layers"] = working
    return report


def _side(registry) -> OrderedDict:
    return OrderedDict(ref=registry["ref"], commit=registry["commit"], registrySha256=registry["sha256"])


def _layer_fields_equal(base, branch) -> bool:
    return propose.json_equal(base["layers"], branch["layers"]) or all(
        propose.json_equal({k: v for k, v in branch["layers"].get(n, {}).items() if k not in _RESOURCE_FIELDS and k != "$comment"},
                           {k: v for k, v in base["layers"].get(n, {}).items() if k not in _RESOURCE_FIELDS and k != "$comment"})
        for n in set(base["layers"]) | set(branch["layers"]))


def _change(tasks, resource, bundle, base_bundle):
    task = tasks.get(_rid(resource))
    if task is None:
        change = "added" if not base_bundle else "removed" if not bundle else "changed"
        return OrderedDict(change=change, semver=None)
    return OrderedDict(change=task["change"], semver=task["semver"])


def _apply(working, main, branch, resource, how, choice, m, r, b) -> None:
    keys = sorted(set(m) | set(r) | set(b), key=_sort_key)
    if how == "resolved" and choice == "use-main":
        return
    if how == "resolved" and choice == "keep-branch":
        bad = _undeprecates(m, r)
        if bad:
            raise ResolutionRefused(f"{_rid(resource)}: keep-branch would undo a deprecation main made "
                                    f"({bad}); use use-main, or a custom value that stays deprecated")
    if how == "resolved" and isinstance(choice, dict):
        custom = _unshow(choice["custom"], resource)
        bad = _undeprecates(m, custom)
        if bad:
            raise ResolutionRefused(f"{_rid(resource)}: the custom value would undo a deprecation main "
                                    f"made ({bad})")
        home = next((s[0] for key in (resource, *m) for s in _slots(main["layers"], key)),
                    next((s[0] for key in (resource, *r) for s in _slots(branch["layers"], key)), None))
        for key in sorted(set(keys) | set(custom), key=_sort_key):
            for name in working:
                _del_slot(working[name], key, "decl")
                _del_slot(working[name], key, "patch")
        for key in sorted(custom, key=_sort_key):
            _set_slot(working[home], key, "decl", custom[key])
        return
    for key in keys:  # branch wins: replace main's slots for the resource with the branch's, in place
        mine, theirs = _slots(main["layers"], key), _slots(branch["layers"], key)
        for name, slot, value in theirs:
            _set_slot(working[name], key, slot, value)
        for name, slot, _ in mine:
            if (name, slot) not in {(n, s) for n, s, _ in theirs}:
                _del_slot(working[name], key, slot)


def _compose(working, main, prefix) -> dict:
    base_name, *overlays = list(working)
    try:
        composed = compose_schema.compose(base_name, overlays, _load_layer=lambda n: copy.deepcopy(working[n]))
    except SystemExit as exc:
        raise RebaseError(f"the composer refuses the rebased profiles: {exc}") from exc
    return {"ref": "rebased", "commit": main["commit"], "sha256": propose._sha(composed), "composed": composed,
            "layers": OrderedDict((n, working[n]) for n in working), "prefix": prefix}


def _trace(origin, final, working) -> list:
    """One row per resource in the rebased registry: its layer(s) and where its value came from."""
    rows = []
    for resource in sorted(final, key=_sort_key):
        rid = _rid(resource)
        layers = _origin_layers(working, resource, final[resource])
        rows.append(OrderedDict(id=rid, layers=layers, origin=origin.get(rid, "unchanged")))
    return rows


def _declared_order(report: dict) -> OrderedDict:
    """The report's layers in composition order: the base first, then the overlays as declared (#741).

    The composer takes the first layer as the base. A report that went through JSON (the host's reply) may
    list its layers sorted by name, so the order comes from `rebased.layers`, which is a list."""
    layers = report["layers"]
    order = report.get("rebased", {}).get("layers") or list(layers)
    if sorted(order) != sorted(layers):
        raise RebaseError("the report's layer order does not match its layers")
    return OrderedDict((name, layers[name]) for name in order)


def commit_layers(root: Path, branch: str, expected: str, main_ref: str, report: dict, *, prefix: str = "",
                  identity_env=None, before_publish=None, exact_numbers=False) -> dict:
    """Commit the rebased layers onto the branch `branch` (#574, `authoring.ontology.commit: auto`).

    The new commit is a merge of the branch tip and `main_ref`: its tree is main's tree with the rebased
    `profiles/<layer>.json` (and the recomposed brain-schema.json when main tracks one). It goes in through
    git plumbing, so neither the working tree nor the index changes, and the identity is the repository's
    configured one. The branch ref moves only if it is still at `expected`. Returns {"commit", "previous",
    "changed"}; nothing moves when the branch already is the rebased result.
    Workspace creation metadata stays exact. Other branch edits refuse rather
    than being silently discarded by this ontology-only operation."""
    if report["status"] == "conflicts":
        raise RebaseError("unresolved conflicts: nothing committed")
    ref = "refs/heads/" + branch.removeprefix("refs/heads/")
    tip = propose._git(root, "rev-parse", "--verify", f"{ref}^{{commit}}").strip()
    if tip != expected:
        raise RebaseError(f"branch {branch} moved since it was observed ({tip[:12]}, not {expected[:12]})")
    main = propose._git(root, "rev-parse", "--verify", f"{main_ref}^{{commit}}").strip()
    if main != report['main']['commit']:
        raise RebaseError('rebase target moved after the report was calculated')
    main_symbol = propose._git(root, 'rev-parse', '--symbolic-full-name', main_ref).strip()
    from mimwell.compile.ontology_workspace_rebase import prepare_tree
    ordered = _declared_order(report)
    try:
        metadata_entry, workspace_schema = prepare_tree(root, prefix, main, tip, ordered,
            canonical_schema=lambda ref: compose_schema._dump(
                propose.read_registry(root, ref, prefix, exact_numbers=exact_numbers)['composed']).encode('utf-8'))
    except ValueError as error:
        raise RebaseError(str(error)) from error
    layers = {}
    for name, document in ordered.items():
        path = f"{prefix}profiles/{name}.json"
        if (propose._git(root, 'ls-tree', main, '--', ':(literal)' + path)
                and propose.json_equal(propose._show_json(root, main, path, exact_numbers=exact_numbers), document)):
            # Preserve Main's exact blobs for unchanged (including protected)
            # layers instead of reformatting them during a semantic rebase.
            continue
        wire = propose.source_json_wire(document) if exact_numbers else json.dumps(document, indent=1, ensure_ascii=False)
        layers[path] = wire + "\n"
    schema_path = f"{prefix}brain-schema.json"
    if (propose._git(root, 'ls-tree', main, '--', ':(literal)' + schema_path)
            or workspace_schema):
        composed = _compose(ordered, {"commit": main}, prefix)["composed"]
        layers[f"{prefix}brain-schema.json"] = compose_schema._dump(composed)
    handle, index = tempfile.mkstemp(prefix="rebase-index-")
    os.close(handle)
    os.unlink(index)
    env = {**(identity_env or {}), "GIT_INDEX_FILE": index}

    def plumbing(*args, data=None):
        done = git_run(root, *args, capture_output=True, text=True, check=False,
                       env_extra=env, input=data)
        if done.returncode:
            raise RebaseError(f"git {' '.join(args)} failed: {done.stderr.strip()}")
        return done.stdout.strip()
    try:
        plumbing("read-tree", main)
        if metadata_entry is not None:
            # Preserve the original signed bytes and creation ancestry; this
            # neither creates nor authenticates a new workspace identity.
            plumbing("update-index", "--add", "--cacheinfo", metadata_entry)
        for path, text in layers.items():
            blob = plumbing("hash-object", "-w", "--stdin", data=text)
            plumbing("update-index", "--add", "--cacheinfo", f"100644,{blob},{path}")
        tree = plumbing("write-tree")
    finally:
        if os.path.exists(index):
            os.unlink(index)
    contains_main = git_run(root, "merge-base", "--is-ancestor", main, tip, check=False).returncode == 0
    if contains_main and tree == propose._git(root, "rev-parse", f"{tip}^{{tree}}").strip():
        return {"commit": tip, "previous": tip, "changed": False}
    parents = ["-p", tip] + ([] if contains_main else ["-p", main])
    message = f"Rebase ontology branch {branch} onto {main[:12]} (#574)\n"
    commit = plumbing("commit-tree", tree, *parents, "-m", message)
    result = {"commit": commit, "previous": tip, "changed": True}
    if before_publish is not None:
        before_publish(result)
    if identity_env is not None and f"branch {ref}" in plumbing("worktree", "list", "--porcelain").splitlines():
        raise RebaseError("Check out another branch in this workspace before rebasing")
    # Verify the target and update the proposal branch in one Git ref transaction.
    verify = f"verify {main_symbol} {main}\n" if main_symbol and main_symbol != ref else ""
    plumbing("update-ref", "--stdin", data=f"start\n{verify}update {ref} {commit} {tip}\nprepare\ncommit\n")
    return result


def restore_branch(root: Path, branch: str, commit: str, previous: str) -> None:
    """Undo commit_layers when what follows it fails: the branch goes back only if it is still at `commit`."""
    propose._git(root, "update-ref", "refs/heads/" + branch.removeprefix("refs/heads/"), previous, commit)


def write(report: dict, out: Path) -> list[str]:
    """Write DIR/profiles/<layer>.json and DIR/ontology-rebase.json. Refuses while conflicts remain."""
    if report["status"] == "conflicts":
        raise RebaseError("unresolved conflicts: nothing written")
    (out / "profiles").mkdir(parents=True, exist_ok=True)
    written = []
    for name, layer in report["layers"].items():
        path = out / "profiles" / f"{name}.json"
        path.write_text(json.dumps(layer, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
        written.append(str(path))
    shown = OrderedDict((k, v) for k, v in report.items() if k != "layers")
    (out / "ontology-rebase.json").write_text(json.dumps(shown, indent=1, ensure_ascii=False) + "\n",
                                              encoding="utf-8")
    return written


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("base")
    parser.add_argument("main")
    parser.add_argument("branch")
    parser.add_argument("--resolutions", type=Path, help="a file shaped by ontology-rebase-resolution.schema.json")
    parser.add_argument("--out", type=Path, help="write the rebased profiles and the report here")
    parser.add_argument("--root", type=Path, default=ROOT, help="the engine directory (default: this one)")
    args = parser.parse_args(argv)
    try:
        top = Path(propose._git(args.root, "rev-parse", "--show-toplevel").strip())
        prefix = propose._git(args.root, "rev-parse", "--show-prefix").strip()
        resolutions = parse_resolutions(json.loads(args.resolutions.read_text(encoding="utf-8"))) \
            if args.resolutions else None
        report = rebase(top, args.base, args.main, args.branch, prefix=prefix, resolutions=resolutions)
        if args.out and report["status"] != "conflicts":
            write(report, args.out)
    except (RebaseError, OSError, json.JSONDecodeError) as exc:
        print(f"ontology-rebase: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(OrderedDict((k, v) for k, v in report.items() if k != "layers"), indent=1,
                     ensure_ascii=False))
    return 2 if report["status"] == "conflicts" else 0


if __name__ == "__main__":
    raise SystemExit(main())
