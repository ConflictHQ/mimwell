#!/usr/bin/env python3
"""Action types (#589, first slice): declaration checks and a pure validator.

An action type is declared in the ontology (shape: schemas/action-types.schema.json)
as typed parameters, the kind and properties it edits, a closed set of
declarative preconditions, the roles that may run it, and a mode, "direct" or
"proposal". This module holds two pure functions:

  declaration_errors(action_type, kinds, roles)  -> list of error strings
  validate_action(action_type, kind, parameters, record, caller) -> result

`validate_action` performs no write. It returns {"ok": True, "mode", "changes"}
with the property edits a caller may then apply or propose, or
{"ok": False, "refusals": [{"code", "detail"}]}. It fails closed: a malformed
declaration, caller or record is a refusal, never a pass. Markings come from
markings.py; an edit (or a precondition read) of a property above the caller's
clearance is refused.

Nothing here reads files, the clock or the network. The execution path through
the host, audit receipts and the proposal hook are not wired in this slice.
"""
from __future__ import annotations

import math
from datetime import date

from markings import MARKINGS, MOST_RESTRICTIVE, PROPERTY_TYPES, _rank as _marking_rank

MODES = ("direct", "proposal")
CHECKS = {
    "property-equals": ("value",),
    "property-in": ("values",),
    "property-set": (),
    "property-unset": (),
}


def _number(value) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def value_matches(ptype: str, value, values=None) -> bool:
    """True when `value` is acceptable for a property or parameter of `ptype`."""
    if ptype in ("string", "reference"):
        return isinstance(value, str) and bool(value.strip())
    if ptype in ("number", "money"):
        return _number(value)
    if ptype == "boolean":
        return isinstance(value, bool)
    if ptype == "date":
        if not isinstance(value, str) or len(value) != 10:
            return False
        try:
            date.fromisoformat(value)
        except ValueError:
            return False
        return True
    if ptype == "enum":
        return isinstance(value, str) and isinstance(values, list) and value in values
    return False


def _rank(level) -> int:
    """Rank of a marking level; the policy is markings.py's, an unknown value is the most restrictive."""
    return _marking_rank(level, MOST_RESTRICTIVE)


def property_marking_rank(kind: dict, name: str) -> int:
    """Rank of the marking on `name`; the more restrictive of the property and the kind map wins."""
    rank = -1
    for prop in kind.get("properties") or []:
        if isinstance(prop, dict) and prop.get("name") == name and "marking" in prop:
            rank = max(rank, _rank(prop["marking"]))
    markings = kind.get("markings")
    if isinstance(markings, dict) and name in markings:
        rank = max(rank, _rank(markings[name]))
    return rank


def _props(kind: dict) -> dict:
    return {p["name"]: p for p in kind.get("properties") or [] if isinstance(p, dict) and isinstance(p.get("name"), str)}


def declaration_errors(action_type, kinds: dict, roles) -> list[str]:
    """Errors in one action type against the declared kinds (id -> kind) and roles."""
    if not isinstance(action_type, dict):
        return ["action type must be an object"]
    aid = action_type.get("id")
    if not isinstance(aid, str) or not aid:
        return ["action type id must be a non-empty string"]
    errors: list[str] = []
    kind = kinds.get(action_type.get("kind")) if isinstance(kinds, dict) else None
    if not isinstance(kind, dict):
        errors.append(f"{aid}: unknown kind {action_type.get('kind')!r}")
        kind = {}
    if "markings" in kind and not isinstance(kind["markings"], dict):
        errors.append(f"{aid}: kind markings must be an object, as markings.redact_record treats it")
    props = _props(kind)
    params: dict = {}
    raw_params = action_type.get("parameters", [])
    if not isinstance(raw_params, list):
        errors.append(f"{aid}: parameters must be a list")
        raw_params = []
    for i, p in enumerate(raw_params):
        if not isinstance(p, dict) or not isinstance(p.get("name"), str) or not p["name"]:
            errors.append(f"{aid}.parameters[{i}]: needs a non-empty name")
            continue
        if p["name"] in params:
            errors.append(f"{aid}: duplicate parameter {p['name']!r}")
        params[p["name"]] = p
        if p.get("type") not in PROPERTY_TYPES:
            errors.append(f"{aid}.{p['name']}: unknown parameter type {p.get('type')!r}")
        elif p["type"] == "enum" and not (
            isinstance(p.get("values"), list) and p["values"] and all(isinstance(v, str) for v in p["values"])
        ):
            errors.append(f"{aid}.{p['name']}: enum needs a non-empty list of string values")
        if "required" in p and not isinstance(p["required"], bool):
            errors.append(f"{aid}.{p['name']}: required must be a boolean")
    edits = action_type.get("edits")
    if not isinstance(edits, list) or not edits:
        errors.append(f"{aid}: edits must be a non-empty list")
        edits = []
    for i, edit in enumerate(edits):
        if not isinstance(edit, dict):
            errors.append(f"{aid}.edits[{i}]: must be an object")
            continue
        prop, param = props.get(edit.get("property")), params.get(edit.get("parameter"))
        if prop is None:
            errors.append(f"{aid}.edits[{i}]: unknown property {edit.get('property')!r} on kind {action_type.get('kind')!r}")
        if param is None:
            errors.append(f"{aid}.edits[{i}]: unknown parameter {edit.get('parameter')!r}")
        if prop and param and prop.get("type") != param.get("type"):
            errors.append(f"{aid}.edits[{i}]: parameter type {param.get('type')!r} does not match property type {prop.get('type')!r}")
        elif prop and param and prop.get("type") == "enum" and not set(param.get("values") or ()) <= set(prop.get("values") or ()):
            errors.append(f"{aid}.edits[{i}]: parameter enum values are not all values of the property")
    pre = action_type.get("preconditions", [])
    if not isinstance(pre, list):
        errors.append(f"{aid}: preconditions must be a list")
        pre = []
    for i, check in enumerate(pre):
        where = f"{aid}.preconditions[{i}]"
        if not isinstance(check, dict) or check.get("check") not in CHECKS:
            errors.append(f"{where}: unknown check {check.get('check') if isinstance(check, dict) else check!r}")
            continue
        if check.get("property") not in props:
            errors.append(f"{where}: unknown property {check.get('property')!r}")
        want = set(CHECKS[check["check"]]) | {"check", "property"}
        if set(check) != want:
            errors.append(f"{where}: keys must be exactly {sorted(want)}")
        elif check["check"] == "property-in" and not (isinstance(check["values"], list) and check["values"]):
            errors.append(f"{where}: values must be a non-empty list")
    who = action_type.get("roles")
    if not isinstance(who, list) or not who or not all(isinstance(r, str) and r for r in who):
        errors.append(f"{aid}: roles must be a non-empty list of strings")
    else:
        known = set(roles) if isinstance(roles, (list, tuple, set)) else set()
        errors.extend(f"{aid}: unknown role {r!r}" for r in who if r not in known)
    if action_type.get("mode") not in MODES:
        errors.append(f"{aid}: mode must be one of {list(MODES)}, got {action_type.get('mode')!r}")
    return errors


def _refuse(code: str, detail: str) -> dict:
    return {"code": code, "detail": detail}


def _precondition_holds(check: dict, record: dict) -> bool:
    name = check["property"]
    present = name in record and record[name] is not None
    kind = check["check"]
    if kind == "property-set":
        return present
    if kind == "property-unset":
        return not present
    if kind == "property-equals":
        return present and record[name] == check["value"]
    return present and record[name] in check["values"]


def validate_action(action_type, kind, parameters, record, caller) -> dict:
    """Validate one action run; return a change set or refusals. No write.

    `kind` is the declaration of the kind the action edits ({id, properties,
    markings?}); `caller` is {"roles": [...], "clearance": level}.
    """
    kid = kind.get("id") if isinstance(kind, dict) else None
    if not isinstance(kind, dict) or not isinstance(action_type, dict) or action_type.get("kind") != kid:
        return {"ok": False, "refusals": [_refuse("malformed-declaration", "action type does not match the kind supplied")]}
    # Roles are checked by the gate against the ontology; here the role list is
    # not available, so only the shape of everything else is judged.
    errors = declaration_errors(action_type, {kid: kind}, action_type.get("roles") if isinstance(action_type.get("roles"), list) else [])
    if errors:
        return {"ok": False, "refusals": [_refuse("malformed-declaration", e) for e in errors]}
    if not isinstance(caller, dict) or not isinstance(caller.get("roles"), list):
        return {"ok": False, "refusals": [_refuse("malformed-caller", "caller needs a roles list and a clearance")]}
    if not isinstance(record, dict) or not isinstance(parameters, dict):
        return {"ok": False, "refusals": [_refuse("malformed-input", "record and parameters must be objects")]}
    if not set(caller["roles"]) & set(action_type["roles"]):
        return {"ok": False, "refusals": [_refuse("role-not-allowed", f"caller holds none of {action_type['roles']}")]}

    refusals: list[dict] = []
    reader = _rank(caller.get("clearance")) if caller.get("clearance") in MARKINGS else 0
    declared = {p["name"]: p for p in action_type.get("parameters", [])}
    for name in parameters:
        if name not in declared:
            refusals.append(_refuse("unknown-parameter", name))
    for name, p in declared.items():
        if name not in parameters:
            if p.get("required", True):
                refusals.append(_refuse("missing-parameter", name))
        elif not value_matches(p["type"], parameters[name], p.get("values")):
            refusals.append(_refuse("invalid-parameter", f"{name} is not a valid {p['type']}"))
    props = _props(kind)
    for check in action_type.get("preconditions", []):
        if property_marking_rank(kind, check["property"]) > reader:
            refusals.append(_refuse("marking-above-clearance", f"precondition reads {check['property']}"))
        elif not _precondition_holds(check, record):
            refusals.append(_refuse("precondition-failed", f"{check['check']} {check['property']}"))
    changes = []
    for edit in action_type["edits"]:
        name = edit["property"]
        if property_marking_rank(kind, name) > reader:
            refusals.append(_refuse("marking-above-clearance", f"edit of {name}"))
        elif edit["parameter"] in parameters:
            changes.append({"property": name, "type": props[name]["type"], "from": record.get(name), "to": parameters[edit["parameter"]]})
    if refusals:
        return {"ok": False, "refusals": refusals}
    return {"ok": True, "mode": action_type["mode"], "changes": changes}
