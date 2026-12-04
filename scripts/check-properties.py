#!/usr/bin/env python3
"""Typed-property gate (#588, first slice): the properties and markings a kind
declares in brain-schema.json must be well formed.

A kind may carry an optional `properties` list; each entry is
{name, type, marking?} and an enum also carries `values`. Errors:
  - a property that is not an object, has no name, or repeats a name on a kind;
  - a type outside the closed set in markings.PROPERTY_TYPES;
  - an enum with no values;
  - a marking outside markings.MARKINGS;
  - a kind-level default `marking` outside markings.MARKINGS;
  - a kind-level `markings` map naming a property the kind does not declare (`title`,
    the node's own key, may be named without a declaration);
  - a `clock` that does not name a declared `date` property (#935);
  - an `outcome` whose `property` is not a declared `enum`, or whose `terminal`
    values are empty, repeated or not among that enum's values (#935), or whose
    `derivedFrom` is empty, repeated, names an undeclared property or names the
    outcome property itself.

Each kind's `properties` and `markings` are also validated against
schemas/kind-properties.schema.json (when jsonschema is installed), which
rejects stray keys such as a misspelled `marking`.

A schema that declares nothing passes.

Run from repo root:  python3 scripts/check-properties.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from markings import MARKINGS, PROPERTY_TYPES

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = ROOT / "brain-schema.json"
KIND_SCHEMA = ROOT / "schemas" / "kind-properties.schema.json"


def _shape_errors(kid: str, kind: dict) -> list[str]:
    try:
        import jsonschema  # type: ignore
    except ImportError:
        return []
    shape = json.loads(KIND_SCHEMA.read_text(encoding="utf-8"))
    subset = {k: kind[k] for k in ("properties", "marking", "markings", "clock", "outcome") if k in kind}
    validator = jsonschema.Draft202012Validator(shape)
    return [
        f"{kid}: {'.'.join(str(p) for p in e.absolute_path) or '(kind)'}: {e.message}"
        for e in validator.iter_errors(subset)
    ]


def _time_errors(kid: str, kind: dict, types: dict[str, dict]) -> list[str]:
    """A kind's clock and outcome must name properties it declares, of the right type."""
    errors: list[str] = []
    if "clock" in kind:
        clock = kind["clock"]
        if not isinstance(clock, str) or types.get(clock, {}).get("type") != "date":
            errors.append(f"{kid}: clock must name a declared date property, not {clock!r}")
    if "outcome" in kind:
        outcome = kind["outcome"]
        if not isinstance(outcome, dict):
            return [*errors, f"{kid}: outcome must be an object"]
        name, terminal = outcome.get("property"), outcome.get("terminal")
        prop = types.get(name, {}) if isinstance(name, str) else {}
        if prop.get("type") != "enum":
            errors.append(f"{kid}: outcome.property must name a declared enum property, not {name!r}")
        elif not (isinstance(terminal, list) and terminal and all(isinstance(v, str) for v in terminal)):
            errors.append(f"{kid}: outcome.terminal needs a non-empty list of string values")
        elif len(set(terminal)) != len(terminal):
            errors.append(f"{kid}: outcome.terminal repeats a value")
        else:
            values = prop.get("values") if isinstance(prop.get("values"), list) else []
            unknown = [v for v in terminal if v not in values]
            if unknown:
                errors.append(f"{kid}: outcome.terminal names values {name!r} does not declare: {unknown}")
        if "derivedFrom" in outcome:
            sources = outcome["derivedFrom"]
            if not (isinstance(sources, list) and sources and all(isinstance(v, str) for v in sources)):
                errors.append(f"{kid}: outcome.derivedFrom needs a non-empty list of property names")
            elif len(set(sources)) != len(sources):
                errors.append(f"{kid}: outcome.derivedFrom repeats a property")
            else:
                undeclared = [v for v in sources if v not in types]
                if undeclared:
                    errors.append(f"{kid}: outcome.derivedFrom names properties the kind does not declare: {undeclared}")
                if name in sources:
                    errors.append(f"{kid}: outcome.derivedFrom cannot name the outcome property itself")
    return errors


def check(schema: dict) -> list[str]:
    errors: list[str] = []
    for kind in schema.get("kinds", []):
        kid = kind.get("id", "?")
        errors.extend(_shape_errors(kid, kind))
        declared: set[str] = set()
        types: dict[str, dict] = {}
        props = kind.get("properties", [])
        if not isinstance(props, list):
            errors.append(f"{kid}: properties must be a list")
            props = []
        for i, prop in enumerate(props):
            where = f"{kid}.properties[{i}]"
            if not isinstance(prop, dict):
                errors.append(f"{where}: must be an object")
                continue
            name = prop.get("name")
            if not isinstance(name, str) or not name:
                errors.append(f"{where}: name must be a non-empty string")
                continue
            if name in declared:
                errors.append(f"{kid}: duplicate property {name!r}")
            declared.add(name)
            types[name] = prop
            ptype = prop.get("type")
            if ptype not in PROPERTY_TYPES:
                errors.append(f"{kid}.{name}: unknown type {ptype!r}")
            elif ptype == "enum":
                values = prop.get("values")
                if not (isinstance(values, list) and values
                        and all(isinstance(v, str) for v in values)):
                    errors.append(f"{kid}.{name}: enum needs a non-empty list of string values")
            if "marking" in prop and prop["marking"] not in MARKINGS:
                errors.append(f"{kid}.{name}: unknown marking {prop['marking']!r}")
        if "marking" in kind and kind["marking"] not in MARKINGS:
            errors.append(f"{kid}: unknown kind marking {kind['marking']!r}")
        errors.extend(_time_errors(kid, kind, types))
        extra = kind.get("markings", {})
        if not isinstance(extra, dict):
            errors.append(f"{kid}: markings must be an object")
            continue
        for name, marking in extra.items():
            if name not in declared and name != "title":
                errors.append(f"{kid}: marking on undeclared property {name!r}")
            if marking not in MARKINGS:
                errors.append(f"{kid}.{name}: unknown marking {marking!r}")
    return errors


def main() -> int:
    errors = check(json.loads(SCHEMA.read_text(encoding="utf-8")))
    for error in errors:
        print(f"ERROR {error}", file=sys.stderr)
    if errors:
        return 1
    print("typed properties and markings: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
