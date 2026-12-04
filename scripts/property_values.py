#!/usr/bin/env python3
"""Typed property value validation (#588).

A kind declares typed properties (schemas/kind-properties.schema.json). This
module checks the VALUES a record carries against those declarations, so a
write or an ingest cannot store a string where the kind says number, or a value
outside an enum. It reads no files, clock or network.

Rules, per declared property that the record carries:
  - string: a string.
  - number: an int or float that is not a bool and is finite.
  - boolean: a bool.
  - date: an ISO 8601 date (YYYY-MM-DD) or datetime string.
  - enum: one of the declared `values`.
  - reference: a non-empty string (a record id).
  - money: a number (profiles keep the currency in a field of its own), or an
    object with exactly `amount` (a number) and `currency` (three upper-case letters).
Any of these may also be a list of values of the declared type: profiles declare
list-valued properties (the organizations a contact belongs to) with the element type.
A property the record does not carry, or carries as null, is unset and passes.
A property the kind does not declare is not checked. A declaration this module
cannot read (unknown type, an enum without values) refuses the value: it fails
closed.

Errors are stable and never echo the value, which may be marked:
  property-value-invalid: <record> <property>: <reason>
"""
from __future__ import annotations

import math
import re
from datetime import date, datetime

CODE = "property-value-invalid"
# Kept in step with markings.PROPERTY_TYPES (tests/test_property_values.py); not imported, so a component
# that ships ontology.py need not also ship markings.py.
TYPES = ("string", "number", "boolean", "date", "enum", "reference", "money")
_CURRENCY = re.compile(r"[A-Z]{3}")


class PropertyValueError(ValueError):
    """A record carries a value its kind's declaration does not allow."""


def _number(value) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def _date(value) -> bool:
    if not isinstance(value, str):
        return False
    try:
        if len(value) == 10:
            date.fromisoformat(value)
        else:
            datetime.fromisoformat(value.replace("Z", "+00:00") if value.endswith("Z") else value)
    except ValueError:
        return False
    return True


def _reason(prop: dict, value) -> str | None:
    """Why `value` is not a `prop` (or a list of them), or None when it is."""
    if isinstance(value, list):
        return next((r for r in (_reason(prop, item) for item in value) if r), None)
    ptype = prop.get("type")
    if ptype not in TYPES:
        return "the declared type is unknown"
    if ptype == "string":
        ok = isinstance(value, str)
    elif ptype == "number":
        ok = _number(value)
    elif ptype == "boolean":
        ok = isinstance(value, bool)
    elif ptype == "date":
        ok = _date(value)
    elif ptype == "enum":
        values = prop.get("values")
        if not (isinstance(values, list) and values):
            return "the declared enum has no values"
        ok = isinstance(value, str) and value in values
    elif ptype == "reference":
        ok = isinstance(value, str) and bool(value)
    else:  # money
        ok = _number(value) or (isinstance(value, dict) and set(value) == {"amount", "currency"}
              and _number(value["amount"])
              and isinstance(value["currency"], str) and bool(_CURRENCY.fullmatch(value["currency"])))
    return None if ok else f"expected {ptype}"


def value_errors(kind, values, record: str = "?") -> list[str]:
    """Every value in `values` that breaks `kind`'s declared properties."""
    if not isinstance(kind, dict) or "properties" not in kind:
        return []
    props = kind["properties"]
    if not isinstance(props, list):
        return [f"{CODE}: {record} (kind): properties declaration is not a list"]
    if not isinstance(values, dict):
        return [f"{CODE}: {record} (record): values are not an object"]
    errors = []
    for prop in props:
        if not isinstance(prop, dict) or not isinstance(prop.get("name"), str):
            errors.append(f"{CODE}: {record} (kind): a property declaration is malformed")
            continue
        name = prop["name"]
        if values.get(name) is None:
            continue
        reason = _reason(prop, values[name])
        if reason:
            errors.append(f"{CODE}: {record} {name}: {reason}")
    return errors


def check_values(kind, values, record: str = "?") -> None:
    """Raise PropertyValueError naming the record and every offending property."""
    errors = value_errors(kind, values, record)
    if errors:
        raise PropertyValueError("; ".join(errors))
