"""Read and emit JSON decimals without losing precision in native compilation."""
from decimal import Decimal
import json
import math
import re

_NUMBER = re.compile(r'-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?')
_STRING = re.compile(r'"(?:[^"\\]|\\.)*"')


class SourceDecimal(float):
    """A numeric value compatible with existing callers, with its original JSON literal."""

    def __new__(cls, literal):
        if not _NUMBER.fullmatch(literal):
            raise ValueError("Invalid JSON number")
        value = super().__new__(cls, literal)
        if not math.isfinite(value):
            raise ValueError("Nonfinite JSON number")
        value.literal = literal
        return value

    def __reduce__(self):
        return SourceDecimal, (self.literal,)


def loads(raw, **options):
    return json.loads(raw, parse_float=SourceDecimal, **options)


def decimal_value(value):
    if isinstance(value, SourceDecimal):
        return Decimal(value.literal)
    return Decimal(str(value)) if isinstance(value, float) else Decimal(value)


def for_validation(value):
    """Give JSON Schema exact numeric values, including numbers nested in const and enum."""
    if isinstance(value, float):
        return decimal_value(value)
    if isinstance(value, dict):
        return {key: for_validation(item) for key, item in value.items()}
    if isinstance(value, list):
        return [for_validation(item) for item in value]
    return value


def dumps(value, *, preserve_literals=False, **options):
    """Preserve significant decimal digits while keeping the requested JSON formatting."""
    tokens = []
    def collect(item):
        if isinstance(item, SourceDecimal):
            rendered = repr(float(item))
            if (item.literal != rendered if preserve_literals
                    else Decimal(item.literal) != Decimal(rendered)):
                tokens.append(item.literal)
        elif isinstance(item, dict):
            for child in item.values():
                collect(child)
        elif isinstance(item, (list, tuple)):
            for child in item:
                collect(child)

    collect(value)
    if not tokens:
        return json.dumps(value, **options)

    strings = set()

    def collect_strings(item):
        if isinstance(item, str):
            strings.add(item)
        elif isinstance(item, dict):
            strings.update(key for key in item if isinstance(key, str))
            for child in item.values():
                collect_strings(child)
        elif isinstance(item, (list, tuple)):
            for child in item:
                collect_strings(child)

    collect_strings(value)
    markers = {}
    index = 0
    for literal in dict.fromkeys(tokens):
        marker = f"\x00mimwell-json-decimal:{index}"
        while marker in strings:
            index += 1
            marker = f"\x00mimwell-json-decimal:{index}"
        markers[literal] = marker
        index += 1

    def substitute(item):
        if isinstance(item, SourceDecimal):
            return markers.get(item.literal, item)
        if isinstance(item, dict):
            return {key: substitute(child) for key, child in item.items()}
        if isinstance(item, (list, tuple)):
            return [substitute(child) for child in item]
        return item

    replacements = {json.dumps(marker): literal for literal, marker in markers.items()}
    return _STRING.sub(lambda match: replacements.get(match[0], match[0]), json.dumps(substitute(value), **options))
