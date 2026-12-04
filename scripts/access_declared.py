"""A well must declare who may read it (#637).

A well with no `access` block, or a null one, is CLOSED to every reader in both
gates (access.js and scripts/access_gate.py). This module says whether a
client.config.json declares one, and what to tell the person when it does not.
scripts/check-access-declared.py, scripts/init.py and scripts/template-update.py
share it, so the message is the same everywhere.

A block counts as declared only when it says something on purpose: exactly
`{"open": true}`, or a valid block that names owners, restricted paths or
restricted tools. An empty or comment-only block (which the gates read as open)
and a block the gates cannot parse (which locks every reader out) are both
refused here, so neither reaches production by accident.
"""
from __future__ import annotations

import access_gate

OPEN_BLOCK = '"access": {"open": true}'
OWNERS_BLOCK = '"access": {"owners": ["you@example.com"], "restricted": ["**"]}'



def problems(config) -> list[str]:
    """Why this config's access block does not count as declared ([] when it does)."""
    raw = config.get("access") if isinstance(config, dict) else None
    if not isinstance(raw, dict):
        return ["no access block"]
    parsed = access_gate._parse(raw)
    if parsed["problems"]:
        return [f"the access block locks every reader out: {p}" for p in parsed["problems"]]
    if raw.get("open") is True:
        return []
    if parsed["owners"] or parsed["rules"] or parsed["tools"]:
        return []
    return ['the access block restricts nothing, which reads as open; write {"open": true} if that is meant']


def declared(config) -> bool:
    return not problems(config)


def refusal(config_name: str = "client.config.json", config=None) -> str:
    why = "; ".join(problems(config)) if config is not None else "no access block"
    return (
        f"{config_name} does not declare who may read this well ({why}). "
        "A well with no access block is closed to every reader.\n"
        "Declare one of:\n"
        f"  open:    {OPEN_BLOCK}\n"
        f"  owners:  {OWNERS_BLOCK}\n"
        "(the second lets only the named owners read anything; add owners and narrow `restricted` as needed).\n"
        "See docs/primitives/access-closed-by-default.md."
    )
