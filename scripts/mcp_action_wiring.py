#!/usr/bin/env python3
"""Environment wiring for run_action in the standard container host (#589).

mcp_objects.ActionRoute is what lets the MCP server offer run_action. A host that
builds the application from the environment (brain_mcp.create_application) calls
`route_from_environment` here, so a deployed well can turn the tool on without
writing a host of its own. It is off unless BRAIN_MCP_ENABLE_ACTIONS is true.

  BRAIN_MCP_ENABLE_ACTIONS  true to offer run_action (needs BRAIN_MCP_ENABLE_PROPOSALS)
  BRAIN_MCP_ACTION_ROLES    private roles file under the operations root
                            (default _internal/action-roles.json)
  BRAIN_MCP_ACTION_AUDIT    private receipt log under the operations root, appended as
                            JSON lines (default _internal/action-receipts.jsonl)

Who may run an action is still the operations host's grant model: a caller must map to
a native principal holding record.get and proposal.propose there (brain_mcp checks this
on every request). The roles file only says which ontology roles that principal holds:

  {"format": "mcp-action-roles/v1",
   "principals": {"<native principal>": {"roles": ["lead"]}}}

Committing directly is the host's own `proposal.commit` grant for that principal, checked on
every run; without it an action that commits is refused by the store gate. The roles file has
no commit setting, so it can neither grant nor widen that authority.

The store is the adopted authority (client.config.json brain.authority), opened for
each run and closed after it. Nothing is read from the published tree.
"""
from __future__ import annotations

import json
from pathlib import Path

from knowledge_operations import StoreError, private_path, private_store_path
from mcp_objects import ActionRoute

DEFAULT_ROLES = "_internal/action-roles.json"
DEFAULT_AUDIT = "_internal/action-receipts.jsonl"
ROLES_FORMAT = "mcp-action-roles/v1"
MAX_ROLES_BYTES = 1024 * 1024


def _flag(environ, name):
    value = environ.get(name, "").strip().lower()
    if value not in ("", "0", "false", "1", "true"):
        raise ValueError(f"{name} must be true or false")
    return value in ("1", "true")


def load_roles(root, relative):
    """The roles of each principal from the private roles file; a malformed file is a startup error."""
    try:
        with private_path(Path(root), relative).open("rb") as stream:
            raw = stream.read(MAX_ROLES_BYTES + 1)
        declared = json.loads(raw) if len(raw) <= MAX_ROLES_BYTES else None
    except (OSError, ValueError, StoreError) as exc:
        raise ValueError("BRAIN_MCP_ACTION_ROLES must name a private, readable roles file") from exc
    principals = declared.get("principals") if isinstance(declared, dict) else None
    if (declared is None or declared.get("format") != ROLES_FORMAT or set(declared) != {"format", "principals"}
            or not isinstance(principals, dict) or not principals):
        raise ValueError(f"The action roles file must be {ROLES_FORMAT} with a non-empty principals object")
    roles = {}
    for actor, entry in principals.items():
        held = entry.get("roles") if isinstance(entry, dict) else None
        if (not isinstance(actor, str) or not actor.strip() or not isinstance(entry, dict) or set(entry) != {"roles"}
                or not isinstance(held, list) or not held or not all(isinstance(r, str) and r for r in held)):
            raise ValueError("Each action principal needs exactly a non-empty roles list")
        roles[actor] = held
    return roles


def _open_store(config, operations_root):
    """The adopted authority, opened writable (the caller closes it)."""
    from knowledge_store import FileReference, authority_class, resolve_store_dsn

    authority = (config.get("brain") or {}).get("authority")
    dsn = resolve_store_dsn(config, authority["store"])
    adapter = authority_class(dsn)
    if adapter is FileReference:
        raise StoreError("Actions need a database authority, not a file reference")
    database = private_store_path(operations_root, dsn) if adapter.dialect_class.driver == "sqlite" else dsn
    store = adapter(database, expected_binding=authority["binding"], readonly=False)
    if store.contract.authority != authority["store"]:
        store.close()
        raise StoreError("The configured native authority differs from the selected store")
    return store


def route_from_environment(config, native_authority, proposals_enabled, operations_root, environ):
    """The ActionRoute the environment asks for, or None when actions are not enabled."""
    if not _flag(environ, "BRAIN_MCP_ENABLE_ACTIONS"):
        return None
    if not proposals_enabled or not isinstance(native_authority, dict):
        raise ValueError("BRAIN_MCP_ENABLE_ACTIONS requires BRAIN_MCP_ENABLE_PROPOSALS and an adopted authority")
    root = Path(operations_root)
    roles = load_roles(root, environ.get("BRAIN_MCP_ACTION_ROLES", "").strip() or DEFAULT_ROLES)
    audit_path = environ.get("BRAIN_MCP_ACTION_AUDIT", "").strip() or DEFAULT_AUDIT

    def audit(entry):
        # Checked on every write: private, operator-owned, no symlinks.
        from context_service import usage_log

        usage_log(private_path(root, audit_path, allow_missing=True))(entry)

    return ActionRoute(roles, audit, lambda actor: _open_store(config, root))
