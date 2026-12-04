#!/usr/bin/env python3
"""Registers the intake behaviour the store calls (#584).

Importing this module binds every name in BINDINGS into `store_hooks`, so
`knowledge_store` can use `store_hooks.hook("intake_delivery.project")` instead
of importing intake_delivery itself. Entry points that open a store import this
module once; the store fails closed when a hook is not bound.
"""
from __future__ import annotations

import importlib

from mimwell.store import hooks as store_hooks

# module -> attributes the store uses today (the lazy imports in knowledge_store.py)
BINDINGS: dict[str, tuple[str, ...]] = {
    "intake_contract": ("validate_history", "history_change"),
    "intake_delivery": ("check", "metadata_change", "project"),
    "intake_processed": ("PROFILE", "adopt", "authorize", "current_protection", "source_dependencies"),
    "intake_text_write": ("current_judgment",),
    "intake_transfer": ("RELEASE", "authority_binding", "current_release_protection",
                        "release_change", "release_options", "release_project", "validate_release"),
    "intake_transfer_store": ("origin_check", "prepare", "propose", "transfer_change",
                              "validate_event", "verify_current_witness", "witness"),
}


def bind() -> None:
    for module, names in BINDINGS.items():
        mod = importlib.import_module(module)
        for name in names:
            store_hooks.register(f"{module}.{name}", getattr(mod, name))


bind()
