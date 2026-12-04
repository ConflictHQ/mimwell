#!/usr/bin/env python3
"""Late-bound callbacks the store calls but does not own (#584).

The store's write path needs behaviour that lives in the intake domain
(transfer, delivery, processed-record protection). The store may not import
intake, so intake registers those callables here under stable names and the
store looks them up with `hook(name)`. Importing `mimwell.intake.store_binding` (intake
domain) performs the registration.

Entry points reach the store from every domain (including store and compile
CLIs that may not import intake), so an unbound lookup binds the default
binder once before failing closed. That lazy import is the one remaining
store-to-intake edge (`mimwell/store/hooks.py -> mimwell/intake/store_binding.py`); it is a
plain import so `check-module-boundaries.py` sees it, and it is baselined (#584).
"""
from __future__ import annotations

from typing import Any, Callable

from sql_dialect import StoreError

_HOOKS: dict[str, Any] = {}


def register(name: str, value: Any) -> None:
    """Bind a name. Re-binding the same object is a no-op; a different one is refused."""
    if name in _HOOKS and _HOOKS[name] is not value:
        raise StoreError(f"store hook {name!r} is already bound to another callable")
    _HOOKS[name] = value


def hook(name: str) -> Any:
    """Return the bound callable (or constant); bind the default binder once, then fail closed."""
    if name not in _HOOKS:
        try:
            from mimwell.intake import store_binding
        except ImportError:
            pass
        else:
            store_binding.bind()
    try:
        return _HOOKS[name]
    except KeyError:
        raise StoreError(f"store hook {name!r} is not bound; import mimwell.intake.store_binding") from None


def bound() -> list[str]:
    return sorted(_HOOKS)


def clear(names: list[str] | None = None) -> None:
    """Unbind the given names (all when omitted). For tests."""
    for name in list(_HOOKS) if names is None else names:
        _HOOKS.pop(name, None)


Hook = Callable[..., Any]
