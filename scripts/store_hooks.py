#!/usr/bin/env python3
"""Shim: store_hooks now lives in mimwell/store/hooks.py (#584).

Aliases the package module so `import store_hooks` and the package share one module
object (and so one set of state).
"""
import sys

from mimwell.store import hooks

sys.modules[__name__] = hooks
