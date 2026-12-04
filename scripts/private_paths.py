#!/usr/bin/env python3
"""Shim: private_paths now lives in mimwell/store/private_paths.py (#584).

Aliases the package module so `import private_paths` and the package share one module
object (and so one set of state).
"""
import sys

from mimwell.store import private_paths

sys.modules[__name__] = private_paths
