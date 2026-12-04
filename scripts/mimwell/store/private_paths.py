"""Private operator-owned state paths under an operations root's ``_internal`` tree.

Moved out of knowledge_operations (#584) so the store can use it without importing
the operations host; knowledge_operations re-exports it unchanged. Lives in the
mimwell package; scripts/private_paths.py is a shim.
"""

from pathlib import Path
import os
import stat

from knowledge_policy import local_path
from knowledge_store import StoreError


def private_path(root, relative, *, allow_missing=False):
    path = local_path(relative)
    if path.parts[0] != "_internal":
        raise StoreError("Operations host state must be private")
    for index in range(1, len(path.parts) + 1):
        current = root / Path(*path.parts[:index])
        try:
            info = current.lstat()
        except FileNotFoundError:
            if allow_missing and index == len(path.parts):
                continue
            raise
        required = stat.S_ISREG if index == len(path.parts) else stat.S_ISDIR
        if not required(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise StoreError("Operations state requires private operator-owned paths")
    return root / path
