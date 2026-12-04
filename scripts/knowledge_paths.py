"""Which files under knowledge.sources are deliberately left out of the corpus.

`skipNames` drops a file by name anywhere; `exclude` drops repo-relative paths by
pattern (`dir/` is a subtree, anything else is a full-path glob). Every source
walker applies this one rule, so search, the brain, the docs manifest, the asset
index and the coverage gates agree on what the corpus is.
"""
import fnmatch
from pathlib import Path
import re


def contained_knowledge_path(root: Path, relative: str) -> Path:
    """Resolve a configured corpus path without following symbolic links."""
    if '\\' in relative or '\x00' in relative or re.match(r'^[A-Za-z]:', relative):
        raise ValueError('source adapters: expected a relative POSIX path')
    path = Path(relative)
    if path.is_absolute() or '..' in path.parts:
        raise ValueError('source adapters: source must be inside the brain')
    selected = root
    for part in path.parts:
        selected /= part
        if selected.is_symlink():
            raise ValueError('source adapters: symlink sources are unsupported')
    return selected


def knowledge_excluded(rel: str, knowledge: dict) -> bool:
    name = rel.rsplit("/", 1)[-1].lower()
    if name in {str(n).lower() for n in knowledge.get("skipNames") or []}:
        return True
    for pattern in knowledge.get("exclude") or []:
        if pattern.endswith("/"):
            if rel == pattern[:-1] or rel.startswith(pattern):
                return True
        elif fnmatch.fnmatchcase(rel, pattern):
            return True
    return False
