#!/usr/bin/env python3
"""Traceability symbols (#599): from a pull request's changed lines to code symbols.

`changed_lines` reads the unified diff GitHub reports per file (`patch`) and returns
the line numbers of the new file the pull request added or changed; a removal counts
as touching the line it was cut from. `symbols_touched` resolves those lines against
the code graph (profiles/code.json): a symbol is touched when its line span holds a
changed line. A file the graph has no module for, or one with no patch (binary or too
large for the API), resolves to nothing; nothing is invented.

`file_lines` collects the changed lines of every file of an export row (the `files`
list of the GitHub API shape the github overlay reads).

No file, clock or network access here, no argparse, no printing;
scripts/traceability-links.py and scripts/traceability-write-back.py use it.
"""
from __future__ import annotations

import re

_HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


def changed_lines(patch: str) -> list[int]:
    """Sorted line numbers of the new file that a unified diff adds or changes, or the line just before a cut."""
    lines: set[int] = set()
    line = 0
    in_hunk = False
    for text in (patch or "").splitlines():
        head = _HUNK.match(text)
        if head:
            line, in_hunk = int(head.group(1)), True
        elif not in_hunk or text.startswith("\\"):
            continue
        elif text.startswith("+"):
            lines.add(line)
            line += 1
        elif text.startswith("-"):
            lines.add(max(line - 1, 1))
        else:
            line += 1
    return sorted(lines)


def file_lines(files: list[dict]) -> dict[str, list[int]]:
    """{path: changed lines} for the export row files that carry a patch with changes."""
    out = {}
    for item in files or []:
        name = item.get("filename") if isinstance(item, dict) else None
        found = changed_lines(item.get("patch", "")) if name else []
        if found:
            out[name] = found
    return out


def symbol_index(code: dict, repo: str | None = None) -> tuple[dict[str, str], dict[str, list[tuple[int, int, str]]]]:
    """(module id by path for the paths held by exactly one module, spans by module id), built once.

    `repo` picks the repository when several hold a path; an ambiguous path is left out.
    """
    by_path: dict[str, list[str]] = {}
    for mod in code.get("modules", []):
        if repo is None or mod["repository"] == repo:
            by_path.setdefault(mod["path"], []).append(mod["id"])
    spans: dict[str, list[tuple[int, int, str]]] = {}
    for sym in code.get("symbols", []):
        spans.setdefault(sym["module"], []).append((sym["line_start"], sym["line_end"], sym["id"]))
    return {path: hits[0] for path, hits in by_path.items() if len(hits) == 1}, spans


def symbols_touched(lines: dict[str, list[int]], code: dict, repo: str | None = None, index=None) -> list[str]:
    """Sorted ids of the code symbols whose span holds a changed line.

    A path resolves to the one module with that path (`repo` picks the repository
    when several hold it); an ambiguous path resolves to nothing, as in
    scripts/traceability.py. Pass `index` (from `symbol_index`) when resolving many
    pull requests against one graph: the work is then the changed files' symbols only.
    """
    modules, spans = index if index is not None else symbol_index(code, repo)
    found: set[str] = set()
    for path, changed in lines.items():
        for start, end, sid in spans.get(modules.get(path), ()):
            if any(start <= n <= end for n in changed):
                found.add(sid)
    return sorted(found)
