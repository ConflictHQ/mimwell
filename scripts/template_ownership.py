"""Shared ownership matching for template updates and release completeness checks."""

import fnmatch
import json
from pathlib import Path


def matches(path: str, patterns: list[str]) -> bool:
    """Directory suffixes match a subtree; other patterns use full-path fnmatch.

    Keep the updater's established semantics: fnmatch '*' can span '/'.
    """
    for pattern in patterns:
        if pattern.endswith("/"):
            if path == pattern[:-1] or path.startswith(pattern):
                return True
        elif fnmatch.fnmatch(path, pattern):
            return True
    return False


def classify(path: str, manifest: dict) -> str:
    """Ignore first, then engagement overrides, then template; otherwise untracked."""
    for owner in ("ignore", "engagement", "template"):
        if matches(path, manifest.get(owner, {}).get("paths", [])):
            return owner
    return "untracked"


CLAIMS = "template-ownership.local.json"


def load_claims(root, manifest: dict) -> dict:
    """Instance claims on template-owned files: {path: reason}.

    template-ownership.local.json (engagement-owned) lets an instance keep its
    own version of an engine file deliberately, with a written reason, instead of
    carrying a permanent conflict. A claim names one exact template-owned file;
    the updater then treats it as engagement content and reports upstream changes
    to it for review without overwriting it.
    """
    path = Path(root) / CLAIMS
    if not path.exists():
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    claims = data.get("claims") if isinstance(data, dict) else None
    if not isinstance(data, dict) or data.get("version") != 1 or not isinstance(claims, list):
        raise ValueError(f"{CLAIMS}: expected version 1 with a claims list")
    out = {}
    for claim in claims:
        if not isinstance(claim, dict) or not {"path", "reason"} <= set(claim) <= {"path", "reason", "declined"} \
                or claim.get("declined", True) is not True:
            raise ValueError(f"{CLAIMS}: each claim has path and reason, and optionally declined: true")
        rel, reason = claim["path"], claim["reason"]
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError(f"{CLAIMS}: {rel!r} needs a reason")
        if not isinstance(rel, str) or not rel or rel.endswith("/") or any(c in rel for c in "*?["):
            raise ValueError(f"{CLAIMS}: claims name exact files, not patterns: {rel!r}")
        if classify(rel, manifest) != "template":
            raise ValueError(f"{CLAIMS}: only template-owned files can be claimed: {rel!r}")
        if rel in out:
            raise ValueError(f"{CLAIMS}: duplicate claim: {rel!r}")
        out[rel] = reason.strip()
    return out


def load_declined(root, manifest: dict) -> set:
    """Claimed engine files the instance deliberately does not carry
    (`"declined": true`), such as a scheduled workflow it replaces with its own.
    The updater never adds them; the gate checks they stay absent."""
    load_claims(root, manifest)  # validates the whole file
    path = Path(root) / CLAIMS
    if not path.exists():
        return set()
    data = json.loads(path.read_text(encoding="utf-8"))
    return {claim["path"] for claim in data["claims"] if claim.get("declined")}


# The updater and its gate: an instance that declined these could not update.
UPDATER_FILES = ("template-ownership.json", "scripts/template-update.py",
                 "scripts/template_ownership.py", "scripts/check-template-ownership.py")


def load_declined_paths(root) -> list:
    """Engine path patterns the instance does not carry (`declinedPaths`), as
    [(pattern, reason, except)]. A pattern declines every engine file it
    matches, such as the engine's own receipts or test suite, apart from the
    files its optional `except` patterns name; the instance's own files under
    the same directories are unaffected. Same pattern syntax as the manifest."""
    path = Path(root) / CLAIMS
    if not path.exists():
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    entries = data.get("declinedPaths", []) if isinstance(data, dict) else None
    if not isinstance(entries, list):
        raise ValueError(f"{CLAIMS}: declinedPaths must be a list")
    out = []
    for entry in entries:
        if not isinstance(entry, dict) or not {"pattern", "reason"} <= set(entry) <= {"pattern", "reason", "except"}:
            raise ValueError(f"{CLAIMS}: each declinedPaths entry has pattern and reason, and optionally except")
        pattern, reason, kept = entry["pattern"], entry["reason"], entry.get("except", [])
        if not isinstance(kept, list) or any(not isinstance(k, str) or not k.strip() for k in kept) \
                or len(kept) != len(set(kept)):
            raise ValueError(f"{CLAIMS}: except of {pattern!r} must be a list of distinct patterns")
        if not isinstance(pattern, str) or not pattern.strip() or pattern.startswith("/") or "\\" in pattern \
                or any(p in (".", "..") for p in pattern.split("/")):
            raise ValueError(f"{CLAIMS}: declined pattern must be relative to the brain root: {pattern!r}")
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError(f"{CLAIMS}: declined pattern {pattern!r} needs a reason")
        if any(p == pattern for p, _, _ in out):
            raise ValueError(f"{CLAIMS}: duplicate declined pattern: {pattern!r}")
        needed = [f for f in UPDATER_FILES if matches(f, [pattern]) and not matches(f, kept)]
        if needed:
            raise ValueError(f"{CLAIMS}: declined pattern {pattern!r} covers {needed[0]}, which updates need")
        out.append((pattern, reason.strip(), tuple(kept)))
    return out


ENGINE_ONLY_REASON = "engine-only: the engine's own receipts and the tests that run them"


def engine_only_paths(manifest: dict) -> list:
    """The manifest's `engineOnly` patterns, as declined entries: engine
    development material that no instance carries. init.py never copies it,
    and template-update removes an unmodified copy from every instance."""
    section = manifest.get("engineOnly")
    if section is None:
        return []
    patterns = section.get("paths") if isinstance(section, dict) else None
    if not isinstance(patterns, list) or any(not isinstance(p, str) or not p.strip() for p in patterns) \
            or len(patterns) != len(set(patterns)):
        raise ValueError("template-ownership.json: engineOnly.paths must be a list of distinct patterns")
    needed = [f for f in UPDATER_FILES if matches(f, patterns)]
    if needed:
        raise ValueError(f"template-ownership.json: engineOnly covers {needed[0]}, which updates need")
    return [(pattern, ENGINE_ONLY_REASON, ()) for pattern in patterns]


def declined_pattern(path: str, declined_paths) -> tuple | None:
    """The (pattern, reason) that declines `path`, or None."""
    for pattern, reason, kept in declined_paths:
        if matches(path, [pattern]) and not matches(path, kept):
            return pattern, reason
    return None


def load_local_paths(root) -> list:
    """Instance-owned path patterns from template-ownership.local.json `paths`.

    An instance's own files that the engine manifest does not classify (its
    artifacts, tracker exports, submodule gitlinks). Same pattern syntax as the
    manifest. A local path may not take an engine-owned file; that needs a claim.
    """
    path = Path(root) / CLAIMS
    if not path.exists():
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    paths = data.get("paths", []) if isinstance(data, dict) else None
    if not isinstance(paths, list) or any(not isinstance(p, str) or not p.strip() for p in paths):
        raise ValueError(f"{CLAIMS}: paths must be a list of nonempty patterns")
    if len(paths) != len(set(paths)):
        raise ValueError(f"{CLAIMS}: duplicate path pattern")
    for pattern in paths:
        if pattern.startswith("/") or "\\" in pattern or any(p in (".", "..") for p in pattern.split("/")):
            raise ValueError(f"{CLAIMS}: path must be relative to the brain root: {pattern!r}")
    return list(paths)


def local_path_conflict(path: str, manifest: dict) -> bool:
    """True when an instance path pattern would take an engine-owned file
    without a claim: the one way a broad local pattern could silently move an
    engine file to the instance."""
    return (path not in manifest.get("claims", {})
            and matches(path, manifest.get("local_paths", []))
            and matches(path, manifest.get("template", {}).get("paths", []))
            and not matches(path, manifest.get("ignore", {}).get("paths", [])))


def with_claims(manifest: dict, claims: dict, local_paths=()) -> dict:
    """The manifest with claimed files and instance paths owned by the instance."""
    merged = dict(manifest)
    engagement = dict(manifest.get("engagement", {}))
    engagement["paths"] = list(engagement.get("paths", [])) + sorted(claims) + list(local_paths)
    merged["engagement"] = engagement
    merged["claims"] = dict(claims)
    merged["local_paths"] = list(local_paths)
    return merged
