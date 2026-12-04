"""An instance's reviewed local forks of files the template's catalog pins (#550).

`template-update.py --retain-local PATH=SHA256` keeps an instance's own version
of a template file. The catalog the instance then adopts still pins the
template's bytes for that path, so every pin check failed, and the only exit was
to rewrite pins and author reviews for components the instance never reviewed.

The record `app/.retained-forks.json` remembers each retained fork: the digest of
the instance's file and the digest of the template file it stands in for. A pin
on that path is satisfied when it holds the template digest and the file holds
the instance digest. Anything else is a failure, as before: a fork edited after
its review, or a template file that changed underneath it, must be reviewed again.
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

RECORD = "app/.retained-forks.json"
FORMAT = "retained-forks/v1"
DIGEST = re.compile(r"[0-9a-f]{64}")


class RetainedForkError(ValueError):
    """The record is malformed, or a retained fork no longer matches it."""


def load(root) -> dict[str, dict]:
    """{path: {sha256, upstreamSha256}}; empty when the instance retains nothing."""
    path = Path(root) / RECORD
    if not path.is_file():
        return {}
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except ValueError as exc:
        raise RetainedForkError(f"{RECORD} does not parse ({exc})") from None
    forks = document.get("forks") if isinstance(document, dict) else None
    if document.get("format") != FORMAT or not isinstance(forks, dict):
        raise RetainedForkError(f"{RECORD} is not a {FORMAT} record")
    for name, entry in forks.items():
        if (not isinstance(entry, dict) or set(entry) != {"sha256", "upstreamSha256"}
                or not all(isinstance(v, str) and DIGEST.fullmatch(v) for v in entry.values())):
            raise RetainedForkError(f"{RECORD}: {name} needs sha256 and upstreamSha256 digests")
    return forks


def satisfied(forks: dict, path: str, pinned: str, actual: str) -> bool:
    """Whether a pin of `pinned` on `path`, whose file hashes to `actual`, is a recorded retained fork.

    False when the path is not retained. Raises when it is retained and either side has moved.
    """
    entry = forks.get(path)
    if entry is None:
        return False
    if actual != entry["sha256"]:
        raise RetainedForkError(f"retained fork {path} changed since it was recorded; review it and retain it again")
    if pinned != entry["upstreamSha256"]:
        raise RetainedForkError(f"the template's {path} changed under a retained fork; review the fork against it "
                                "and retain it again")
    return True


def write(root, retained: dict[str, str], upstream: Path, dropped=()) -> None:
    """Record `retained` ({path: local digest}) against the template's bytes; forget `dropped` paths."""
    forks = dict(load(root))
    for path in dropped:
        forks.pop(path, None)
    for path, digest in retained.items():
        forks[path] = {"sha256": digest, "upstreamSha256": hashlib.sha256((Path(upstream) / path).read_bytes()).hexdigest()}
    target = Path(root) / RECORD
    if not forks:
        target.unlink(missing_ok=True)
        return
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps({"format": FORMAT, "forks": dict(sorted(forks.items()))}, indent=1) + "\n", encoding="utf-8")
