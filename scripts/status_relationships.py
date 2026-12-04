"""Public per-well relationships block for the status document (#605).

Projects a well's scope and federation posture from client.config.json into
public facts through an allowlist. Nothing is copied wholesale, so endpoints,
credentials, audiences, signatures, rule labels, record IDs and unrecognised
keys cannot reach the status document. Enrollments and published kinds follow the
engine's own rules (federation_enrollment.check, declared kinds minus withholds). Schema: schemas/status-relationships-v1.schema.json.
"""
from __future__ import annotations

import re

import federation_enrollment

RELATIONSHIPS_FORMAT = "mimwell-status-relationships/v1"
SCOPE_LEVELS = ("federation", "company", "domain", "project", "workspace", "person", "agent")
MAX_ITEMS = 64
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_AUTHORITY = re.compile(r"(?:authority:)?[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_ADDRESS = re.compile(r"(?:%s):[A-Za-z0-9][A-Za-z0-9._-]{0,63}" % "|".join(SCOPE_LEVELS))
_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|[+-][0-9]{2}:[0-9]{2})")


def _names(value, pattern=_NAME):
    """Keep only well-formed public names; anything else (paths, URLs) is dropped."""
    if not isinstance(value, list):
        return []
    return sorted({item for item in value if isinstance(item, str) and pattern.fullmatch(item)})[:MAX_ITEMS]


def _enrollments(raw):
    """One entry per parent that the engine accepts (signed, well-formed, exactly one).
    An entry that fails the check, or whose expiry is not a plain timestamp, is skipped."""
    entries = [e for e in (raw if isinstance(raw, list) else []) if isinstance(e, dict)]
    out = []
    for entry in entries:
        parent = entry.get("parent")
        if not isinstance(parent, str) or not _ADDRESS.fullmatch(parent):
            continue
        if sum(1 for e in entries if e.get("parent") == parent) != 1:
            continue
        try:
            federation_enrollment.check(entry)
        except federation_enrollment.EnrollmentError:
            continue
        expires = entry.get("expires")
        if expires is not None and not _TIME.fullmatch(expires):
            continue
        out.append({"parent": parent, "expires": expires, "withdrawn": entry["withdrawn"]})
    return out


def read_sources(host):
    """The registered read sources of a federation host configuration, as participant and
    authority only. Endpoints, credentials, roots, realms, handles, principals and every
    other key are never read; a source whose names are not plain names is skipped."""
    host = host if isinstance(host, dict) else {}
    seen = set()
    for key in ("sources", "remoteSources"):
        for source in host.get(key) if isinstance(host.get(key), list) else []:
            if not isinstance(source, dict):
                continue
            pair = (source.get("participant"), source.get("authority"))
            if (all(isinstance(v, str) for v in pair) and _NAME.fullmatch(pair[0])
                    and _AUTHORITY.fullmatch(pair[1])):
                seen.add(pair)
    return [{"participant": p, "authority": a} for p, a in sorted(seen)][:MAX_ITEMS]


def relationships(config, kinds=(), host=None):
    """`kinds` is the well's declared kind IDs (brain-schema.json); only those can be published.
    `host` is the federation host configuration, when the caller has one; it feeds `readSources` only."""
    config = config if isinstance(config, dict) else {}
    scope = config.get("scope") if isinstance(config.get("scope"), dict) else {}
    client = config.get("client") if isinstance(config.get("client"), dict) else {}
    federation = config.get("federation") if isinstance(config.get("federation"), dict) else {}
    level = scope.get("level") if scope.get("level") in SCOPE_LEVELS else "project"
    ident = scope.get("id") or client.get("slug")
    parent = scope.get("parent")
    withheld = set(federation.get("withholds") if isinstance(federation.get("withholds"), list) else [])
    published = [k for k in _names(federation.get("publishes")) if k in set(kinds) and k not in withheld]
    return {
        "format": RELATIONSHIPS_FORMAT,
        "scope": {"level": level,
                  "id": ident if isinstance(ident, str) and _NAME.fullmatch(ident) else None,
                  "parent": parent if isinstance(parent, str) and _ADDRESS.fullmatch(parent) else None,
                  "peers": _names(scope.get("peers"), _ADDRESS)},
        "publishes": published,
        "children": _names(federation.get("children")),
        "enrollments": sorted(_enrollments(federation.get("enrollments")), key=lambda e: e["parent"])[:MAX_ITEMS],
        "readSources": read_sources(host),
    }
