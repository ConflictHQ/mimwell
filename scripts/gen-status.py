#!/usr/bin/env python3
"""Compile app/status.json, the public status document the Cloudflare Worker serves (#605).

The Worker cannot run Python, so it cannot compute the status document at request
time. This script builds the same document the portal container serves at
/.well-known/mimwell.json for a well with no operator declaration: the status
fields from public_status.document plus the `relationships` block from
status_relationships.relationships, with the same allowlist. `mcp` is null: the
Worker has no /mcp route, so it does not claim one. The Worker serves the file at
that route and adds nothing to it.

Inputs: client.config.json, brain-schema.json (declared kinds) and
engine-release.json (engine version). Deterministic for a given release and
config; it reads no clock and no git state.

Stdlib only. Run from anywhere:  python3 scripts/gen-status.py [--root DIR]
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import public_status
import status_relationships

ROOT = Path(__file__).resolve().parents[1]


def _json(root, name):
    try:
        return json.loads((root / name).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def document(root, host_config=None):
    """The status document for the well rooted at `root`. `host_config` is an optional
    federation host configuration file; only its sources' participant and authority are read."""
    root = Path(root)
    config = _json(root, "client.config.json")
    schema = _json(root, "brain-schema.json")
    release = _json(root, "engine-release.json")
    version = str(release.get("version") or "0") if isinstance(release, dict) else "0"
    kinds = schema.get("kinds") if isinstance(schema, dict) else None
    declared = [k.get("id") for k in kinds or [] if isinstance(k, dict)]
    body = public_status.document(version)
    body["mcp"] = None  # the Worker serves no /mcp route, so it must not advertise one
    body["relationships"] = status_relationships.relationships(config if isinstance(config, dict) else {}, declared,
                                                          _json(Path(host_config).parent, Path(host_config).name) if host_config else None)
    return body


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", type=Path, default=ROOT, help="well root (default: this checkout)")
    parser.add_argument("--host-config", type=Path, help="federation host configuration; adds registered read sources (participant and authority only)")
    args = parser.parse_args(argv)
    out = args.root / "app" / "status.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(document(args.root, args.host_config), separators=(",", ":")) + "\n", encoding="utf-8")
    print(f"wrote {out}")


if __name__ == "__main__":
    main()
