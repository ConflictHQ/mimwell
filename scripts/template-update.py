#!/usr/bin/env python3
"""Template upstream-sync lifecycle — `make template-update` (issue #26).

Treats the project-brain TEMPLATE as an upstream this engagement tracks, and
pulls non-content template changes (scripts, gates, skills, hooks, schemas,
config schema, Makefile, docs) into the engagement WHILE LEAVING ENGAGEMENT
CONTENT AND CONFIG INTACT. Fixes and features in the template propagate to
existing engagements instead of stranding old projects.

The model
---------
An engagement is a COPY of `template/` out of `ConflictHQ/project-brain`
(scripts/init.py copies the subtree, then strips example content). So an update
is a degit-style OVERLAY: fetch the latest `template/` subtree from the upstream
remote, strip its `template/` prefix, and reconcile it against the engagement —
file by file, decided by the ownership manifest.

Ownership (template-ownership.json — the single source of truth here)
---------------------------------------------------------------------
  TEMPLATE-OWNED  the generic engine (scripts/, schemas/, gates, hooks, skills,
                  Makefile, config schema, docs). `template-update` may APPLY the
                  upstream version. A LOCAL edit to one of these is a fork — it is
                  surfaced as a CONFLICT, never silently overwritten.
  ENGAGEMENT-OWNED this engagement's content + config VALUES (app/*.json,
                  client.config.json, knowledge/, memory/, specs/, analysis/, …).
                  NEVER clobbered. An upstream change here is reported as MANUAL
                  RECONCILIATION only.
  UNTRACKED       matched by neither list — surfaced in the diff, never auto-applied.

What it does NOT do (blast-radius split with #25)
-------------------------------------------------
This script touches NEITHER the brain nor any schema. When an incoming bump
changes the brain/KG format (manifest `migration.trigger_paths` move), it FLAGS
the change in the changelog and INVOKES #25's migration by SHELLING OUT to
`make migrate-brain` — migrations are never silent and never inlined here.

Conflict policy (acceptance criterion)
--------------------------------------
Conflicts are SURFACED, not silently resolved. A template-owned file that the
engagement has locally diverged from is reported and SKIPPED by default; the
operator reconciles it (or re-runs with --force to take upstream). The default
run is a DRY-RUN preview; nothing is written without --apply.

Fail closed without a baseline (#52)
------------------------------------
Divergence is judged against the recorded baseline in `app/.template-sync.json`.
With NO recorded hash for a file there is no merge-base, so the engagement's
copy CANNOT be shown to be untouched — and an engagement that forked the engine
before ever syncing would have its fork silently overwritten. Such files are
therefore reported as CONFLICT, never applied. `--bootstrap` records the
baseline WITHOUT writing any file: every template-owned file byte-identical to
upstream is recorded (making later upstream changes clean applies), while files
that differ are deliberately left unrecorded so they stay conflicts until
reconciled.

Owner-seam deprecation note (#206)
-----------------------------------
The dry-run preview also flags an engagement whose client.config.json still
sets the deprecated client.name/client.shortName/client.engagement fields
(brain.name/brain.shortName/brain.purpose/brain.owner are canonical;
client.slug/client.domain are deploy identity, never part of the seam).
Advisory only — it never blocks the sync.

Usage
-----
    python3 scripts/template-update.py            # dry-run: show the changelog
    python3 scripts/template-update.py --bootstrap # record a baseline, touch nothing
    python3 scripts/template-update.py --apply     # apply template-owned changes
    python3 scripts/template-update.py --apply --force   # also overwrite local forks
    python3 scripts/template-update.py --ref <branch|sha> # pin the upstream ref
    python3 scripts/template-update.py --path scripts/wiki_refresh.py # one exact file
    python3 scripts/template-update.py --json      # machine-readable changelog

Stdlib only (json / subprocess / argparse / pathlib / tempfile / fnmatch),
matching the neighboring scripts; reads config via `from config import settings`.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import access_declared
import retained_forks
from template_ownership import (ENGINE_ONLY_REASON, classify, declined_pattern, engine_only_paths, load_claims,
                                load_declined, load_declined_paths, load_local_paths, local_path_conflict,
                                with_claims)

# The config is validated at import (config.py raises SystemExit on a
# schema mismatch). This tool must survive that: a config/schema disagreement is
# exactly the kind of drift a template sync exists to reconcile, so it is
# reported as a finding and the sync falls back to manifest defaults instead of
# the whole command dying before it can even dry-run (#52).
try:
    from config import settings

    CONFIG_ERROR = ""
except SystemExit as exc:  # invalid client.config.json vs the shipped schema
    settings = None
    CONFIG_ERROR = str(exc)

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "template-ownership.json"
# Records the upstream the engagement last synced from: the ref + the content
# hash of every template-owned file as applied. The next sync uses it as the
# merge-base — a local file whose hash differs from its recorded baseline is a
# FORK (the engagement edited a template file since the last sync) and surfaces
# as a conflict rather than being silently overwritten. Engagement-derived;
# committed so the baseline travels with the repo.
SYNC_STAMP = ROOT / "app" / ".template-sync.json"


# ---------------------------------------------------------------------------
# Manifest
# ---------------------------------------------------------------------------
def load_manifest() -> dict:
    """Load template-ownership.json (the ownership contract). The manifest is
    template-owned itself, so it always ships; a missing one is a hard error."""
    if not MANIFEST.exists():
        sys.exit(f"ERROR: ownership manifest not found: {MANIFEST}")
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    try:
        merged = with_claims(manifest, load_claims(ROOT, manifest), load_local_paths(ROOT))
        merged["declined"] = sorted(load_declined(ROOT, manifest))
        merged["declined_paths"] = engine_only_paths(manifest) + load_declined_paths(ROOT)
        return merged
    except ValueError as exc:
        sys.exit(f"ERROR: {exc}")


def with_upstream_engine_only(manifest: dict, upstream_subtree: Path) -> dict:
    """Take the upstream manifest's engine-only paths as the declined patterns,
    so they apply in the same update that delivers them, not one update later.
    The instance's own copy of the list is the stale one: a file it still lists
    but the upstream now ships (a fixture a shipped test reads, #586) is
    delivered by this update, not the next."""
    upstream_manifest = upstream_subtree / "template-ownership.json"
    if upstream_manifest.is_file():
        try:
            upstream_paths = engine_only_paths(json.loads(upstream_manifest.read_text(encoding="utf-8")))
        except ValueError as exc:
            sys.exit(f"ERROR: upstream {exc}")
        instance_paths = [entry for entry in manifest["declined_paths"] if entry[1] != ENGINE_ONLY_REASON]
        manifest["declined_paths"] = list(dict.fromkeys(upstream_paths + instance_paths))
    return manifest


# ---------------------------------------------------------------------------
# Git plumbing
# ---------------------------------------------------------------------------
def _git(*args: str, cwd: Path | None = None, check: bool = True) -> str:
    """Run git, return stdout. cwd defaults to the engagement root."""
    proc = subprocess.run(
        ["git", *args],
        cwd=str(cwd or ROOT),
        capture_output=True,
        text=True,
    )
    if check and proc.returncode != 0:
        sys.exit(f"ERROR: git {' '.join(args)} failed:\n{proc.stderr.strip()}")
    return proc.stdout


def fetch_upstream(remote: str, ref: str, dest: Path) -> Path:
    """Fetch one branch, tag or full commit into an isolated detached checkout.

    A commit pin is not a branch name (`clone --branch <sha>` fails). Fetch the
    selected revision explicitly, peel annotated tags to a commit, and never
    fall back to the remote default if it is unavailable.
    """
    if not ref or ref.startswith("-") or any(char.isspace() for char in ref) or ":" in ref:
        sys.exit("ERROR: upstream ref must be one branch, tag or full commit")
    _git("init", "--quiet", str(dest))
    _git("remote", "add", "origin", remote, cwd=dest)
    _git("fetch", "--quiet", "--depth", "1", "--no-tags", "origin", ref, cwd=dest)
    commit = _git("rev-parse", "--verify", "FETCH_HEAD^{commit}", cwd=dest).strip()
    if re.fullmatch(r"[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", ref) and commit != ref.lower():
        sys.exit("ERROR: fetched upstream does not match the requested commit")
    _git("checkout", "--quiet", "--detach", commit, cwd=dest)
    return dest


# ---------------------------------------------------------------------------
# Overlay diff
# ---------------------------------------------------------------------------
def exact_path(value: str) -> str:
    """Accept a canonical relative file name, never a directory/glob selector."""
    if (not value or "\\" in value or any(ord(c) < 32 for c in value)
            or any(c in value for c in "*?[]")
            or any(part in ("", ".", "..", ".git") for part in value.split("/"))):
        raise argparse.ArgumentTypeError("--path requires an exact relative file path without dot segments or globs")
    return value


def validate_paths(paths: list[str], upstream: Path, manifest: dict) -> None:
    """Reject invalid selections before the overlay reads selected targets."""
    for rel in paths:
        for root in (upstream, ROOT):
            path = root / rel
            if any(p.is_symlink() for p in (path, *path.parents) if p != root and root in p.parents):
                sys.exit(f"ERROR: selected path traverses a symbolic link: {rel}")
        if not (upstream / rel).is_file() or classify(rel, manifest) == "ignore":
            sys.exit(f"ERROR: selected path is absent, not a file or ignored upstream: {rel}")
        if (ROOT / rel).exists() and not (ROOT / rel).is_file():
            sys.exit(f"ERROR: selected local path is not a regular file: {rel}")


def retained_fork(value: str) -> tuple[str, str]:
    """Bind an explicit reconciliation decision to the reviewed local bytes."""
    path, sep, digest = value.rpartition("=")
    if not sep or not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise argparse.ArgumentTypeError("--retain-local requires PATH=SHA256 (lowercase hex)")
    return exact_path(path), digest


def retain_local_forks(retained: dict[str, str], records: list[dict], upstream: Path,
                       manifest: dict) -> None:
    """Retain reviewed forks for this invocation; never advance their baselines."""
    validate_paths(list(retained), upstream, manifest)
    by_path = {r["path"]: r for r in records}
    for path, digest in retained.items():
        rec = by_path.get(path)
        if not rec or rec["owner"] != "template" or rec["action"] != "conflict":
            sys.exit(f"ERROR: retained path is not a selected template fork: {path}")
        if not (ROOT / path).is_file() or _hash((ROOT / path).read_bytes()) != digest:
            sys.exit(f"ERROR: retained local file changed since review: {path}")
    for path, digest in retained.items():
        by_path[path].update(action="retain-local", local_hash=digest)


def select_paths(paths: list[str], records: list[dict], clean: dict) -> tuple[list[dict], dict, list[dict]]:
    """Keep deferred findings visible; never advance their per-file baselines."""
    selected = set(paths)
    return ([r for r in records if r["path"] in selected],
            {p: h for p, h in clean.items() if p in selected},
            [r for r in records if r["path"] not in selected])


def scope_report(paths: list[str], deferred: list[dict]) -> str:
    lines = ["Selected paths: " + ", ".join(paths),
             "Scoped update only; dependencies and local-only files require separate review.",
             f"Deferred upstream changes ({len(deferred)}), not applied or reconciled:"]
    lines.extend(f"  {r['path']} [{r['action']}]" for r in deferred)
    return "\n".join(lines)


def _read(path: Path) -> bytes:
    try:
        return path.read_bytes()
    except FileNotFoundError:
        return b""


def _hash(data: bytes) -> str:
    import hashlib

    return hashlib.sha256(data).hexdigest()


def _executable(path: Path) -> bool:
    """Git records one mode bit for a file: executable or not."""
    return path.exists() and bool(path.stat().st_mode & 0o111)


def load_baseline() -> tuple[dict, bool]:
    """(per-file upstream hashes recorded at the last sync, stamp-present flag).

    The flag is load-bearing (#52): with no stamp there is no merge-base at all,
    so nothing can be shown to be unmodified and every differing template-owned
    file is a conflict. An unreadable stamp is treated as absent — a corrupt
    baseline must not read as permission to overwrite."""
    if not SYNC_STAMP.exists():
        return {}, False
    try:
        return json.loads(SYNC_STAMP.read_text(encoding="utf-8")).get("files", {}), True
    except (json.JSONDecodeError, OSError):
        return {}, False


# init.py gives these template-owned files the instance's worker name at scaffold
# (#669), so every instance holds them as renamed copies of the engine's own.
IDENTITY_FILES = ("package.json", "package-lock.json", "wrangler.toml")
_WRANGLER_NAME = re.compile(r'^(\s*)name\s*=.*$', re.MULTILINE)


def _identity_only_difference(rel: str, local_bytes: bytes, up_bytes: bytes) -> bool:
    """True when the local copy differs from upstream ONLY in the worker name.

    Judged from the two files themselves, so it needs no stamp and also holds for
    scaffolds made before this check existed. Any other upstream or local change
    makes the files differ beyond the name and the normal fork rules apply."""
    if rel not in IDENTITY_FILES:
        return False
    try:
        if rel == "wrangler.toml":
            def neutral(data: bytes) -> list[str]:
                return _WRANGLER_NAME.sub(r'\1name = ""', data.decode("utf-8"), count=1).splitlines()
            return neutral(local_bytes) == neutral(up_bytes)

        def neutral_json(data: bytes) -> object:
            doc = json.loads(data)
            roots = [doc, doc.get("packages", {}).get("")] if rel == "package-lock.json" else [doc]
            for root in roots:
                if isinstance(root, dict) and "name" in root:
                    root["name"] = ""
            return doc
        return neutral_json(local_bytes) == neutral_json(up_bytes)
    except (ValueError, AttributeError):
        return False


def overlay_diff(
    upstream_subtree: Path, manifest: dict, baseline: dict, *, requested_retention: frozenset[str] = frozenset()
) -> tuple[list[dict], dict]:
    """Walk the upstream template subtree; for each file compute its ownership +
    state vs the engagement, using `baseline` (last-sync hashes) as the merge-base
    for fork detection. Returns (records, clean) where records is a sorted list of

        {path, owner, state, action, up_hash}

    and `clean` maps every template-owned path that is ALREADY byte-identical to
    upstream to its hash, so the stamp written after an apply covers the whole
    engine rather than only the files that happened to change this run (a sparse
    baseline would make the fail-closed rule below progressively noisier).

    state:  new (absent locally) | changed (differs) | mode (same bytes, the
            executable bit differs) | same
    action: apply | skip-content | conflict | review | ignore | none

    `mode` is template-owned only (#362): an earlier apply wrote bytes without
    the executable bit, so the engine file is repaired, never reported as a fork.

    A template-owned file that differs from upstream is a CONFLICT whenever the
    engagement cannot be SHOWN to be unmodified: its local hash differs from the
    recorded baseline, it carries an uncommitted working-tree edit, or it has no
    recorded baseline at all (#52 — absence of evidence is not evidence of a
    clean copy). Only a file whose local content still matches its recorded
    baseline is a clean APPLY.

    A file init.py renamed for the instance (IDENTITY_FILES) that differs from
    upstream only in the worker name is the instance's own identity, not a fork
    (#669): it produces no record by default. A caller can explicitly retain
    its bytes for a template pin. Other differences follow the normal rules.
    """
    records: list[dict] = []
    clean: dict = {}
    for up in sorted(upstream_subtree.rglob("*")):
        if not up.is_file():
            continue
        rel = up.relative_to(upstream_subtree).as_posix()
        owner = classify(rel, manifest)
        if owner == "ignore":
            continue
        if local_path_conflict(rel, manifest):
            sys.exit(f"ERROR: template-ownership.local.json paths cover engine file {rel}; "
                     "claim it with a reason instead of a pattern")

        local = ROOT / rel
        declined = declined_pattern(rel, manifest.get("declined_paths", ()))
        if declined and owner == "template":
            # Declined by pattern: the engine never delivers it. An unmodified
            # engine copy is removed on apply; an edited one is a conflict.
            record = {"path": rel, "owner": "template", "state": "declined", "action": "decline",
                      "pattern": declined[0], "reason": declined[1]}
            if local.exists():
                forked = _forked(rel, _read(local), baseline)
                record.update(state="declined-modified" if forked else "declined-present",
                              action="conflict" if forked else "remove")
            records.append(record)
            continue
        if rel in manifest.get("declined", ()):
            # Declined: the instance does not carry this engine file. Never add
            # it; report upstream changes like any claimed file.
            if not local.exists():
                records.append({"path": rel, "owner": "engagement", "state": "declined",
                                "action": "skip-content", "up_hash": _hash(_read(up)),
                                "claimed": manifest["claims"][rel]})
                continue
        up_bytes = _read(up)
        local_bytes = _read(local)
        up_hash = _hash(up_bytes)
        if not local.exists():
            state = "new"
        elif up_bytes != local_bytes:
            state = "changed"
        elif owner == "template" and _executable(up) != _executable(local):
            state = "mode"
        else:
            state = "same"

        if state == "same":
            if owner == "template":
                clean[rel] = up_hash
            continue

        identity_only = (owner == "template" and state == "changed"
                         and _identity_only_difference(rel, local_bytes, up_bytes))
        if identity_only and rel not in requested_retention:
            continue
        if owner == "template":
            if state in ("new", "mode"):
                action = "apply"
            elif identity_only or _forked(rel, local_bytes, baseline):
                action = "conflict"
            else:
                action = "apply"
        elif owner == "engagement":
            # Engagement content is never touched; an upstream change is a hint.
            action = "skip-content" if state == "changed" else "none"
        else:  # untracked
            action = "review"

        record = {
            "path": rel,
            "owner": owner,
            "state": state,
            "action": action,
            "up_hash": up_hash,
        }
        if rel in manifest.get("claims", {}):
            record["claimed"] = manifest["claims"][rel]
        records.append(record)
    return records, clean


def _forked(rel: str, local_bytes: bytes, baseline: dict) -> bool:
    """True if the engagement's copy cannot be shown to match the template.

    Fail closed (#52). Three ways a file is treated as forked:
      1. an uncommitted working-tree edit (never destroy unsaved work);
      2. a recorded baseline hash that no longer matches (a real fork);
      3. NO recorded baseline for the path — without a merge-base there is no
         evidence the local copy is untouched, and assuming it is clean is what
         let a sync silently overwrite an engagement's forked engine file.
    `--bootstrap` is the way out of (3): it records the baseline for files that
    are byte-identical to upstream, leaving genuine forks unrecorded."""
    if _git("status", "--porcelain", "--", rel, check=False).strip():
        return True
    base_hash = baseline.get(rel)
    if base_hash is None:
        return True
    return _hash(local_bytes) != base_hash


# ---------------------------------------------------------------------------
# Apply
# ---------------------------------------------------------------------------
def apply_changes(
    records: list[dict], upstream_subtree: Path, force: bool
) -> list[dict]:
    """Write template-owned applies into the engagement. Conflicts are skipped
    unless --force (then taken from upstream and reported as forced). Each write
    carries the upstream file's permission bits, so an executable engine file
    stays executable (#362). Returns the records actually written."""
    written: list[dict] = []
    for rec in records:
        act = rec["action"]
        if act == "remove":
            dest = ROOT / rec["path"]
            dest.unlink()
            for parent in dest.parents:
                if parent == ROOT or any(parent.iterdir()):
                    break
                parent.rmdir()
            written.append({**rec, "applied": True})
            continue
        if rec["state"] == "declined-modified":
            continue
        take = act == "apply" or (act == "conflict" and force)
        if not take:
            continue
        src = upstream_subtree / rec["path"]
        dest = ROOT / rec["path"]
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(src.read_bytes())
        shutil.copymode(src, dest)
        rec = {**rec, "applied": True, "forced": act == "conflict"}
        written.append(rec)
    return written


def write_stamp(
    written: list[dict], baseline: dict, ref: str, clean: dict | None = None,
    *, upstream: dict | None = None, declined: list | None = None,
) -> None:
    """Update SYNC_STAMP so the next sync has a merge-base. Records the upstream
    hash for every template-owned file that now matches upstream — the files
    actually WRITTEN this run, plus `clean` (already byte-identical) — carrying
    forward prior baseline entries. Only written files count: a skipped conflict
    must keep its old (or absent) baseline, or the next run would read the
    unreconciled fork as clean and overwrite it."""
    files = dict(baseline)
    files.update(clean or {})
    for r in written:
        if r["owner"] == "template" and "up_hash" in r:
            files[r["path"]] = r["up_hash"]
    # A deferred decline still needs its baseline so a later sync can tell
    # an unchanged local copy from a fork before removing the file.
    selected = set(upstream["selectedPaths"]) if upstream and "selectedPaths" in upstream else None
    files = {path: digest for path, digest in files.items()
             if (selected is not None and path not in selected) or declined_pattern(path, declined or ()) is None}
    SYNC_STAMP.parent.mkdir(parents=True, exist_ok=True)
    SYNC_STAMP.write_text(
        json.dumps({"ref": ref, "files": files, **({"upstream": upstream} if upstream else {})},
                   indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


# ---------------------------------------------------------------------------
# Migration trigger (#25 handoff)
# ---------------------------------------------------------------------------
def migration_triggered(records: list[dict], manifest: dict) -> list[str]:
    """Return the brain-format trigger paths present in this update (manifest
    migration.trigger_paths). Non-empty => a format bump is incoming and the
    migration must run."""
    triggers = set(manifest.get("migration", {}).get("trigger_paths", []))
    return sorted(
        r["path"]
        for r in records
        if r["path"] in triggers and r["action"] in ("apply", "conflict", "retain-local")
    )


def run_migration(command: str, *, machine: bool = False) -> int:
    """Shell out to #25's migration target. We INVOKE it (never inline a brain
    edit); migrations are never silent."""
    print(f"\n>>> brain format change detected — invoking migration: {command}", file=sys.stderr)
    proc = subprocess.run(command, shell=True, cwd=str(ROOT), stdout=sys.stderr if machine else None)
    return proc.returncode


def load_pending_migration() -> dict | None:
    """A failed/interrupted migration must survive the engine baseline advancing."""
    path = ROOT / "app/.template-migration.json"
    if not path.exists():
        return None
    try:
        pending = json.loads(path.read_text(encoding="utf-8"))
        if (not isinstance(pending, dict) or pending.get("version") not in (1, 2)
                or not isinstance(pending.get("upstream"), dict)
                or not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", pending["upstream"].get("commit", ""))
                or not isinstance(pending.get("command"), str) or not pending["command"].strip()
                or not isinstance(pending.get("triggerPaths"), list) or not pending["triggerPaths"]
                or any(not isinstance(p, str) for p in pending["triggerPaths"])):
            raise ValueError("invalid pending migration record")
        if (pending["version"] == 2) != ("selectedPaths" in pending["upstream"]):
            raise ValueError("invalid pending migration scope version")
        if "selectedPaths" in pending["upstream"]:
            paths = pending["upstream"]["selectedPaths"]
            if (not isinstance(paths, list) or not paths
                    or any(not isinstance(p, str) for p in paths)
                    or paths != sorted(set(paths))):
                raise ValueError("invalid pending migration scope")
            for path in paths:
                exact_path(path)
        return pending
    except (ValueError, TypeError, OSError, argparse.ArgumentTypeError) as exc:
        sys.exit(f"ERROR: cannot read pending migration; recover the record before syncing: {exc}")


def write_pending_migration(pending: dict) -> None:
    path = ROOT / "app/.template-migration.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix=".template-migration-", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            stream.write(json.dumps(pending, indent=2, sort_keys=True) + "\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------
def owner_seam_deprecation_note() -> list[str]:
    """#206 Phase 2: brain.name/brain.shortName/brain.purpose/brain.owner are
    canonical; client.name/client.shortName/client.engagement are a deprecated
    read alias, accepted for one more release (client.slug/client.domain stay
    under client.* — they are deploy identity, never part of the seam).
    Advisory only; never blocks the sync.

    Reads client.config.json directly rather than through `settings`: the
    barrel's _resolve_owner_seam already backfills brain.* from client.* at
    import time, so by the time `settings` exists the alias is
    indistinguishable from an explicit brain.* value — this reads the file's
    own `client` block as authored, before that resolution runs."""
    try:
        cfg = json.loads((ROOT / "client.config.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    client = cfg.get("client")
    if not isinstance(client, dict):
        return []
    used = [f for f in ("name", "shortName", "engagement") if client.get(f)]
    if not used:
        return []
    return [
        f"\nDEPRECATED — client.* owner/name field(s) still set ({', '.join(used)}):",
        "  brain.name / brain.shortName / brain.purpose / brain.owner {kind, name} are",
        "  the canonical seam (#206); client.* is a read alias accepted for one more",
        "  release, then removed. Migrate the value(s) into brain.* when convenient —",
        "  advisory only, does not block this sync.",
    ]


def bootstrap_stamp(clean: dict, records: list[dict], baseline: dict, ref: str,
                    *, upstream: dict | None = None) -> str:
    """Record a sync baseline WITHOUT touching a single file (#52).

    For an engagement that predates the stamp: every template-owned file that is
    byte-identical to upstream is recorded, so subsequent syncs treat it as clean
    and apply upstream changes normally. Files that DIFFER are deliberately left
    unrecorded — they are forks (or simply stale), and they must keep surfacing
    as conflicts until an operator reconciles them."""
    forks = sorted(
        r["path"] for r in records
        if r["owner"] == "template" and r["state"] == "changed"
    )
    write_stamp([], baseline, ref, clean, upstream=upstream)
    lines = [
        "Template upstream-sync — baseline recorded",
        "=" * 42,
        f"\nRecorded {len(clean)} template-owned file(s) matching upstream@{ref}.",
        f"Stamp: {SYNC_STAMP.relative_to(ROOT)} (commit it — the baseline travels with the repo).",
        "\nNo file was modified.",
    ]
    if forks:
        lines.append(
            f"\nNOT recorded — differ from upstream ({len(forks)}); these stay CONFLICT"
        )
        lines.append("  until reconciled, which is the point (they may be local forks):")
        lines.extend(f"  ! {p}" for p in forks)
    return "\n".join(lines)


def changelog(
    records: list[dict],
    triggers: list[str],
    applied: bool,
    baseline_present: bool = True,
    *, scoped: bool = False,
) -> str:
    """Human-readable changelog: what changed, what was applied, and what needs
    manual reconciliation."""
    buckets: dict[str, list[dict]] = {
        "apply": [],
        "conflict": [],
        "retain-local": [],
        "skip-content": [],
        "review": [],
        "decline": [],
        "remove": [],
    }
    for r in records:
        buckets.get(r["action"], buckets["review"]).append(r)

    lines: list[str] = []
    verb = "Applied" if applied else "Would apply"
    lines.append("Template upstream-sync — changelog")
    lines.append("=" * 38)

    if buckets["apply"]:
        lines.append(f"\n{verb} (template-owned, {len(buckets['apply'])}):")
        for r in buckets["apply"]:
            lines.append(f"  + {r['path']}  [{r['state']}]")
    if buckets["conflict"]:
        lines.append(
            f"\nCONFLICT — local fork of template-owned file ({len(buckets['conflict'])}):"
        )
        lines.append("  reconcile manually, or re-run with --force to take upstream:")
        for r in buckets["conflict"]:
            note = (f"  (declined by {r['pattern']}, but edited here: delete it or claim it)"
                    if r["state"] == "declined-modified" else "")
            lines.append(f"  ! {r['path']}{note}")
        if not baseline_present:
            lines.append(
                "\n  NOTE: no sync baseline exists for this engagement "
                f"({SYNC_STAMP.relative_to(ROOT)} is absent), so nothing can be"
            )
            lines.append(
                "  shown to be unmodified and EVERY differing template-owned file is"
            )
            lines.append(
                "  reported as a conflict rather than applied (#52). If this engagement"
            )
            lines.append(
                "  has not forked the engine, record the baseline first — it writes no"
            )
            lines.append("  files:  make template-update ARGS=--bootstrap")
    if buckets["retain-local"]:
        lines.append("\nRETAINED — explicitly reviewed local forks (baselines unchanged):")
        lines.extend(f"  = {r['path']}  sha256:{r['local_hash']}" for r in buckets["retain-local"])
    if buckets["skip-content"]:
        lines.append(
            f"\nMANUAL RECONCILIATION — engagement-owned, upstream moved ({len(buckets['skip-content'])}):"
        )
        lines.append("  NOT overwritten (your content). Review upstream for ideas:")
        for r in buckets["skip-content"]:
            note = f"  (claimed: {r['claimed']})" if r.get("claimed") else ""
            lines.append(f"  ~ {r['path']}{note}")
    if buckets["remove"]:
        lines.append(f"\n{'Removed' if applied else 'Would remove'} — declined, unmodified engine copies "
                     f"({len(buckets['remove'])}):")
        lines.extend(f"  - {r['path']}" for r in buckets["remove"])
    if buckets["decline"]:
        lines.append(f"\nDECLINED — engine files not carried ({len(buckets['decline'])}):")
        counts: dict = {}
        for r in buckets["decline"]:
            counts.setdefault((r["pattern"], r["reason"]), []).append(r)
        for (pattern, reason), rs in counts.items():
            lines.append(f"  x {pattern}  {len(rs)} file(s): {reason}")
    if buckets["review"]:
        lines.append(f"\nUNTRACKED — review ({len(buckets['review'])}):")
        for r in buckets["review"]:
            lines.append(f"  ? {r['path']}")

    if triggers:
        lines.append("\nBRAIN FORMAT CHANGE — migration required:")
        for p in triggers:
            lines.append(f"  * {p}")
        lines.append("  -> `make migrate-brain` (invoked automatically on --apply)")

    if not any(rs for action, rs in buckets.items() if action != "decline"):
        lines.append("\nNo selected template changes to pull." if scoped else
                     "\nUp to date — no template changes to pull.")
    if CONFIG_ERROR:
        lines.append(
            "\nCONFIG/SCHEMA DRIFT — client.config.json does not validate against the"
        )
        lines.append("  shipped schema, so its `template` overrides were ignored:")
        for line in CONFIG_ERROR.splitlines():
            lines.append(f"    {line}")
        lines.append(
            "  The sync itself is unaffected. Reconcile the config or the schema"
        )
        lines.append("  (a schema the engagement outgrew is itself a sync finding).")
    lines.extend(owner_seam_deprecation_note())
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Pull non-content template changes from upstream (issue #26)."
    )
    ap.add_argument(
        "--apply",
        action="store_true",
        help="Write template-owned changes (default is a dry-run preview).",
    )
    ap.add_argument(
        "--force",
        action="store_true",
        help="Also overwrite locally-forked template-owned files with upstream.",
    )
    ap.add_argument(
        "--bootstrap",
        action="store_true",
        help=(
            "Record a sync baseline for files already identical to upstream and "
            "exit. Writes no engagement file; files that differ stay conflicts."
        ),
    )
    ap.add_argument(
        "--ref",
        default=None,
        help="Upstream ref to pull (default: manifest upstream.ref).",
    )
    ap.add_argument(
        "--expected-commit",
        help="Require the full upstream commit from a reviewed preview before any instance write.",
    )
    ap.add_argument(
        "--path", action="append", type=exact_path,
        help="Select one exact relative file; repeat for a reviewed dependency set. Other changes remain deferred.",
    )
    ap.add_argument(
        "--json", action="store_true", help="Emit the changelog as JSON."
    )
    ap.add_argument(
        "--retain-local", action="append", type=retained_fork, default=[], metavar="PATH=SHA256",
        help="Retain a reviewed template fork at this exact local digest; requires --expected-commit. "
             "Does not overwrite it, advance its baseline, or waive migration/verification.",
    )
    args = ap.parse_args(argv)
    retained = dict(args.retain_local)
    if len(retained) != len(set(args.retain_local)):
        ap.error("conflicting --retain-local digests for one path")
    if retained and (not args.expected_commit or args.force or args.bootstrap):
        ap.error("--retain-local requires --expected-commit and cannot combine with --force or --bootstrap")
    paths = sorted(set(args.path)) if args.path else None
    # Closed by default (#637): refuse to adopt an engine that denies every
    # reader of an instance that has not declared who may read it.
    if not args.bootstrap:
        try:
            local_config = json.loads((ROOT / "client.config.json").read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            local_config = None
        if local_config is not None and not access_declared.declared(local_config):
            if args.apply:
                sys.exit("ERROR: refusing to adopt the engine.\n" + access_declared.refusal())
            print("NOTE: --apply would be refused.\n" + access_declared.refusal() + "\n", file=sys.stderr)
    if args.expected_commit and not re.fullmatch(r"[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", args.expected_commit):
        ap.error("--expected-commit requires a full commit SHA")

    manifest = load_manifest()
    pending = load_pending_migration()
    if pending and args.bootstrap:
        sys.exit("ERROR: a format migration is pending; finish recovery before bootstrapping")
    if pending and pending["upstream"].get("selectedPaths") != paths:
        sys.exit("ERROR: a migration is pending for another path scope; retry its exact recorded selection")
    up = manifest["upstream"]
    # Resolution order for the upstream ref/remote: CLI flag > engagement config
    # (an optional `template` section in client.config.json, read via the settings
    # singleton — never client.config.json directly) > manifest default. This lets
    # an engagement pin to a release branch without editing the manifest.
    # settings is None when the config failed schema validation at import; the
    # sync still runs on manifest defaults and reports the drift (#52).
    cfg_remote = settings.get("template", "remote") if settings else None
    cfg_ref = settings.get("template", "ref") if settings else None
    # TEMPLATE_UPSTREAM: a local checkout (or any git URL) to sync from instead
    # of the manifest's remote — test an engine change against an instance
    # BEFORE it is pushed. git fetch accepts a path, so nothing else changes;
    # the ref still applies (a local checkout's current branch is usually it).
    remote = os.environ.get("TEMPLATE_UPSTREAM") or cfg_remote or up["remote"]
    ref = args.ref or cfg_ref or up.get("ref", "main")
    if os.environ.get("TEMPLATE_UPSTREAM"):
        print(f"(upstream override: {remote} @ {ref})", file=sys.stderr)
    subtree = up.get("subtree", "").rstrip("/")

    with tempfile.TemporaryDirectory(prefix="template-update-") as tmp:
        clone = fetch_upstream(remote, ref, Path(tmp) / "upstream")
        commit = _git("rev-parse", "--verify", "HEAD^{commit}", cwd=clone).strip()
        if args.expected_commit and commit != args.expected_commit.lower():
            sys.exit(f"ERROR: upstream moved: expected {args.expected_commit.lower()}, fetched {commit}; preview again")
        upstream = {"remote": remote, "requestedRef": ref, "commit": commit}
        if paths:
            upstream["selectedPaths"] = paths
        if pending and (pending["upstream"]["commit"] != commit
                        or pending["command"] != manifest.get("migration", {}).get("command")):
            sys.exit("ERROR: a migration is pending for another commit or command; "
                     "recover using its recorded revision and command before changing targets")
        upstream_subtree = clone / subtree if subtree else clone
        if not upstream_subtree.is_dir():
            sys.exit(
                f"ERROR: upstream subtree '{subtree}' not found in {remote}@{ref}"
            )

        with_upstream_engine_only(manifest, upstream_subtree)
        baseline, baseline_present = load_baseline()
        if paths:
            validate_paths(paths, upstream_subtree, manifest)
        records, clean = overlay_diff(upstream_subtree, manifest, baseline, requested_retention=frozenset(retained))
        deferred = []
        if paths:
            records, clean, deferred = select_paths(paths, records, clean)
        retain_local_forks(retained, records, upstream_subtree, manifest)
        scope = {"selectedPaths": paths, "deferred": deferred} if paths else {}
        triggers = sorted(set(migration_triggered(records, manifest))
                          | set(pending["triggerPaths"] if pending else []))

        if args.bootstrap:
            report = bootstrap_stamp(clean, records, baseline, ref, upstream=upstream)
            print(json.dumps({"bootstrapped": len(clean), "ref": ref, "upstream": upstream, **scope}, indent=2)
                  if args.json else report + f"\nUpstream commit: {commit}"
                  + ("\n" + scope_report(paths, deferred) if paths else ""))
            return 0

        written: list[dict] = []
        unresolved = [r for r in records if r["action"] == "conflict" and not args.force]
        blocked = bool(triggers and unresolved)
        migration = {"state": "blocked" if blocked else "pending" if pending else
                     "required" if triggers else "not-required"}
        result = 2 if args.apply and blocked else 0
        if args.apply and not blocked:
            if triggers:
                pending = pending or {"version": 2 if paths else 1, "upstream": upstream,
                                      "triggerPaths": triggers, "command": manifest["migration"]["command"]}
                # Persist intent BEFORE applying any engine file. If the process
                # stops during the overlay or migration, the next run cannot
                # mistake an advanced file baseline for completed data migration.
                write_pending_migration(pending)
            written = apply_changes(records, upstream_subtree, args.force)
            # Remember each retained fork for the pin checks (#550). Clear receipts for
            # paths written by this apply or already matching the selected template.
            retained_forks.write(ROOT, {r["path"]: r["local_hash"] for r in records if r["action"] == "retain-local"},
                                 upstream_subtree, dropped=set(clean) | {r["path"] for r in written})
            write_stamp(written, baseline, ref, clean, upstream=upstream,
                        declined=manifest.get("declined_paths", ()))
            if triggers:
                result = run_migration(pending["command"], machine=args.json)
                migration["exitCode"] = result
                migration["state"] = "failed" if result else "completed"
                if result == 0:
                    (ROOT / "app/.template-migration.json").unlink()
        if triggers:
            migration["triggerPaths"] = triggers
            migration["command"] = pending["command"] if pending else manifest["migration"]["command"]

        if args.json:
            print(
                json.dumps(
                    {
                        "remote": remote,
                        "ref": ref,
                        "upstream": upstream,
                        "applied": args.apply and not blocked,
                        "records": records,
                        "written": written,
                        "migration_triggers": triggers,
                        "migration": migration,
                        **scope,
                    },
                    indent=2,
                )
            )
        else:
            print(f"Upstream commit: {commit}")
            if paths:
                print(scope_report(paths, deferred))
            print(changelog(records, triggers, applied=args.apply and not blocked,
                            baseline_present=baseline_present, scoped=bool(paths)))
            if triggers:
                print(f"Migration: {migration['state']}")
        if args.apply and blocked:
            print("ERROR: format migration is blocked by unresolved engine forks; "
                  "no files applied. Reconcile and preview again.", file=sys.stderr)
        elif result:
            print("ERROR: migration failed; pending record retained. Recover and retry the same revision.",
                  file=sys.stderr)
        return result

if __name__ == "__main__":
    raise SystemExit(main())
