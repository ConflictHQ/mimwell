#!/usr/bin/env python3
"""Merge an approved ontology proposal into the knowledge well (#574).

    python3 scripts/ontology-merge.py <proposal> [--main REF] [--migration-plan FILE] [--recipe ID@VERSION]

`proposal` is the sealed token of a proposal (a file, or an id in the private
store `_internal/ontology-proposals/`); it needs KNOWLEDGE_POLICY_SECRET and the
well's `authoring.governance` policy. This is the last link of the governed
ontology chain: it reuses the proposal review (#570), merge checks (#571),
preview (#572) and the rebase's semver helpers (#573) and re-implements none.

Refused, with nothing written:

  * the token does not verify, or the policy or ontology moved since it was sealed;
  * the working tree is not at `--main` (default HEAD), or main's composed registry is not the
    one the proposal was made against ("rebase required": ontology-rebase.py);
  * any task is not approved by a required reviewer, or there is no task;
  * a file the merge writes has uncommitted changes;
  * the merge checks are blocked (a major proposal needs its `--migration-plan` attached).

Otherwise, in one transaction over the files it writes (any failure restores every one of
them byte for byte and the authority file as it was):

  1. each layer the tasks touch is taken from the branch commit; its `revision` is main's
     revision bumped by the layer's classified semver class (never lower than the
     branch's), and the base layer's `registry.ontologyVersion` is bumped by the
     proposal's class;
  2. brain-schema.json is recomposed and the brain recompiled under it with the registry's
     own validation (app/brain.json and app/brain-meta.json when the well tracks them);
  3. the authority is migrated: an adopted SQLite authority runs `migrate()`; other drivers
     are refused;
  4. the pins move: every protected layer's `sha256` in the policy, then
     `authoring.governance.sha256` and `ontologySha256` in client.config.json, and the adopted
     authority binding if migrate() moved it; the policy is reloaded to prove them;
  5. a merge receipt is written to `_internal/ontology-merges/<id>.json` (outside proofs/):
     proposer, reviewers, every task decision, the preview report hash, the ontology SHA-256
     before and after and the signed `Knowledge-Receipt` the commit trailer carries.

With `authoring.ontology.commit` absent or "operator" the script does not commit; it prints the trailer
to use. With "auto" it commits the files it wrote (not the private merge receipt, not git-ignored files) in
one commit carrying that `Knowledge-Receipt` trailer, under the repository's configured git identity, as the
last step of the transaction: a failed commit rolls every file back. The receipt then carries `commit`.
Step 3 also stores conformance evidence in the receipt's `authority`: schema version, record and event
digests before and after, and the migrated authority's validated snapshot digest; a migration that changes
any record or event is refused. Run `make build` afterwards for the
other generated artifacts. The preview is taken first, on a standby copy, so the live well is
only read until step 1.
"""
from __future__ import annotations

import argparse
import hashlib
import gc
import importlib.util
import json
import json_numbers as numeric_json
import os
import shutil
import sqlite3
import stat
from ontology_git import run as git_run
import subprocess
import sys
import tempfile
from collections import OrderedDict
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from knowledge_policy import LAYER_KIND, PolicyError, load_policy  # noqa: E402
from ontology_proposal_review import STORE_DIR, ReviewRefused, TokenError, issue_receipt, unseal, verify  # noqa: E402
import ontology_rebase_record  # noqa: E402

FORMAT = "ontology-merge-receipt/v1"
RECEIPT_DIR = "_internal/ontology-merges"
CLASS_ORDER = ("patch", "minor", "major")


class MergeRefused(ValueError):
    pass


def _load(name: str, alias: str):
    spec = importlib.util.spec_from_file_location(alias, HERE / name)
    module = importlib.util.module_from_spec(spec)
    sys.modules.setdefault(alias, module)
    spec.loader.exec_module(module)
    return module


propose = _load("ontology-propose.py", "ontology_propose_for_merge")
rebase = _load("ontology-rebase.py", "ontology_rebase_for_merge")
checks = _load("ontology-merge-checks.py", "ontology_merge_checks_for_merge")
previewer = _load("ontology-preview.py", "ontology_preview_for_merge")
compose_schema = propose._compose_module()


def _sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _dump_like(original: str, value) -> str:
    """`value` as JSON in the layout `original` has (indent, trailing newline, escaping), else indent 2."""
    parsed = json.loads(original, object_pairs_hook=OrderedDict)
    for indent in (None, 1, 2, 4):
        for ascii_only in (False, True):
            for tail in ("\n", ""):
                if json.dumps(parsed, indent=indent, ensure_ascii=ascii_only) + tail == original:
                    return numeric_json.dumps(value, indent=indent, ensure_ascii=ascii_only) + tail
    return numeric_json.dumps(value, indent=2, ensure_ascii=False) + "\n"


def _highest(classes) -> str:
    return max(classes, key=CLASS_ORDER.index) if classes else "patch"


class Transaction:
    """Files written by the merge, restorable byte for byte."""

    def __init__(self, root: Path):
        self.root, self.originals = root, {}
        self.projections = {}

    def read(self, relative: str) -> bytes | None:
        path = self.root / relative
        return path.read_bytes() if path.is_file() else None

    def write(self, relative: str, data: bytes) -> None:
        if relative not in self.originals:
            self.originals[relative] = self.read(relative)
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

    def rollback(self) -> None:
        failures = []
        for relative, original in self.originals.items():
            try:
                if relative in self.projections:
                    self.projections[relative].restore()
                else:
                    path = self.root / relative
                    if original is None:
                        path.unlink(missing_ok=True)
                    else:
                        path.write_bytes(original)
            except BaseException as error:
                # A refused projection restoration must not leave a later
                # authenticated completion token behind for an uncommitted merge.
                failures.append(error)
        if failures:
            raise MergeRefused('the merge could not restore every output safely') from failures[0]

    def projection(self, relative, projection):
        if relative in self.originals:
            raise MergeRefused('the compiled projection overlaps another merge output')
        self.originals[relative] = projection.original
        self.projections[relative] = projection

    def verify(self):
        try:
            for projection in self.projections.values():
                projection.verify()
        except (OSError, ValueError) as error:
            raise MergeRefused('the compiled projection changed before merge completion') from error


def _resolve_token(root: Path, proposal: str) -> str:
    path = Path(proposal)
    if not path.is_file():
        path = root / STORE_DIR / f"{proposal}.json"
    if not path.is_file():
        raise MergeRefused(f"no sealed proposal at {proposal!r} or in {STORE_DIR}/")
    return path.read_text(encoding="utf-8").strip()


def _refuse_unapproved(proposal: dict) -> None:
    pending = [f"{t['id']} ({t['status']})" for t in proposal["tasks"] if t["status"] != "approved"]
    if not proposal["tasks"] or proposal.get("status") != "approved" or pending:
        raise MergeRefused("proposal is not approved: " + (", ".join(pending) or "it has no tasks"))


def _refuse_stale(top: Path, prefix: str, proposal: dict, main_ref: str) -> dict:
    head = propose._git(top, "rev-parse", "--verify", "HEAD^{commit}").strip()
    current = propose.read_registry(top, main_ref, prefix)
    if current["commit"] != head:
        raise MergeRefused(f"the working tree is at {head[:12]}, not at {main_ref} ({current['commit'][:12]})")
    if current["sha256"] != proposal["base"]["registrySha256"]:
        raise MergeRefused(f"rebase required: {main_ref} composes to {current['sha256'][:12]}, but the "
                           f"proposal was made against {proposal['base']['registrySha256'][:12]}; run "
                           f"ontology-rebase.py {proposal['base']['commit'][:12]} {main_ref} "
                           f"{proposal['branch']['ref']} and propose again")
    return current


def _refuse_dirty(top: Path, paths: list[str]) -> None:
    """Compare local blobs, index entries and regular files without invoking content filters."""
    def git_bytes(*args):
        result = git_run(top, *args, capture_output=True, check=False)
        if result.returncode:
            raise MergeRefused('the files the merge writes cannot be inspected')
        return result.stdout

    tree, index = {}, {}
    for entry in git_bytes('ls-tree', '-rz', 'HEAD', '--', *paths).split(b'\0'):
        if entry:
            meta, path = entry.split(b'\t', 1)
            mode, kind, blob = meta.split()
            tree[os.fsdecode(path)] = (mode, kind, blob)
    dirty = []
    for entry in git_bytes('ls-files', '--stage', '-z', '--', *paths).split(b'\0'):
        if entry:
            meta, path = entry.split(b'\t', 1)
            mode, blob, stage = meta.split()
            name = os.fsdecode(path)
            if stage != b'0':
                dirty.append(name)
            index[name] = (mode, b'blob', blob)
    for name in paths:
        expected = tree.get(name)
        if index.get(name) != expected:
            dirty.append(name)
            continue
        target = top / name
        if expected is None:
            if target.exists() or target.is_symlink():
                ignored = git_run(top, 'check-ignore', '-q', '--', name, check=False)
                if ignored.returncode != 0:
                    dirty.append(name)
            continue
        mode, kind, blob = expected
        if mode not in (b'100644', b'100755') or kind != b'blob' or not target.resolve().is_relative_to(top.resolve()):
            dirty.append(name)
            continue
        try:
            descriptor = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(descriptor, 'rb') as stream:
                info = os.fstat(stream.fileno())
                same = (stat.S_ISREG(info.st_mode) and bool(info.st_mode & 0o111) == (mode == b'100755')
                        and stream.read() == git_bytes('cat-file', 'blob', blob.decode('ascii')))
            if not same:
                dirty.append(name)
        except OSError:
            dirty.append(name)
    if dirty:
        raise MergeRefused("uncommitted changes in files the merge writes: " + "; ".join(sorted(set(dirty))))


def _recompose(root: Path, base: str, overlays: list[str]) -> str:
    def load(name):
        return numeric_json.loads((root / "profiles" / f"{name}.json").read_text(encoding="utf-8"),
                          object_pairs_hook=OrderedDict)
    try:
        return compose_schema._dump(compose_schema.compose(base, overlays, _load_layer=load))
    except SystemExit as exc:
        raise MergeRefused(f"the composer refuses the merged profiles: {exc}") from exc
    except compose_schema.CompositionError as exc:
        raise MergeRefused(f"the composer refuses the merged profiles: {exc}") from exc


def _recompile(root: Path, txn: Transaction) -> None:
    """Compile under the merged registry with its own validation; refresh the tracked brain files."""
    gen_brain = _load("gen-brain.py", "gen_brain_for_merge")
    try:
        graph = gen_brain.build(str(root))
    except Exception as exc:  # noqa: BLE001 - any compile failure refuses the merge, with its message
        raise MergeRefused(f"the brain does not recompile under the merged ontology: "
                           f"{type(exc).__name__}: {exc}") from exc
    settings = json.loads((root / 'client.config.json').read_bytes())
    store = (settings.get('brain') or {}).get('store', 'json')
    local_sqlite = store in ('sqlite', 'both')
    for relative, document in (("app/brain.json", graph), ("app/brain-meta.json", None)):
        if txn.read(relative) is None and store != 'both':
            continue
        document = gen_brain.sidecar(graph) if document is None else document
        txn.write(relative, numeric_json.dumps(document, indent=1).encode("utf-8"))
    if local_sqlite:
        from ontology_merge_projection import Projection
        try:
            codec = _load('brain-sqlite.py', 'brain_sqlite_for_ontology_merge')
            projection = Projection(root, codec, _authority_file(root, settings))
            txn.projection('app/brain.db', projection)
            projection.publish(graph)
        except (OSError, ValueError) as error:
            raise MergeRefused('compiled SQLite refresh refused; quiesce its writers and check its destination') from error


def _is_current(adapter, path: Path, *, maintenance_lease=None) -> bool:
    """True when the authority already holds the current schema version, so migrate() has nothing to do."""
    from knowledge_store import DB_VERSION, _stored_version
    dialect = adapter.dialect_class.open(path, maintenance_lease=maintenance_lease)
    try:
        version, legacy = _stored_version(dialect)
    finally:
        dialect.close()
    return version == DB_VERSION and not legacy


def _history(path: Path) -> dict:
    """What a migration must leave alone, read from the SQLite file as it is: the schema version and a
    digest of every record and journal event."""
    db = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        row = db.execute("SELECT value FROM metadata WHERE key='schema_version'").fetchone()
        version = int(row[0]) if row else db.execute("PRAGMA user_version").fetchone()[0]
        out = OrderedDict(schemaVersion=version)
        for table, order in (("records", "id"), ("events", "sequence")):
            try:
                rows = db.execute(f"SELECT * FROM {table} ORDER BY {order}").fetchall()  # noqa: S608 - fixed names
            except sqlite3.Error:  # an older schema names its tables differently: nothing to compare
                out[table] = None
                continue
            out[table] = OrderedDict(count=len(rows), sha256=_sha(json.dumps(rows, default=repr).encode("utf-8")))
        return out
    finally:
        db.close()


def _migrate_authority(root: Path, settings: dict, *, maintenance_lease=None) -> dict | None:
    """Migrate the SQLite authority when the well adopted one and it is behind; None when it adopted none.

    The result carries the conformance evidence: the authority's schema version, record and event digests
    before and after, and the validated snapshot of the migrated authority. A migration that changes any
    record or event is refused, which rolls the merge back."""
    from knowledge_store import LOCAL_DRIVERS, adopted_authority, authority_class, private_path, resolve_store_dsn
    config = adopted_authority(settings)
    if config is None:
        return None
    adapter = authority_class(resolve_store_dsn(settings, config["store"]))
    driver = getattr(adapter, "driver", None) or adapter.dialect_class.driver
    if driver != "sqlite":
        raise MergeRefused(f"the adopted authority runs on {driver}; only a sqlite authority migrates in this slice")
    path = private_path(root, resolve_store_dsn(settings, config["store"]), driver)
    assert driver in LOCAL_DRIVERS
    before = _history(path)
    if _is_current(adapter, path, maintenance_lease=maintenance_lease):
        store = adapter(path, expected_binding=config["binding"], _maintenance_lease=maintenance_lease)
    else:
        store = adapter.migrate(path, expected_binding=config["binding"], _maintenance_lease=maintenance_lease)
    try:
        snapshot = store.export()
        adapter.validate_snapshot(snapshot)
        binding = store.contract.binding
    finally:
        store.close()
    after = _history(path)
    after["snapshotSha256"] = snapshot["sha256"]
    # Same schema version: every record and event must be byte-identical. A schema upgrade may reshape
    # rows (new columns), so across versions only the counts must hold. A table an older schema lacks
    # under this name cannot be compared and is not.
    same = before["schemaVersion"] == after["schemaVersion"]
    for table in ("records", "events"):
        if before[table] is None or after[table] is None:
            continue
        if (before[table] != after[table]) if same else (before[table]["count"] != after[table]["count"]):
            raise MergeRefused("the authority migration changed records or journal events; refused")
    return {"driver": driver, "path": str(path.relative_to(root)), "bindingBefore": config["binding"],
            "bindingAfter": binding, "conformance": OrderedDict(before=before, after=after, historyPreserved=True)}


def commit_mode(settings: dict) -> str:
    """`authoring.ontology.commit`: 'operator' (default, a person commits) or 'auto' (the merge commits)."""
    mode = ((settings.get("authoring") or {}).get("ontology") or {}).get("commit", "operator")
    if mode not in ("operator", "auto"):
        raise MergeRefused(f"authoring.ontology.commit must be 'operator' or 'auto', not {mode!r}")
    return mode


class MergeCommit:
    """Prepare the exact commit and index; validate the reply before publishing with CAS.

    Commit objects use a private index and the repository's configured identity.
    Unrelated staged entries never enter the merge commit and survive acceptance.
    """

    def __init__(self, top: Path, expected: str, *, identity_env=None):
        self.top, self.previous, self.commit_id, self.published = top, expected, None, False
        self.identity_env = identity_env or {}
        self.directory = tempfile.TemporaryDirectory(prefix='ontology-merge-index-')
        self.scratch = Path(self.directory.name)
        self.index_worktree = self.scratch / 'empty-worktree'
        self.git_dir = propose._git(top, 'rev-parse', '--absolute-git-dir').rstrip('\n')
        self.index = Path(propose._git(top, 'rev-parse', '--path-format=absolute', '--git-path', 'index').strip())
        self.lock = Path(str(self.index) + '.lock')
        self.fd = None
        try:
            self.index_worktree.mkdir()
            self.fd = os.open(self.lock, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            try:
                descriptor = os.open(self.index, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            except FileNotFoundError:
                self.original, self.index_mode = None, 0o644
            else:
                with os.fdopen(descriptor, 'rb') as stream:
                    info = os.fstat(stream.fileno())
                    if not stat.S_ISREG(info.st_mode):
                        raise MergeRefused('the ordinary Git index is not a regular file')
                    self.original, self.index_mode = stream.read(), stat.S_IMODE(info.st_mode)
            named = git_run(top, 'symbolic-ref', '-q', 'HEAD', capture_output=True, text=True, check=False)
            self.ref = named.stdout.strip() if named.returncode == 0 else 'HEAD'
            self._verify_head()
        except BaseException:
            self.close()
            raise

    def _git(self, *args, index=None, data=None):
        environment = dict(self.identity_env)
        directory = self.top
        if index is not None:
            environment['GIT_INDEX_FILE'] = str(index)
            # Git can recheck copied index entries while writing a private
            # index. Give those processes an empty worktree and working directory.
            directory = self.index_worktree
            args = ('--git-dir=' + self.git_dir, '--work-tree=' + str(directory), *args)
        result = git_run(directory, *args, env_extra=environment,
                         input=data, capture_output=True, check=False)
        if result.returncode:
            raise MergeRefused('the merge commit failed: ' + result.stderr.decode('utf-8', 'replace').strip())
        return result.stdout.strip().decode('utf-8')

    def _verify_head(self, expected=None):
        named = git_run(self.top, 'symbolic-ref', '-q', 'HEAD', capture_output=True, text=True, check=False)
        current_ref = named.stdout.strip() if named.returncode == 0 else 'HEAD'
        if current_ref != self.ref or propose._git(self.top, 'rev-parse', 'HEAD').strip() != (expected or self.previous):
            raise MergeRefused('merge target moved while the operation was running; rebase required')

    def prepare(self, prefix, paths, proposal_id, receipt):
        self._verify_head()
        private = self.scratch / 'commit-index'
        self._git('read-tree', self.previous, index=private)
        self.entries = []
        for relative in paths:
            if relative.startswith(RECEIPT_DIR + '/'):
                continue
            target = prefix + relative
            if git_run(self.top, 'check-ignore', '-q', '--', target, check=False).returncode == 0:
                continue
            # Merge outputs are regular JSON files. Hash their exact bytes without
            # invoking repository content filters or touching the ordinary index.
            blob = self._git('hash-object', '-w', '--stdin', data=(self.top / target).read_bytes())
            tree = self._git('ls-tree', self.previous, '--', target)
            mode = tree.split()[0] if tree else '100644'
            entry = f'{mode},{blob},{target}'
            self._git('update-index', '--add', '--cacheinfo', entry, index=private)
            self.entries.append(entry)
        if not self.entries:
            raise MergeRefused('the merge wrote no tracked file to commit')
        tree = self._git('write-tree', index=private)
        message = f'Merge ontology proposal {proposal_id}\n\nKnowledge-Receipt: {receipt}\n'
        commit = self._git('commit-tree', tree, '-p', self.previous, '-m', message)
        self._verify_head()
        self.commit_id = commit
        return commit

    def _verify_index(self):
        opened, named = os.fstat(self.fd), self.lock.lstat()
        if (opened.st_dev, opened.st_ino) != (named.st_dev, named.st_ino):
            raise MergeRefused('the ordinary Git index lock changed')
        observed = self.index.read_bytes() if self.index.exists() else None
        if observed != self.original:
            raise MergeRefused('the ordinary Git index changed outside its lock')

    def prepare_index(self):
        """Perform index construction and flushing before the final authorization gate."""
        self._verify_head()
        self._verify_index()
        private = self.scratch / 'accepted-index'
        if self.original is None:
            self._git('read-tree', '--empty', index=private)
        else:
            private.write_bytes(self.original)
        for entry in self.entries:
            self._git('update-index', '--add', '--cacheinfo', entry, index=private)
        with os.fdopen(os.dup(self.fd), 'wb') as stream:
            stream.write(private.read_bytes())
            stream.flush()
            os.fsync(stream.fileno())
        os.fchmod(self.fd, self.index_mode)

    def accept(self):
        """The exact reply passed: publish once, without post-publication reply checks."""
        self._verify_head()
        self._verify_index()
        self._git('update-ref', '--no-deref', self.ref, self.commit_id, self.previous)
        self.published = True
        os.replace(self.lock, self.index)

    def rollback(self):
        if self.published:
            # Never overwrite a ref another writer has moved since our commit.
            self._git('update-ref', '--no-deref', self.ref, self.previous, self.commit_id)
            self.published = False

    def close(self):
        if self.fd is not None:
            opened = os.fstat(self.fd)
            try:
                named = self.lock.lstat()
                if (named.st_dev, named.st_ino) == (opened.st_dev, opened.st_ino):
                    self.lock.unlink()
            except FileNotFoundError:
                pass
            os.close(self.fd)
            self.fd = None
        self.directory.cleanup()


SIDECARS = ("-wal", "-shm")


def _backup_authority(path: Path, scratch: Path) -> dict:
    """Copy the SQLite file and its WAL sidecars, so a rollback restores the database exactly."""
    saved = {}
    for suffix in ("", *SIDECARS):
        source = Path(f"{path}{suffix}")
        if source.is_file():
            target = scratch / f"authority{suffix or '.db'}"
            shutil.copy2(source, target)
            saved[suffix] = target
    return saved


def _restore_authority(path: Path, saved: dict) -> None:
    """Put the database back as it was. A connection the failed migration left open is collected first, so
    it cannot checkpoint its WAL into the restored file; sidecars that did not exist before are removed."""
    gc.collect()
    for suffix in SIDECARS:
        Path(f"{path}{suffix}").unlink(missing_ok=True)
    for suffix, copy in saved.items():
        shutil.copy2(copy, Path(f"{path}{suffix}"))


def _authority_file(root: Path, settings: dict) -> Path | None:
    from knowledge_store import adopted_authority, private_path, resolve_store_dsn
    config = adopted_authority(settings)
    if config is None:
        return None
    dsn = resolve_store_dsn(settings, config["store"])
    return private_path(root, dsn, "sqlite") if "://" not in dsn and not dsn.endswith(".json") else None


def _task_decisions(proposal: dict) -> list[dict]:
    decisions = []
    for task in proposal["tasks"]:
        decision = OrderedDict(
            task=task["id"], layer=task["layer"], change=task["change"],
            semver=task["semver"]["class"], status=task["status"], reviewer=task.get("reviewer"),
        )
        if task.get("separateReview") is False:
            decision["separateReview"] = False
        decisions.append(decision)
    return decisions


def merge(root: Path, top: Path, prefix: str, token: str, secret: str, *, main_ref: str = "HEAD",
          plan: dict | None = None, recipe: str | None = None, before_return=None, complete=None,
          precondition=None, finalize=None, migration_failed=None, identity_env=None):
    """Merge the sealed proposal `token` into the well at `root`. Returns the merge receipt.

    `before_return(receipt)` runs inside the transaction once everything is written; a raise from it rolls the
    merge back, so a host can refuse an oversized or unauthorized response without leaving the merge applied.
    `complete(receipt)` validates and returns the exact final host reply inside that same rollback boundary,
    including the automatic commit id. `precondition()` rechecks a checked host's
    observed inputs before checks and again before writing. `finalize(receipt,
    write)` can prepare a private authenticated outcome through the same rollback
    writer, before the final response and ref publication. `migration_failed`
    may return an authenticated failed outcome only after verified rollback,
    while the authority and index locks remain held. Direct callers retain
    their existing exception and receipt contracts."""
    config_path = root / "client.config.json"
    settings = json.loads(config_path.read_text(encoding="utf-8"))
    governance = (settings.get("authoring") or {}).get("governance")
    if not governance:
        raise MergeRefused("this well declares no authoring.governance policy")
    try:
        signed = verify(token, secret).get("proposal")
    except TokenError as exc:
        raise MergeRefused(f"the proposal cannot be opened: {exc}") from exc
    # Staleness first: when main moves, the policy and ontology bindings move with it, and unseal() would
    # then report "cannot be opened" instead of the actionable "rebase required".
    if isinstance(signed, dict) and isinstance(signed.get("base"), dict) and isinstance(signed.get("branch"), dict):
        _refuse_stale(top, prefix, signed, main_ref)
    try:
        policy = load_policy(root, governance)
        proposal = unseal(token, secret, policy)
    except (TokenError, PolicyError) as exc:
        raise MergeRefused(f"the proposal cannot be opened: {exc}") from exc
    current = _refuse_stale(top, prefix, proposal, main_ref)
    _refuse_unapproved(proposal)
    try:
        layer_receipt = issue_receipt(proposal, policy, secret)
    except ReviewRefused as exc:
        raise MergeRefused(f"the proposal cannot be receipted: {exc}") from exc

    profile = settings.get("profile") or {}
    base_name, overlays = profile.get("base", "core"), list(profile.get("overlays") or ())
    layers = sorted({t["layer"] for t in proposal["tasks"]})
    paths = [f"profiles/{name}.json" for name in {*layers, base_name}] + [
        "brain-schema.json", "client.config.json", governance["path"], 'app/brain.json', 'app/brain-meta.json']
    if (settings.get('brain') or {}).get('store', 'json') in ('sqlite', 'both'):
        paths.append('app/brain.db')
    _refuse_dirty(top, [prefix + p for p in paths])

    checked = dict(proposal)
    if plan is not None:
        checked["migrationPlan"] = plan
    # The authority is backed up before the checks and the preview run: compiling the well for them can
    # open the adopted authority (#721), and a failure from here on must leave it exactly as it was.
    txn = Transaction(root)
    authority_file = _authority_file(root, settings)
    scratch = Path(tempfile.mkdtemp(prefix="ontology-merge-")).resolve()
    backup = None
    git_commit = None
    git_guard = None
    authority_lease = None
    migrating = False
    try:
        if authority_file is not None and authority_file.is_file():
            from authority_maintenance import AuthorityLease
            authority_lease = AuthorityLease(authority_file, exclusive=True)
            authority_lease.__enter__()
            backup = _backup_authority(authority_file, scratch)
        if precondition is not None:
            precondition()
        automatic = commit_mode(settings) == 'auto'
        if automatic or migration_failed is not None and backup is not None:
            git_guard = MergeCommit(top, current['commit'], identity_env=identity_env)
            if automatic:
                git_commit = git_guard
        report = checks.run_checks(top, checked, prefix=prefix, recipe=recipe)
        if report["status"] != "pass":
            failed = [f"{c['id']}: {c['summary']}" for c in report["checks"] if c["status"] == "fail"]
            raise MergeRefused("merge checks are blocked: " + "; ".join(failed))
        preview = previewer.preview(root, current["commit"], proposal["branch"]["commit"])
        preview_sha = propose._sha(preview)
        if precondition is not None:
            precondition()
        before_schema = txn.read("brain-schema.json") or b""
        classes = {n: _highest([t["semver"]["class"] for t in proposal["tasks"] if t["layer"] == n])
                   for n in layers}
        overall = _highest(classes.values())
        versions = OrderedDict()
        written = {}
        for name in layers:
            branch_text = propose._git(top, "show", f"{proposal['branch']['commit']}:{prefix}profiles/{name}.json")
            data = numeric_json.loads(branch_text, object_pairs_hook=OrderedDict)
            main_revision = current["layers"][name]["revision"]
            revision = max([rebase._bump(main_revision, classes[name]), data["revision"]], key=rebase._semver)
            versions[name] = {"from": main_revision, "to": revision}
            if revision != data["revision"]:
                data["revision"] = revision
                branch_text = _dump_like(branch_text, data)
            written[name] = branch_text
        core_text = written.get(base_name) or (root / "profiles" / f"{base_name}.json").read_text(encoding="utf-8")
        core = numeric_json.loads(core_text, object_pairs_hook=OrderedDict)
        if not core.get("registry"):
            raise MergeRefused(f"layer {base_name!r} declares no registry header, so there is no ontologyVersion to bump")
        old_version = core["registry"]["ontologyVersion"]
        core["registry"]["ontologyVersion"] = rebase._bump(old_version, overall)
        written[base_name] = _dump_like(core_text, core)
        for name, text in written.items():
            txn.write(f"profiles/{name}.json", text.encode("utf-8"))
        txn.write("brain-schema.json", _recompose(root, base_name, overlays).encode("utf-8"))
        after_schema = txn.read("brain-schema.json")
        _recompile(root, txn)

        migrating = True
        authority = _migrate_authority(root, settings, maintenance_lease=authority_lease)
        migrating = False

        policy_text = (root / governance["path"]).read_text(encoding="utf-8")
        document = json.loads(policy_text, object_pairs_hook=OrderedDict)
        pinned = []
        for resource in document["resources"]:
            if resource["kind"] == LAYER_KIND and Path(resource["id"]).stem in written:
                resource["sha256"] = _sha(txn.read(resource["id"]))
                pinned.append(resource["id"])
        policy_bytes = _dump_like(policy_text, document).encode("utf-8")
        txn.write(governance["path"], policy_bytes)
        settings_text = config_path.read_text(encoding="utf-8")
        pins = json.loads(settings_text, object_pairs_hook=OrderedDict)
        pins["authoring"]["governance"].update(sha256=_sha(policy_bytes), ontologySha256=_sha(after_schema))
        if authority and authority["bindingAfter"] != authority["bindingBefore"]:
            pins["brain"]["authority"]["binding"] = authority["bindingAfter"]
        txn.write("client.config.json", _dump_like(settings_text, pins).encode("utf-8"))
        load_policy(root, pins["authoring"]["governance"])  # the new pins must open the well

        receipt = OrderedDict(
            format=FORMAT, proposalId=proposal["id"], proposer=proposal["proposer"],
            reviewers=sorted({t["reviewer"] for t in proposal["tasks"]}),
            decisions=_task_decisions(proposal), reviews=proposal.get("reviews", []),
            semver=OrderedDict(**{"class": overall}, ontologyVersion={"from": old_version, "to":
                               core["registry"]["ontologyVersion"]}, layers=versions),
            base=proposal["base"], branch=proposal["branch"], previewSha256=preview_sha,
            ontologySha256=OrderedDict(before=_sha(before_schema), after=_sha(after_schema)),
            pinnedLayers=sorted(pinned), mergeChecks=report["status"],
            migrationPlanSha256=propose._sha(plan) if plan is not None else None,
            authority=authority, knowledgeReceipt=layer_receipt)
        try:
            resolutions = ontology_rebase_record.receipt_resolutions(root, proposal, secret)
        except TokenError as exc:
            raise MergeRefused(f"the rebase record cannot be opened: {exc}") from exc
        if resolutions is not None:  # #573: what the semantic rebase decided shaped this branch
            receipt["rebase"] = resolutions
        if proposal.get('threads'):
            receipt['threads'] = proposal['threads']
        text = json.dumps(receipt, indent=1, ensure_ascii=False) + "\n"
        directory = root / RECEIPT_DIR
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        txn.write(f"{RECEIPT_DIR}/{proposal['id']}.json", text.encode("utf-8"))
        os.chmod(root / RECEIPT_DIR / f"{proposal['id']}.json", 0o600)
        if before_return is not None:
            before_return(receipt)
        if git_commit is not None:
            receipt = OrderedDict(receipt, commit=git_commit.prepare(prefix, list(txn.originals), proposal['id'], layer_receipt))
            # The stored receipt must agree with the exact reply, including the
            # repository commit. Both are still inside the rollback boundary.
            txn.write(f"{RECEIPT_DIR}/{proposal['id']}.json",
                      (json.dumps(receipt, indent=1, ensure_ascii=False) + '\n').encode('utf-8'))
            git_commit.prepare_index()
        native = finalize(receipt, txn.write) if finalize is not None else receipt
        completed = complete(native) if complete is not None else native
        txn.verify()
        if git_commit is not None:
            # The existing writer-quiescence contract extends through ref
            # publication; this last file check is not a cross-writer fence.
            git_commit.accept()
    except BaseException as error:
        try:
            if git_commit is not None:
                git_commit.rollback()
        finally:
            try:
                txn.rollback()
            finally:
                if backup is not None:
                    _restore_authority(authority_file, backup)
        if (not migrating or not isinstance(error, Exception) or migration_failed is None
                or authority_lease is None or backup is None):
            raise
        from ontology_merge_rollback import verify_rollback
        def verified():
            return verify_rollback(root, txn, git_guard, authority_file, backup, authority_lease)
        proof = verified()
        completed = migration_failed(proof, verified)
    finally:
        try:
            if git_guard is not None:
                git_guard.close()
        finally:
            if authority_lease is not None:
                authority_lease.close()
            shutil.rmtree(scratch, ignore_errors=True)
    return completed


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("proposal", help="a sealed proposal file, or an id in _internal/ontology-proposals/")
    parser.add_argument("--main", default="HEAD", dest="main_ref", help="the ref the proposal merges into")
    parser.add_argument("--migration-plan", type=Path, help="the plan a major proposal needs "
                        "(schemas/ontology-migration-plan.schema.json)")
    parser.add_argument("--recipe", help="exact id@version for the brain-upgrade comparison")
    parser.add_argument("--root", type=Path, default=ROOT, help="the engine directory (default: this one)")
    args = parser.parse_args(argv)
    try:
        secret = os.environ.get("KNOWLEDGE_POLICY_SECRET")
        if not secret:
            raise MergeRefused("KNOWLEDGE_POLICY_SECRET is required to open a sealed proposal")
        top = Path(propose._git(args.root, "rev-parse", "--show-toplevel").strip())
        prefix = propose._git(args.root, "rev-parse", "--show-prefix").strip()
        plan = json.loads(args.migration_plan.read_text(encoding="utf-8")) if args.migration_plan else None
        receipt = merge(args.root, top, prefix, _resolve_token(args.root, args.proposal), secret,
                        main_ref=args.main_ref, plan=plan, recipe=args.recipe)
    except MergeRefused as exc:
        print(f"ontology-merge: refused: {exc}", file=sys.stderr)
        return 2
    except (propose.ProposalError, OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f"ontology-merge: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(receipt, indent=1, ensure_ascii=False))
    if "commit" in receipt:
        print(f"ontology-merge: committed {receipt['commit']}", file=sys.stderr)
    else:
        print(f"Knowledge-Receipt: {receipt['knowledgeReceipt']}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
