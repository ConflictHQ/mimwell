"""What ontology.rebase.apply leaves behind: the applied resolutions on a signed sidecar, and merge checks (#573).

The proposal schema is closed, so the per-resource resolutions of a semantic rebase cannot live on the sealed
proposal. They sit beside it, in `_internal/ontology-proposals/<id>.rebase.json`, signed like the proposal token
and like the pull request sidecar of ontology_proposal_pr.py, naming the proposal's binding so the record cannot be
moved to another proposal.

* check_rebased: the merge checks (ontology-merge-checks.run_checks) on the rebased layers. Committed rebases
  (`authoring.ontology.commit: auto`) are checked on the new branch commit; for the operator-commits mode the
  layers are committed under a scratch branch for the length of the check only, so the proposal's own branch never
  moves. A check that cannot run reports `unavailable` instead of raising.
* record_rebase: writes the sidecar. The same call serves both commit modes.
* finish_apply: the one call the host makes after a rebase: checks, then the record, returning the fields the
  reply carries (`resolutions`, `checks`, `rebaseRecord`).
  In operator mode it also writes the record under the id the rebased branch's proposal will get (the id is a hash
  of main's and the branch's registries), so the merge of that proposal finds it.
* receipt_resolutions: the stored resolutions as the merge receipt copies them, with `earlier` holding the
  rounds of any earlier rebase of the same proposal lineage (oldest first), so a proposal rebased more than once
  still shows every resolution that shaped its branch.

No clock and no randomness; the secret is the one the proposal token is signed with.
"""
from __future__ import annotations

from copy import deepcopy
import importlib.util
import os
import stat
import tempfile
from pathlib import Path

from knowledge_policy import fingerprint
from ontology_proposal_review import STORE_DIR, TokenError, binding, sign, verify

RECORD_FORMAT = "ontology-rebase-record/v1"
HERE = Path(__file__).resolve().parent


def _script(name: str, alias: str):
    spec = importlib.util.spec_from_file_location(alias, HERE / name)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _sidecar(root, proposal_id: str) -> Path:
    return Path(root) / STORE_DIR / f"{proposal_id}.rebase.json"


def summarize(checks: dict) -> dict:
    """The part of a merge-check report worth storing: overall status and one status per check."""
    summary = {"status": checks.get("status", "unavailable")}
    if "error" in checks:
        summary["error"] = str(checks["error"])[:300]
    summary["checks"] = [{"id": c["id"], "status": c["status"]} for c in checks.get("checks", [])]
    return summary


def check_rebased(top: Path, prefix: str, proposal: dict, report: dict, *, committed: bool,
                  recipe: str | None = None, main_ref: str | None = None) -> dict:
    """ontology-merge-checks.run_checks on the rebased layers of `report` (a rebase that has no conflicts)."""
    propose = _script("ontology-propose.py", "ontology_propose_for_rebase_record")
    rebase = _script("ontology-rebase.py", "ontology_rebase_for_rebase_record")
    checks = _script("ontology-merge-checks.py", "ontology_merge_checks_for_rebase_record")
    branch = proposal["branch"]["ref"]
    scratch = None
    try:
        if not committed:
            scratch = f"rebase-check-{proposal['id']}"
            propose._git(top, "branch", "-f", scratch, proposal["branch"]["commit"])
            rebase.commit_layers(top, scratch, proposal["branch"]["commit"], main_ref or "HEAD", report, prefix=prefix)
            branch = scratch
        built = propose.build_proposal(top, main_ref or "HEAD", branch, prefix=prefix)
        return checks.run_checks(top, built, prefix=prefix, recipe=recipe)
    except (ValueError, OSError) as exc:
        return {"status": "unavailable", "error": f"checks did not run: {exc}"}
    finally:
        if scratch is not None:
            propose._git(top, "branch", "-D", scratch)


def _round(record: dict) -> dict:
    return {k: record[k] for k in ("mode", "main", "resolutions", "resolutionsWire", "rebasedFrom", "earlier", "previousProposal") if k in record}


def _write_record(path: Path, raw: bytes, mode: int = 0o600) -> None:
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=".proposal-rebase-")
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), mode)
            stream.write(raw)
        os.replace(temporary, path)
    except BaseException:
        if os.path.exists(temporary):
            os.unlink(temporary)
        raise


def record_rebase(root, proposal: dict, secret: str, report: dict, checks: dict, *, mode: str,
                  rebased_from: str | None = None, earlier: list | None = None, previous_proposal: dict | None = None) -> dict:
    """Write the signed sidecar of `proposal`. `rebased_from` names the proposal a re-sealed one came from;
    `earlier` lists the rounds of earlier rebases of the same lineage, oldest first. A `proposal` that is only
    {"id": ...} is a proposal not made yet: its record has no binding and is held to its id alone."""
    payload = {"format": RECORD_FORMAT, "proposal": proposal["id"],
               "binding": fingerprint(binding(proposal)) if "tasks" in proposal else None,
               "mode": mode, "main": report["main"]["commit"], "rebasedRegistrySha256":
               report["rebased"]["registrySha256"], "status": report["status"],
               "resolutions": dict(report.get("resolutions") or {}), "checks": summarize(checks)}
    if "resolutionsWire" in report:
        payload["resolutionsWire"] = report["resolutionsWire"]
    if previous_proposal is not None:
        payload["previousProposal"] = {"proposalSha256": fingerprint(previous_proposal),
                                       "proposal": deepcopy(previous_proposal)}
    if rebased_from:
        payload["rebasedFrom"] = rebased_from
    if earlier:
        payload["earlier"] = list(earlier)
    _write_record(_sidecar(root, proposal["id"]), (sign(payload, secret) + "\n").encode("utf-8"))
    return payload


def read_record(root, proposal: dict, secret: str) -> dict | None:
    """The rebase record of `proposal`, None when it has none; TokenError when the record is not its own."""
    path = _sidecar(root, proposal["id"])
    if not path.exists():
        return None
    record = verify(path.read_text().strip(), secret)
    if (record.get("format") != RECORD_FORMAT or record.get("proposal") != proposal["id"]
            or (record.get("binding") is not None and record["binding"] != fingerprint(binding(proposal)))):
        raise TokenError("rebase record does not belong to this proposal")
    return record


def finish_apply(root, top: Path, prefix: str, proposal: dict, secret: str, report: dict, *, mode: str,
                 resealed: dict | None = None, recipe: str | None = None, before_store=None, after_store=None,
                 main_ref: str | None = None, workspace=False) -> dict:
    """After ontology.rebase.apply: run the merge checks on the rebased layers and record the resolutions.

    `proposal` is the sealed proposal that was rebased; `resealed` is the fresh proposal the auto-commit mode
    sealed against the new branch commit (it is the one that gets merged, so it carries the record too).
    Returns the fields the reply adds: resolutions, checks (the full merge-check report) and rebaseRecord.
    The host holds the proposal-directory lock. Its before_store callback validates the complete reply and
    access before any record is written. An after_store refusal restores every replaced record."""
    checks = ({"status": "unavailable", "error": "Run native checks from the rebased proposal."} if workspace else
              check_rebased(top, prefix, proposal, report, committed=resealed is not None, recipe=recipe, main_ref=main_ref))
    prior = read_record(root, proposal, secret)  # a second rebase must not erase the first one's resolutions
    earlier = (list(prior.get("earlier", [])) + [_round(prior)]) if prior else []
    result = {"resolutions": dict(report.get("resolutions") or {}), "checks": checks,
              "rebaseRecord": proposal["id"]}
    if before_store is not None:
        before_store(result)
    same_id = resealed is not None and resealed['id'] == proposal['id']
    targets = [(resealed if same_id else proposal, prior.get("rebasedFrom") if prior else None)]
    if resealed is not None and not same_id:
        targets.append((resealed, proposal["id"]))
    elif resealed is None and not workspace:  # legacy IDs do not include the future commit
        predicted = _script("ontology-propose.py", "ontology_propose_for_rebase_record")._sha(
            [report["main"]["registrySha256"], report["rebased"]["registrySha256"]])[:16]
        if predicted != proposal["id"]:
            targets.append(({"id": predicted}, proposal["id"]))
    paths = [_sidecar(root, target["id"]) for target, _ in targets]
    previous = {path: (path.read_bytes(), stat.S_IMODE(path.stat().st_mode)) if path.exists() else None
                for path in paths}
    try:
        for target, rebased_from in targets:
            record_rebase(root, target, secret, report, checks, mode=mode, rebased_from=rebased_from, earlier=earlier,
                          previous_proposal=proposal if same_id and fingerprint(proposal) != fingerprint(resealed) else None)
        if after_store is not None:
            after_store(result)
    except BaseException:
        for path, stored in previous.items():
            if stored is None:
                path.unlink(missing_ok=True)
            else:
                _write_record(path, *stored)
        raise
    return result


def receipt_resolutions(root, proposal: dict, secret: str) -> dict | None:
    """What the merge receipt copies: the stored resolutions of `proposal`, None when it was never rebased."""
    record = read_record(root, proposal, secret)
    if record is None:
        return None
    return {k: record[k] for k in ("mode", "main", "resolutions", "resolutionsWire", "rebasedFrom", "earlier", "previousProposal") if k in record}
