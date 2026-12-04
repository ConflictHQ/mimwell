"""Host verbs over sealed ontology proposals: list, inspect, review (#570), and ontology branching (#575).

Proposals are tokens (ontology_proposal_review.seal) kept one per file under the operations root's
private `_internal/ontology-proposals/<id>.json`. The host registers a verb per actor under an
authority's `grants` (host format v13); that grant is the manage-ontology capability
(docs/design/adr-well-access-model.md). A request never names the reviewer, the policy or the secret:
the reviewer is the host's authenticated actor, the policy is loaded from the well's
`authoring.governance` pin, and the signing secret is KNOWLEDGE_POLICY_SECRET in the host's environment.

The branching verbs (host v14, request and response v16) wrap the scripts on main and re-implement none of
them: ontology.diff and ontology.proposal.create over ontology-propose.py, ontology.checks.status over
ontology-merge-checks.py, ontology.preview.run over ontology-preview.py, ontology.branch.list and
ontology.branch.create over git, ontology.rebase.status and ontology.rebase.apply over ontology-rebase.py (#573),
ontology.merge over ontology-merge.py (#574), ontology.preview.status over the proposal's sealed commits.
A request names refs or a stored proposal and never the proposer, the policy or the secret.

Evidence kept with a proposal (#571, #572): the merge-check report (written when the proposal is created and
whenever ontology.checks.status runs, returned by ontology.proposal.inspect as `checks`) and the preview report
(attached by ontology.preview.run, returned by ontology.preview.status as `preview`, removed by
ontology.preview.drop). Both sit on signed sidecars `_internal/ontology-proposals/<id>.checks.json` and
`<id>.preview.json`, not inside the sealed proposal: the token binds the diff, and evidence is recomputed and
replaced or dropped, so it must change without invalidating a review. Each sidecar is signed like the token and
names the proposal's binding, so it cannot be moved to another proposal. Evidence grants nothing: approval stays
the reviewers' decision on the sealed tasks.
"""
from __future__ import annotations

import fcntl
import importlib.util
import json
import os
import re
import stat
import tempfile
from pathlib import Path

from context_bundle import encode
from knowledge_policy import PolicyError, fingerprint, load_policy, timestamp
from knowledge_store import StoreError, encoded
from ontology_proposal_review import (MAX_TOKEN, PROPOSAL_KIND, STORE_DIR, TOKEN_VERSION, ReviewRefused, TokenError, binding,
                                      discuss, issue_receipt, prepare, review, seal, sign, unseal, verify, write_token)
from private_paths import private_path

ARGUMENTS = {
    "ontology.proposal.list": ("limit",),
    "ontology.proposal.inspect": ("proposal",),
    "ontology.proposal.review": ("proposal", "expectedProposalSha256", "decision", "task", "reason"),
}
BRANCHING_ARGUMENTS = {
    "ontology.branch.list": ("limit",),
    "ontology.diff": ("base", "branch"),
    "ontology.proposal.create": ("base", "branch"),
    "ontology.proposal.comment": ("proposal", "expectedProposalSha256", "task", "reason"),
    "ontology.checks.status": ("proposal", "recipe"),
    "ontology.preview.run": ("proposal",),
    "ontology.branch.create": ("base", "branch"),
    "ontology.preview.status": ("proposal",),
    "ontology.preview.drop": ("proposal",),
    "ontology.rebase.status": ("proposal",),
    "ontology.rebase.apply": ("proposal", "resolutions"),
    "ontology.merge": ("proposal", "expectedProposalSha256", "migrationPlan", "recipe"),
}
MAX_DOCUMENT = 262144
EVIDENCE_FORMAT = "ontology-proposal-evidence/v1"
REQUEST_V15, REQUEST_V16 = "knowledge-operation-request/v15", "knowledge-operation-request/v16"
SECRET_ENV = "KNOWLEDGE_POLICY_SECRET"
PROPOSAL_ID = re.compile(r"[a-f0-9]{16}")
SHA = re.compile(r"[0-9a-f]{64}")
REF = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,199}")
RECIPE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}@[0-9]+\.[0-9]+\.[0-9]+")


def _text(value, limit):
    return isinstance(value, str) and 1 <= len(value) <= limit


def _ref(value):
    return isinstance(value, str) and REF.fullmatch(value) is not None and ".." not in value and "//" not in value


def _document(value):
    return value is None or isinstance(value, dict) and len(json.dumps(value)) <= MAX_DOCUMENT


def _recipe(value):
    return value is None or isinstance(value, str) and RECIPE.fullmatch(value) is not None


def validate_arguments(operation, args, fmt=REQUEST_V15):
    verbs = ARGUMENTS | BRANCHING_ARGUMENTS if fmt == REQUEST_V16 else ARGUMENTS
    if operation not in verbs or not isinstance(args, dict) or set(args) != set(verbs[operation]):
        raise StoreError("Invalid ontology proposal request")
    if operation in BRANCHING_ARGUMENTS:
        return _validate_branching(operation, args)
    if operation == "ontology.proposal.list":
        if type(args["limit"]) is not int or not 1 <= args["limit"] <= 100:
            raise StoreError("Invalid ontology proposal limit")
        return
    if not isinstance(args["proposal"], str) or not PROPOSAL_ID.fullmatch(args["proposal"]):
        raise StoreError("Invalid ontology proposal identity")
    if operation == "ontology.proposal.review":
        if (not isinstance(args["expectedProposalSha256"], str) or not SHA.fullmatch(args["expectedProposalSha256"])
                or args["decision"] not in ("approve", "reject", "comment")
                or not (args["task"] is None or _text(args["task"], 2000)) or not _text(args["reason"], 2000)):
            raise StoreError("Invalid ontology proposal review")


def _validate_branching(operation, args):
    if operation == "ontology.branch.list":
        if type(args["limit"]) is not int or not 1 <= args["limit"] <= 100:
            raise StoreError("Invalid ontology branch limit")
    elif operation in ("ontology.diff", "ontology.proposal.create", "ontology.branch.create"):
        if not _ref(args["base"]) or not _ref(args["branch"]):
            raise StoreError("Invalid ontology ref")
    elif not isinstance(args["proposal"], str) or not PROPOSAL_ID.fullmatch(args["proposal"]):
        raise StoreError("Invalid ontology proposal identity")
    elif operation == "ontology.proposal.comment":
        if (not isinstance(args["expectedProposalSha256"], str) or not SHA.fullmatch(args["expectedProposalSha256"])
                or not (args["task"] is None or _text(args["task"], 2000)) or not _text(args["reason"], 2000)):
            raise StoreError("Invalid ontology proposal comment")
    elif operation == "ontology.checks.status":
        if not _recipe(args["recipe"]):
            raise StoreError("Invalid ontology recipe")
    elif operation == "ontology.rebase.apply":
        if not _document(args["resolutions"]):
            raise StoreError("Invalid ontology rebase resolutions")
    elif operation == "ontology.merge":
        if (not isinstance(args["expectedProposalSha256"], str) or not SHA.fullmatch(args["expectedProposalSha256"])
                or not _document(args["migrationPlan"]) or not _recipe(args["recipe"])):
            raise StoreError("Invalid ontology merge")


def _policy(root):
    try:
        config = json.loads((Path(root) / "client.config.json").read_text())
        governance = config.get("authoring", {}).get("governance")
        if not governance:
            raise StoreError("This well declares no governance policy")
        return load_policy(root, governance)
    except (OSError, ValueError, PolicyError) as exc:
        raise StoreError("Governance policy is unavailable") from exc


def _secret():
    secret = os.environ.get(SECRET_ENV)
    if not secret:
        raise StoreError(f"{SECRET_ENV} is required to open ontology proposals")
    return secret


def _directory(root):
    """The private store directory, each component operator-owned, not a symlink, mode 0700."""
    path = Path(root)
    for part in Path(STORE_DIR).parts:
        path = path / part
        info = path.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise StoreError("Operations state requires private operator-owned paths")
    return path


def _read(root, proposal_id, policy, secret):
    path = private_path(Path(root), f"{STORE_DIR}/{proposal_id}.json")
    try:
        proposal = unseal(path.read_text().strip(), secret, policy)
    except (OSError, TokenError) as exc:
        raise StoreError("Ontology proposal is unavailable or invalid") from exc
    if proposal.get("id") != proposal_id:
        raise StoreError("Ontology proposal is unavailable or invalid")
    return proposal


def _read_signed(root, proposal_id, secret):
    """The proposal as _read, minus the check against the current policy.

    For the verbs that must still answer after main moved, when unseal() can only say "propose again":
    ontology.preview.status, ontology.rebase.* and the staleness check of ontology.merge.
    """
    path = private_path(Path(root), f"{STORE_DIR}/{proposal_id}.json")
    try:
        payload = verify(path.read_text().strip(), secret)
    except (OSError, TokenError) as exc:
        raise StoreError("Ontology proposal is unavailable or invalid") from exc
    proposal = payload.get("proposal")
    if (payload.get("version") != TOKEN_VERSION or payload.get("kind") != PROPOSAL_KIND
            or not isinstance(proposal, dict) or payload.get("binding") != binding(proposal)
            or proposal.get("id") != proposal_id):
        raise StoreError("Ontology proposal is unavailable or invalid")
    return proposal


def _receipt(proposal, policy, secret):
    return issue_receipt(proposal, policy, secret) if proposal["status"] == "approved" else None


def _evidence_path(root, proposal_id, kind):
    return Path(root) / STORE_DIR / f"{proposal_id}.{kind}.json"


EVIDENCE_LIST_CAP = 20


def _bounded(body):
    """A merge-check report with each check's `details` and `records` lists cut to EVIDENCE_LIST_CAP entries, the
    cut ones counted in the check's `summary`, so a proposal that breaks many records still leaves a readable sidecar."""
    checks = []
    for check in body.get("checks", []):
        check = dict(check)
        for key in ("details", "records"):
            if isinstance(check.get(key), list) and len(check[key]) > EVIDENCE_LIST_CAP:
                cut = len(check[key]) - EVIDENCE_LIST_CAP
                check["summary"] = f"{check.get('summary', '')} ({cut} more {key} not kept)"
                check[key] = check[key][:EVIDENCE_LIST_CAP]
        checks.append(check)
    return {**body, "checks": checks}


def _store_evidence(root, proposal, secret, kind, body):
    """Write `body` on the signed sidecar `<id>.<kind>.json` of `proposal`, replacing an earlier one. A sidecar
    that _load_evidence could not read back (over MAX_TOKEN) is never written: a checks report is bounded, any
    other body is refused."""
    def signed(content):
        payload = {"format": EVIDENCE_FORMAT, "kind": kind, "proposal": proposal["id"],
                   "binding": fingerprint(binding(proposal)), "body": content}
        return sign(payload, secret)
    token = signed(body)
    if len(token) > MAX_TOKEN and kind == "checks" and isinstance(body, dict):
        token = signed(_bounded(body))
    if len(token) > MAX_TOKEN:
        raise StoreError(f"Ontology proposal {kind} is too large to keep ({len(token)} characters, "
                         f"at most {MAX_TOKEN})")
    path = _directory(root) / f"{proposal['id']}.{kind}.json"
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=f".proposal-{kind}-")
    try:
        with os.fdopen(fd, "w") as stream:
            stream.write(token + "\n")
        os.replace(temporary, path)
    except BaseException:
        if os.path.exists(temporary):
            os.unlink(temporary)
        raise


def _load_evidence(root, proposal, secret, kind):
    """The body stored by _store_evidence, None when there is none; StoreError when the sidecar is not this
    proposal's or its signature does not hold."""
    path = _evidence_path(root, proposal["id"], kind)
    if not path.exists():
        return None
    try:
        payload = verify(path.read_text().strip(), secret)
    except (OSError, TokenError) as exc:
        raise StoreError(f"Ontology proposal {kind} is unavailable or invalid") from exc
    if (payload.get("format") != EVIDENCE_FORMAT or payload.get("kind") != kind
            or payload.get("proposal") != proposal["id"] or payload.get("binding") != fingerprint(binding(proposal))):
        raise StoreError(f"Ontology proposal {kind} is unavailable or invalid")
    return payload["body"]


def _summary(proposal_id, proposal):
    return {"id": proposal_id, "valid": True, "status": proposal["status"], "proposer": proposal["proposer"],
            "base": proposal["base"]["ref"], "branch": proposal["branch"]["ref"], "tasks": len(proposal["tasks"]),
            "proposalSha256": fingerprint(proposal)}


def _script(name, alias):
    spec = importlib.util.spec_from_file_location(alias, Path(__file__).resolve().parent / name)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _repository(root):
    """The ontology-propose module with the git top level and the engine's prefix inside it."""
    propose = _script("ontology-propose.py", "ontology_propose_for_host")
    try:
        return (propose, Path(propose._git(root, "rev-parse", "--show-toplevel").strip()),
                propose._git(root, "rev-parse", "--show-prefix").strip())
    except ValueError as exc:
        raise StoreError("The operations root is not a git working tree") from exc


def _refused(exc):
    return StoreError(f"Ontology operation refused: {exc}")


def github_client():
    """The GitHub client for review: pr. Tests replace this with a fake; nothing else calls GitHub."""
    from ontology_proposal_pr import GhClient
    return GhClient()


def _review_mode(root):
    try:
        config = json.loads((Path(root) / "client.config.json").read_text())
    except (OSError, ValueError) as exc:
        raise StoreError("Governance policy is unavailable") from exc
    return (config.get("authoring", {}).get("ontology") or {}).get("review", "direct")


def _checked(root, top, prefix, proposal, secret, recipe=None, *, before_store=None):
    """The merge checks of a stored proposal, kept on its sidecar (#571) and returned. A run that cannot finish
    is reported as `unavailable` and not kept: the proposal is already stored, and the checks are advice."""
    checks = _script("ontology-merge-checks.py", "ontology_merge_checks_for_host_store")
    try:
        report = checks.run_checks(top, proposal, prefix=prefix, recipe=recipe)
    except Exception as exc:  # noqa: BLE001 - see above
        return {"status": "unavailable", "error": f"checks did not run: {exc}"}
    if before_store is not None:
        before_store()  # Revocation is not an advisory compiler failure.
    try:
        _store_evidence(root, proposal, secret, "checks", report)
    except StoreError as exc:
        return {"status": "unavailable", "error": f"checks ran but were not kept: {exc}"}
    return report


def _open_pull_request(root, top, prefix, proposal, secret, report):
    from ontology_proposal_pr import PullRequestError, open_pull_request, repository_of
    propose = _script("ontology-propose.py", "ontology_propose_for_host_pr")
    try:
        repo = repository_of(propose._git(top, "remote", "get-url", "origin"))
        open_pull_request(root, proposal, secret, github_client(), repo, report)
    except (PullRequestError, ValueError, OSError) as exc:
        raise StoreError(f"Proposal stored, but its pull request was not opened: {exc}") from exc


def _create(root, args, *, actor, policy, secret, commit, workspace_commits=None, review_mode=None):
    propose, top, prefix = _repository(root)
    store = Path(root) / STORE_DIR
    store.mkdir(mode=0o700, parents=True, exist_ok=True)
    for path in (store.parent, store):
        path.chmod(0o700)
    lock = os.open(_directory(root), os.O_RDONLY)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            built = propose.build_proposal(top, args["base"], args["branch"], prefix=prefix,
                                            exact_numbers=workspace_commits is not None)
            if workspace_commits is not None:
                if (built["base"]["commit"], built["branch"]["commit"]) != workspace_commits:
                    raise StoreError("Workspace revisions changed; inspect them again")
                if not built["tasks"]:
                    raise StoreError("The branch has no ontology changes to review")
                # Different branches can deliver byte-identical registries.
                built["id"] = _workspace_proposal_id(built)
            prepared = prepare(top, built, policy, actor, prefix=prefix)
        except (ValueError, OSError) as exc:
            raise _refused(exc) from exc
        mode = review_mode if review_mode is not None else _review_mode(root)
        if (_directory(root) / f"{prepared['id']}.json").exists():
            if workspace_commits is not None and mode == "direct":
                stored = _read(root, prepared["id"], policy, secret)
                if binding(stored) != binding(prepared):
                    raise StoreError("An ontology proposal for this workspace revision already exists")
                native = {"format": "ontology-proposal-inspection/v1", "proposal": stored,
                          "proposalSha256": fingerprint(stored), "receipt": _receipt(stored, policy, secret)}
                commit(native)
                return native
            return _reopen_pull_request(root, top, prefix, prepared, policy, secret, commit, mode=mode)
        native = {"format": "ontology-proposal-inspection/v1", "proposal": prepared,
                  "proposalSha256": fingerprint(prepared), "receipt": None}
        commit(native)
        write_token(root, prepared["id"], seal(prepared, policy, secret))
        if workspace_commits is not None and mode != "pr":
            return native
        report = _checked(root, top, prefix, prepared, secret, before_store=lambda: commit(native))
        if mode == "pr":  # authoring.ontology.review (#570); the proposal is stored either way
            commit(native)
            _open_pull_request(root, top, prefix, prepared, secret, report)
        return native
    finally:
        os.close(lock)


def _workspace_proposal_id(built):
    return fingerprint([built["base"], built["branch"]])[:16]


def _reopen_pull_request(root, top, prefix, prepared, policy, secret, commit, *, mode):
    """Retry of ontology.proposal.create after a failed PR open: the stored proposal gets its pull request when
    review is `pr` and it has none. Anything else is the old refusal, so a proposal is never replaced or opened twice."""
    from ontology_proposal_pr import read_pull_request
    exists = StoreError("An ontology proposal for these two refs already exists")
    if mode != "pr":
        raise exists
    stored = _read(root, prepared["id"], policy, secret)
    try:
        if read_pull_request(root, stored, secret) is not None:
            raise exists
    except TokenError as exc:
        raise exists from exc
    native = {"format": "ontology-proposal-inspection/v1", "proposal": stored,
              "proposalSha256": fingerprint(stored), "receipt": None}
    commit(native)
    report = _checked(root, top, prefix, stored, secret, before_store=lambda: commit(native))
    commit(native)
    _open_pull_request(root, top, prefix, stored, secret, report)
    return native


def _preview_status(propose, top, proposal, attached=None):
    """Whether the refs still sit at the commits the proposal sealed, so the preview shows the branch as it stands,
    and the preview report attached to the proposal (#572), None when there is none."""
    sides = {}
    for side in ("base", "branch"):
        ref, recorded = proposal[side]["ref"], proposal[side]["commit"]
        try:
            current = propose._git(top, "rev-parse", "--verify", f"{ref}^{{commit}}").strip()
        except ValueError:
            current = None
        sides[side] = {"ref": ref, "recorded": recorded, "current": current}
    status = ("missing" if None in (sides["base"]["current"], sides["branch"]["current"]) else
              "current" if all(s["current"] == s["recorded"] for s in sides.values()) else "stale")
    return {"format": "ontology-preview-status/v1", "proposalId": proposal["id"], "status": status, **sides,
            "preview": attached}


def _rebase(top, prefix, operation, args, proposal):
    """ontology-rebase.py from the proposal's sealed base and branch onto HEAD, where ontology.merge lands it."""
    rebase = _script("ontology-rebase.py", "ontology_rebase_for_host")
    apply = operation == "ontology.rebase.apply"
    resolutions = rebase.parse_resolutions(args["resolutions"]) if apply and args["resolutions"] is not None else None
    report = rebase.rebase(top, proposal["base"]["commit"], "HEAD", proposal["branch"]["commit"], prefix=prefix,
                           resolutions=resolutions)
    if not apply:
        return {k: v for k, v in report.items() if k != "layers"}
    if report["status"] == "conflicts":
        raise StoreError("Ontology rebase has unresolved conflicts: " + ", ".join(c["id"] for c in report["conflicts"]))
    return dict(report)


def _rebase_apply_auto(root, top, prefix, args, proposal, report, *, actor, policy, secret, commit, complete,
                       target_ref=None, workspace_identity=None, rebase_kernel=None):
    """`authoring.ontology.commit: auto`: commit the rebased layers onto the proposal's branch and seal a
    fresh proposal against the new branch commit (#570's prepare and seal). Every task is back in review.
    The branch, fresh token and rebase evidence roll back together if persistence or final validation fails."""
    propose = _script("ontology-propose.py", "ontology_propose_for_rebase_host")
    rebase = rebase_kernel or _script("ontology-rebase.py", "ontology_rebase_for_commit_host")
    branch = proposal["branch"]["ref"]
    if workspace_identity is not None:
        branch = "refs/heads/" + branch.removeprefix("refs/heads/")
    lock = os.open(_directory(root), os.O_RDONLY)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        projected = {k: v for k, v in report.items() if k != "layers"}
        commit(projected)  # Revalidate before moving a ref; the complete reply is checked before persistence below.
        done = rebase.commit_layers(top, branch, proposal["branch"]["commit"], target_ref or "HEAD", report,
                                    prefix=prefix, identity_env=workspace_identity, exact_numbers=workspace_identity is not None)
        created_token = None
        replaced_token = None
        completed = None
        try:
            built = propose.build_proposal(top, report["main"]["commit"] if target_ref else "HEAD", branch, prefix=prefix,
                                            exact_numbers=workspace_identity is not None)
            if target_ref:
                built["base"]["ref"] = target_ref
            if workspace_identity is not None:
                built["id"] = _workspace_proposal_id(built)
            prepared = prepare(top, built, policy, actor, prefix=prefix)
            task_ids = {task['id'] for task in prepared['tasks']}
            remaining_threads = [thread for thread in proposal.get('threads', []) if thread['task'] in task_ids]
            if remaining_threads:
                prepared['threads'] = remaining_threads

            def native_result(recorded):
                return {**projected, **recorded, "commit": done,
                        "resealed": {"proposal": prepared["id"], "proposalSha256": fingerprint(prepared)}}

            def before_store(recorded):
                nonlocal created_token, replaced_token
                commit(native_result(recorded))
                token_path = _directory(root) / f"{prepared['id']}.json"
                if token_path.exists():
                    existing = _read_signed(root, prepared['id'], secret)
                    if fingerprint(existing) == fingerprint(prepared):
                        return
                    if prepared['id'] != proposal['id'] or fingerprint(existing) != fingerprint(proposal):
                        raise StoreError("A different proposal already occupies the rebased proposal ID")
                    # Semantic IDs do not include Git commits or review state. A
                    # new Git basis may reuse this ID; preserve the old token for
                    # rollback while replacing its stale commits and reviews.
                    replaced_token = (token_path, token_path.read_bytes(), stat.S_IMODE(token_path.stat().st_mode))
                else:
                    created_token = token_path
                token = seal(prepared, policy, secret)
                if len(token) > MAX_TOKEN:
                    raise StoreError('The rebased proposal exceeds the native token limit')
                write_token(root, prepared["id"], token)

            def after_store(recorded):
                nonlocal completed
                completed = complete(native_result(recorded))

            _rebase_record().finish_apply(root, top, prefix, proposal, secret, report, mode="auto",
                resealed=prepared, before_store=before_store, after_store=after_store,
                main_ref=report["main"]["commit"] if target_ref else None, workspace=workspace_identity is not None)
        except BaseException:
            if replaced_token is not None:
                _rebase_record()._write_record(*replaced_token)
            if created_token is not None:
                created_token.unlink(missing_ok=True)
            if done["changed"]:
                rebase.restore_branch(top, branch, done["commit"], done["previous"])
            raise
    finally:
        os.close(lock)
    return completed


def _rebase_apply_operator(root, top, prefix, proposal, report, *, secret, commit, complete, target_ref=None, workspace=False):
    lock = os.open(_directory(root), os.O_RDONLY)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if target_ref is not None:
            commit(report)
        completed = None

        def after_store(recorded):
            nonlocal completed
            completed = complete({**report, **recorded})

        _rebase_record().finish_apply(root, top, prefix, proposal, secret, report, mode="operator",
            before_store=lambda recorded: commit({**report, **recorded}), after_store=after_store,
            main_ref=report["main"]["commit"] if target_ref else None, workspace=workspace)
        return completed
    finally:
        os.close(lock)


def _rebase_record():
    import ontology_rebase_record
    return ontology_rebase_record


def _commit_mode(root):
    settings = json.loads((Path(root) / "client.config.json").read_text(encoding="utf-8"))
    mode = ((settings.get("authoring") or {}).get("ontology") or {}).get("commit", "operator")
    if mode not in ("operator", "auto"):
        raise StoreError("authoring.ontology.commit must be 'operator' or 'auto'")
    return mode


def _create_branch(root, args, *, commit):
    propose, top, _ = _repository(root)
    try:
        propose._git(top, "check-ref-format", "--branch", args["branch"])
        base = propose._git(top, "rev-parse", "--verify", f"{args['base']}^{{commit}}").strip()
    except (ValueError, OSError) as exc:
        raise _refused(exc) from exc
    native = {"format": "ontology-branch-create/v1", "base": args["base"],
              "branch": {"ref": args["branch"], "commit": base}}
    commit(native)
    try:
        propose._git(top, "branch", "--no-track", args["branch"], base)
    except (ValueError, OSError) as exc:  # git refuses an existing branch
        raise _refused(exc) from exc
    return native


def _merge(root, args, *, secret, guard, commit, complete):
    """Run the merger and finalize its exact reply inside the native rollback boundary."""
    propose, top, prefix = _repository(root)
    merger = _script("ontology-merge.py", "ontology_merge_for_host")
    lock = os.open(_directory(root), os.O_RDONLY)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if fingerprint(_read_signed(root, args["proposal"], secret)) != args["expectedProposalSha256"]:
            raise StoreError("Ontology proposal changed; inspect it again before merging")
        token = private_path(Path(root), f"{STORE_DIR}/{args['proposal']}.json").read_text().strip()
        guard()
        try:
            return merger.merge(Path(root), top, prefix, token, secret, main_ref="HEAD",
                                plan=args["migrationPlan"], recipe=args["recipe"], before_return=commit,
                                complete=complete)
        except (ValueError, OSError) as exc:
            raise _refused(exc) from exc
    finally:
        os.close(lock)


def _branching(root, operation, args, *, policy, secret, commit, actor=None, complete=None, workspace=False):
    complete = complete if complete is not None else lambda native: native
    propose, top, prefix = _repository(root)
    try:
        if operation == "ontology.branch.list":
            rows = propose._git(top, "for-each-ref", "--sort=refname", "--format=%(refname:short) %(objectname)",
                                "refs/heads").splitlines()[:args["limit"]]
            return {"format": "ontology-branch-list/v1",
                    "branches": [{"ref": r.split(" ")[0], "commit": r.split(" ")[1]} for r in rows]}
        if operation == "ontology.diff":
            return {"format": "ontology-diff/v1",
                    "proposal": propose.build_proposal(top, args["base"], args["branch"], prefix=prefix)}
        if operation in ("ontology.preview.status", "ontology.preview.drop"):
            signed = (_read(root, args["proposal"], policy, secret) if workspace
                      else _read_signed(root, args["proposal"], secret))
            if operation == "ontology.preview.drop":  # the preview is evidence only: dropping it changes no review
                native = _preview_status(propose, top, signed)
                commit(native)
                _evidence_path(root, signed["id"], "preview").unlink(missing_ok=True)
                return native
            return _preview_status(propose, top, signed, _load_evidence(root, signed, secret, "preview"))
        if operation in ("ontology.rebase.status", "ontology.rebase.apply"):
            signed = _read_signed(root, args["proposal"], secret)
            report = _rebase(top, prefix, operation, args, signed)
            if operation == "ontology.rebase.apply" and _commit_mode(root) == "auto":
                return _rebase_apply_auto(root, top, prefix, args, signed, report, actor=actor, policy=policy,
                                          secret=secret, commit=commit, complete=complete)
            if operation == "ontology.rebase.apply":  # operator-commits: the layers are returned, the record is stored
                return _rebase_apply_operator(root, top, prefix, signed, report, secret=secret,
                                              commit=commit, complete=complete)
            return report
        proposal = _read(root, args["proposal"], policy, secret)
        if operation == "ontology.checks.status":
            checks = _script("ontology-merge-checks.py", "ontology_merge_checks_for_host")
            report = checks.run_checks(top, proposal, prefix=prefix, recipe=args["recipe"])
            commit(report)
            _store_evidence(root, proposal, secret, "checks", report)
            return report
        preview = _script("ontology-preview.py", "ontology_preview_for_host")
        report = preview.preview(Path(root), proposal["base"]["commit"], proposal["branch"]["commit"])
        report["proposalId"] = proposal["id"]
        commit(report)
        _store_evidence(root, proposal, secret, "preview", {"sha256": propose._sha(report), "report": report})
        return report
    except (ValueError, OSError) as exc:
        raise _refused(exc) from exc


def execute(root, operation, args, *, actor, policy, secret, commit, complete=None, workspace=False, include_workspace_checks=False):
    if operation in BRANCHING_ARGUMENTS:
        return _branching(root, operation, args, policy=policy, secret=secret, commit=commit, actor=actor,
                          complete=complete, workspace=workspace)
    if operation == "ontology.proposal.list":
        try:
            names = sorted(p.name[:-5] for p in _directory(root).iterdir()
                           if PROPOSAL_ID.fullmatch(p.name[:-5]) and p.name.endswith(".json"))[:args["limit"]]
        except FileNotFoundError:
            # An enrolled well can have no proposal store before its first proposal.
            # Listing it must not initialize private state.
            names = []
        rows = []
        for name in names:
            try:
                rows.append(_summary(name, _read(root, name, policy, secret)))
            except StoreError:
                rows.append({"id": name, "valid": False})
        return {"format": "ontology-proposal-list/v1", "proposals": rows}
    if operation == "ontology.proposal.inspect":
        proposal = _read(root, args["proposal"], policy, secret)
        return {"format": "ontology-proposal-inspection/v1", "proposal": proposal,
                "proposalSha256": fingerprint(proposal), "receipt": _receipt(proposal, policy, secret),
                "checks": _load_evidence(root, proposal, secret, "checks") if not workspace or include_workspace_checks else None}
    return None


def _review(root, args, *, actor, policy, secret, commit):
    lock = os.open(_directory(root), os.O_RDONLY)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        proposal = _read(root, args["proposal"], policy, secret)
        if fingerprint(proposal) != args["expectedProposalSha256"]:
            raise StoreError("Ontology proposal changed; inspect it again before reviewing")
        try:
            updated = review(proposal, policy, actor, args["decision"], args["task"], args["reason"])
            receipt = _receipt(updated, policy, secret)
        except ReviewRefused as exc:
            raise StoreError(f"Ontology review refused: {exc}") from exc
        targets = [t["id"] for t in updated["tasks"] if args["task"] in (None, t["id"])]
        counted = any(r["counted"] for r in updated["reviews"][len(proposal["reviews"]):])
        native = {"format": "ontology-proposal-review/v1", "proposal": updated,
                  "proposalSha256": fingerprint(updated), "counted": counted, "receipt": receipt}
        token = seal(updated, policy, secret)
        if len(token) > MAX_TOKEN:
            raise StoreError('The reviewed proposal exceeds the native token limit')
        commit(native)
        write_token(root, args["proposal"], token)
        return native, targets
    finally:
        os.close(lock)



def update_discussion(root, args, *, actor, policy, secret, clock, verify_branch, complete):
    from secrets import token_hex
    lock = os.open(_directory(root), os.O_RDONLY)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        proposal = _read(root, args['proposal'], policy, secret)
        if fingerprint(proposal) != args['expectedProposalSha256']:
            raise StoreError('Ontology proposal changed; refresh its discussion')
        try:
            updated = discuss(proposal, actor=actor, task=args['task'], action=args['action'],
                              thread_id=args['thread'], text=args['text'], at=clock(), new_id=token_hex(16))
            receipt = _receipt(updated, policy, secret)
        except ReviewRefused as error:
            raise StoreError(str(error)) from error
        token = seal(updated, policy, secret)
        if len(token) > MAX_TOKEN:
            raise StoreError('The proposal discussion exceeds the native token limit')
        native = {'format': 'ontology-proposal-review/v1', 'proposal': updated,
                  'proposalSha256': fingerprint(updated), 'counted': False, 'receipt': receipt}
        verify_branch(proposal)
        raw = complete(native)
        verify_branch(proposal)
        write_token(root, args['proposal'], token)
        return raw
    finally:
        os.close(lock)


def run_ontology_operation(root, host_config, host, selected, request, *, actor, clock, authorize,
                           max_response_bytes, load_host):
    """Run one ontology verb. The caller has already checked the request shape and the actor's grant."""
    from knowledge_operations import MAX_RESPONSE_BYTES
    if type(max_response_bytes) is not int or not 1 <= max_response_bytes <= MAX_RESPONSE_BYTES:
        raise StoreError("Invalid operations response bound")
    operation, args = request["operation"], request["arguments"]
    version = "v20" if request["format"] == "knowledge-operation-request/v20" else "v19" if request["format"] == "knowledge-operation-request/v19" else "v16" if request["format"] == REQUEST_V16 else "v15"
    initial = timestamp(clock())
    workspace_read = None
    managed_host = host['format'] == 'knowledge-operations-host/v17'
    if managed_host and version != 'v20':
        # Non-adopting operations must not disclose source-derived proposal
        # details merely because the operator registered a legacy verb grant.
        # Merge owns a separate policy-changing transaction and its own gates.
        from mimwell.host.ontology_workspace_governance import capture
        from mimwell.host.ontology_workspace_evidence import OPERATIONS
        workspace_read = capture(root, host, request['authority'], actor=actor, clock=clock, authorize=authorize,
                                 record_evidence=operation in OPERATIONS)

    def guard(not_before=initial, *, record_evidence=False):
        if authorize is not None and authorize() != actor:
            raise StoreError("Operation identity changed")
        if load_host(root, host_config) != host or timestamp(clock()) < not_before:
            raise StoreError("Operation host selection changed")
        if workspace_read is not None:
            workspace_read(include_record_evidence=record_evidence)

    guard()
    policy, secret = _policy(root), _secret()
    at = clock()

    def response(native, final_at):
        raw = encode({
            "format": f"knowledge-operation/{version}", "authority": request["authority"], "operation": request["operation"],
            "contract": policy.binding["sha256"], "requestWire": encoded(request),
            "requestSha256": fingerprint(request),
            "authorization": {"principal": actor, "evaluatedAt": at, "revalidatedAt": final_at},
            "state": "completed", "native": native, "nativeWire": encoded(native),
            "nativeSha256": fingerprint(native)})
        if len(raw) > max_response_bytes:
            raise StoreError("Operation response exceeds its limit")
        return raw

    def finish(native, *, record_evidence=False):
        final_at = clock()
        if timestamp(final_at) < timestamp(at):
            raise StoreError("Operation clock moved backwards")
        raw = response(native, final_at)
        guard(not_before=timestamp(final_at), record_evidence=record_evidence)
        return raw

    def commit(native):  # runs before the write: an oversized or revoked response never lands
        final_at = clock()
        response(native, final_at)
        guard(not_before=timestamp(final_at))

    if request["format"] == "knowledge-operation-request/v20":
        from ontology_merge_checked import run_checked
        workspace = None
        if managed_host:
            if not callable(authorize):
                raise StoreError('Managed ontology merge requires current native identity authorization')
            from mimwell.host.ontology_workspace_merge import ManagedMerge
            workspace = ManagedMerge(Path(root), host, request['authority'], actor=actor, secret=secret, clock=clock, guard=guard)
        return run_checked(root, operation, args, actor=actor, authority=request['authority'], policy=policy,
                           secret=secret, guard=guard, complete=finish, workspace=workspace)
    if request["format"] == "knowledge-operation-request/v19":
        from ontology_rebase_checked import run_checked
        workspace = None if workspace_read is None else (host['wellId'], host['ontologySources'][request['authority']], clock, guard)
        return run_checked(root, operation, args, actor=actor, policy=policy, secret=secret,
                           commit=commit, complete=finish, workspace=workspace)
    if operation == "ontology.proposal.create":
        return finish(_create(root, args, actor=actor, policy=policy, secret=secret, commit=commit))
    if operation == "ontology.branch.create":
        return finish(_create_branch(root, args, commit=commit))
    if operation == "ontology.merge":
        return _merge(root, args, secret=secret, guard=guard, commit=commit, complete=finish)
    if operation == "ontology.rebase.apply":
        # Keep final response/identity validation inside the rollback boundary.
        return execute(root, operation, args, actor=actor, policy=policy, secret=secret, commit=commit, complete=finish)
    if operation == "ontology.proposal.comment":
        args = {**args, "decision": "comment"}
        operation = "ontology.proposal.review"
    if operation != "ontology.proposal.review":
        include_checks = False
        if (managed_host and operation == "ontology.proposal.inspect"
                and "ontology.checks.status" in selected["grants"].get(actor, [])):
            from mimwell.host.ontology_workspace_evidence import RecordEvidenceDenied
            try:
                guard(record_evidence=True)
                include_checks = True
            except RecordEvidenceDenied:
                pass  # Proposal inspection is independent of full-well diagnostics.
        native = execute(root, operation, args, actor=actor, policy=policy, secret=secret, commit=commit,
                         workspace=workspace_read is not None, include_workspace_checks=include_checks)
        return finish(native, record_evidence=include_checks and native["checks"] is not None)

    native, _ = _review(root, args, actor=actor, policy=policy, secret=secret, commit=commit)
    return finish(native)
