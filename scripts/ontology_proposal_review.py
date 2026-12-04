"""Reviewed ontology proposals: reviewers from policy, a signed token, signed receipts (#570).

Slice 1 (ontology-propose.py) produces the typed diff. This module governs what happens to it:

* A task's required reviewers are the reviewer grant of the policy scope that protects its layer
  (a resource of kind ontology-layer, #569), read through the engine's own policy object. Slow and
  anchor layers need a human reviewer; an anchor layer cannot be approved through a proposal at all.
  A layer the policy does not protect has no reviewer, so its tasks can never be approved.
* A reviewer who is not granted may comment. Their review is recorded and never changes a status.
  A proposer can review when the adopted layer policy permits it and grants them review authority.
* The proposal is sealed in a token signed the way a record proposal token is (policy-authoring.js:
  base64url(canonical JSON) + "." + base64url(HMAC-SHA256)). The token binds both registry SHAs,
  both refs and commits, the task list and the protected layers' before and after hashes.
* When every task is approved the proposal yields a receipt, signed the same way, that names each
  protected layer, its before and after sha256, the proposer and each reviewer.
  `verify_receipt` is what scripts/check-ontology-protection.py trusts: a hand-written trailer has no
  valid signature and never satisfies it.

Nothing here reads a clock or the network. The signing secret is supplied by the caller.
"""
from __future__ import annotations

import base64
import copy
import hashlib
import hmac
import importlib.util
import json
import os
from ontology_git import run as git_run
import tempfile
from pathlib import Path

from knowledge_policy import LAYER_KIND, fingerprint

HERE = Path(__file__).resolve().parent
TOKEN_VERSION = "1.0"
PROPOSAL_KIND = "ontology-proposal"
RECEIPT_FORMAT = "ontology-receipt/v1"
STORE_DIR = "_internal/ontology-proposals"
MIN_SECRET = 32
MAX_TOKEN = 400000
DECISIONS = ("approve", "reject", "comment")


class TokenError(ValueError):
    pass


class ReviewRefused(ValueError):
    pass


def _propose():
    spec = importlib.util.spec_from_file_location("ontology_propose_for_review", HERE / "ontology-propose.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()


def _mac(secret: str, body: bytes) -> bytes:
    if not isinstance(secret, str) or len(secret) < MIN_SECRET:
        raise TokenError(f"signing needs a secret of at least {MIN_SECRET} characters")
    return hmac.new(secret.encode(), body, hashlib.sha256).digest()


def sign(payload: dict, secret: str) -> str:
    body = _canonical(payload)
    return f"{_b64(body)}.{_b64(_mac(secret, body))}"


def verify(token: str, secret: str) -> dict:
    """The payload of `token` when its signature holds, else TokenError."""
    if not isinstance(token, str) or len(token) > MAX_TOKEN or token.count(".") != 1:
        raise TokenError("invalid token")
    body_text, signature = token.split(".")
    try:
        body, given = _unb64(body_text), _unb64(signature)
        payload = json.loads(body)
    except ValueError as exc:
        raise TokenError("invalid token") from exc
    if not hmac.compare_digest(_mac(secret, body), given) or _canonical(payload) != body:
        raise TokenError("invalid token signature")
    return payload


def layer_resource_id(layer: str) -> str:
    return f"profiles/{layer}.json"


def required_reviewers(policy, layer: str) -> dict | None:
    """{resource, scope, tier, reviewers} for a protected layer, None when the policy does not protect it.

    Reviewers are the reviewer grant the layer's scope declares or inherits. A slow layer admits only
    human principals (slow-tier review needs a human authority); an anchor layer admits none.
    """
    resource = policy.resources.get(layer_resource_id(layer))
    if resource is None or resource["kind"] != LAYER_KIND:
        return None
    scope = policy.scopes[resource["scope"]]
    while "reviewers" not in scope["rules"]:
        scope = policy.scopes[scope["parent"]]
    tier = resource["mutability"]
    granted = sorted(set(scope["rules"]["reviewers"]))
    humans = [p for p in granted if policy.principals[p]["kind"] == "human"]
    return {"resource": resource["id"], "scope": resource["scope"], "tier": tier,
            "reviewers": humans if tier == "slow" else []}


def _requires_separate_review(policy, scope_id: str) -> bool:
    """Require separation if any ancestor requires it or the root omits the rule."""
    scope = policy.scopes[scope_id]
    while scope["parent"] is not None:
        if scope["rules"].get("separateReview") is True:
            return True
        scope = policy.scopes[scope["parent"]]
    return scope["rules"].get("separateReview") is not False


def _self_review_allowed(policy, layer: str, actor: str) -> bool:
    found = required_reviewers(policy, layer)
    return (found is not None and actor in found["reviewers"]
            and not _requires_separate_review(policy, found["scope"]))


def _blob_sha(root: Path, commit: str, path: str) -> str | None:
    done = git_run(root, "show", f"{commit}:{path}", capture_output=True, check=False)
    return hashlib.sha256(done.stdout).hexdigest() if done.returncode == 0 else None


# What diff_registries turns into tasks, and the two top-level keys that carry no vocabulary.
_DIFFED = ("kinds", "patches", "edges", "edgePatches", "idConventions", "contextRecipes", "taxonomy")
_LABELS = ("revision", "$comment")


def _undiffed(layer: dict) -> dict:
    """The parts of a layer file no task describes: generators, unknown keys, comments inside diffed sections."""
    rest = {k: v for k, v in layer.items() if k not in _DIFFED and k not in _LABELS}
    recipes = {k: v for k, v in (layer.get("contextRecipes") or {}).items() if k == "$comment"}
    terms = [t for t in layer.get("taxonomy", []) if not (isinstance(t, dict) and "id" in t)]
    if recipes:
        rest["contextRecipes"] = recipes
    if terms:
        rest["taxonomy"] = terms
    return rest


def _refuse_unreviewed(root: Path, proposal: dict, policy, prefix: str) -> None:
    """Fail closed: a protected layer may not change in a way the task list does not show."""
    base, branch = proposal["base"]["commit"], proposal["branch"]["commit"]
    done = git_run(root, "diff", "--name-only", base, branch, "--", f"{prefix}profiles/",
                          capture_output=True, text=True, check=False)
    if done.returncode:
        raise ReviewRefused('Protected layer changes cannot be inspected from local Git objects')
    for path in done.stdout.split():
        layer = Path(path).stem
        if Path(path).suffix != ".json" or required_reviewers(policy, layer) is None:
            continue
        sides = []
        for commit in (base, branch):
            shown = git_run(root, "show", f"{commit}:{path}", capture_output=True,
                                   text=True, check=False)
            sides.append(_undiffed(json.loads(shown.stdout)) if shown.returncode == 0 else {})
        if sides[0] != sides[1]:
            raise ReviewRefused(f"protected layer {layer!r} changed outside what a task can show "
                                "(generators or other undiffed content); it cannot be reviewed as a proposal")


def prepare(root: Path, proposal: dict, policy, proposer: str, *, prefix: str = "") -> dict:
    """A copy of `proposal` with its proposer, each task's required reviewers and the layers' hashes.

    `root` is the git top level the proposal was built from and `prefix` the engine's path in it.
    """
    if not isinstance(proposer, str) or not proposer.strip():
        raise ReviewRefused("a proposal needs a named proposer")
    _refuse_unreviewed(root, proposal, policy, prefix)
    out = copy.deepcopy(proposal)
    out["proposer"] = proposer
    out["reviews"] = []
    layers: dict = {}
    for task in out["tasks"]:
        found = required_reviewers(policy, task["layer"])
        task["requiredReviewers"] = found["reviewers"] if found else []
        if found and not _requires_separate_review(policy, found["scope"]):
            task["separateReview"] = False
        if found and task["layer"] not in layers:
            path = prefix + found["resource"]
            layers[task["layer"]] = {"resource": found["resource"],
                                     "beforeSha256": _blob_sha(root, out["base"]["commit"], path),
                                     "afterSha256": _blob_sha(root, out["branch"]["commit"], path)}
    out["layers"] = layers
    out["reviewers"] = sorted({r for t in out["tasks"] for r in t["requiredReviewers"]})
    return out


def binding(proposal: dict) -> dict:
    """What a token and a receipt bind: both sides, the task list as diffed and the layers' hashes.

    Review state (status, reviewer, reviews) is deliberately outside it, so a review does not
    change what was reviewed.
    """
    fixed = [{k: v for k, v in t.items() if k not in ("status", "reviewer")} for t in proposal["tasks"]]
    return {"id": proposal["id"], "base": proposal["base"], "branch": proposal["branch"],
            "proposer": proposal.get("proposer"), "tasksSha256": fingerprint(fixed),
            "layersSha256": fingerprint(proposal.get("layers", {})),
            **({"exactNumbers": True} if proposal.get("exactNumbers") is True else {})}


def seal(proposal: dict, policy, secret: str) -> str:
    return sign({"version": TOKEN_VERSION, "kind": PROPOSAL_KIND, "policy": policy.binding,
                 "binding": binding(proposal), "proposal": proposal}, secret)


def unseal(token: str, secret: str, policy) -> dict:
    """The proposal in `token`, after the signature, the current policy and the binding all hold."""
    payload = verify(token, secret)
    if payload.get("version") != TOKEN_VERSION or payload.get("kind") != PROPOSAL_KIND:
        raise TokenError("not an ontology proposal token")
    if payload.get("policy") != policy.binding:
        raise TokenError("policy or ontology changed since the proposal was sealed; propose again")
    proposal = payload.get("proposal")
    if not isinstance(proposal, dict) or payload.get("binding") != binding(proposal):
        raise TokenError("proposal does not match its binding")
    return proposal


def review(proposal: dict, policy, reviewer: str, decision: str, task_id: str | None = None,
           comment: str | None = None) -> dict:
    """Record a review of one task, or all (task_id None). Pure: returns a copy.

    Only a reviewer in a task's required reviewers changes that task's status. Anyone else's review is
    recorded with counted false. Self-review requires permission from the adopted policy for every selected task. A counted
    rejection sticks: only the rejecting reviewer can approve that task afterwards.
    """
    if decision not in DECISIONS:
        raise ReviewRefused(f"decision must be one of {DECISIONS}, not {decision!r}")
    if not isinstance(reviewer, str) or not reviewer.strip():
        raise ReviewRefused("a review needs a named reviewer")
    out = copy.deepcopy(proposal)
    if not out["tasks"]:
        raise ReviewRefused("proposal has no tasks to review")
    targets = out["tasks"] if task_id is None else [t for t in out["tasks"] if t["id"] == task_id]
    if not targets:
        raise ReviewRefused(f"no such task: {task_id!r}")
    if decision != "comment" and reviewer == proposal.get("proposer") and not all(
            reviewer in task["requiredReviewers"] and _self_review_allowed(policy, task["layer"], reviewer)
            for task in targets):
        raise ReviewRefused("the proposer cannot review their own proposal under this layer policy")
    status = _propose()._status
    if decision == "approve":
        for task in targets:
            if task["status"] == "rejected" and reviewer in task.get("requiredReviewers", []) \
                    and reviewer != task.get("reviewer"):
                raise ReviewRefused(f"task {task['id']!r} was rejected by {task.get('reviewer')!r}; only they can "
                                    "withdraw it, or the proposal must be submitted again")
    for task in targets:
        counted = decision != "comment" and reviewer in task.get("requiredReviewers", [])
        out.setdefault("reviews", []).append({"task": task["id"], "reviewer": reviewer, "decision": decision,
                                              "counted": counted, "comment": comment})
        if counted:
            task["status"] = "approved" if decision == "approve" else "rejected"
            task["reviewer"] = reviewer
    out["status"] = status(out["tasks"])
    return out



def discuss(proposal, *, actor, task, action, thread_id, text, at, new_id):
    """Update task discussion independently of decisions and their receipt."""
    target = next((row for row in proposal['tasks'] if row['id'] == task), None)
    if target is None:
        raise ReviewRefused('Select a current proposal resource')
    out = copy.deepcopy(proposal)
    threads = out.setdefault('threads', [])
    if action == 'start':
        if len(threads) >= 64:
            raise ReviewRefused('The proposal has reached its discussion thread limit')
        thread = {'id': new_id, 'task': task, 'openedOn': out['branch']['commit'],
                  'messages': [], 'state': 'open', 'changedBy': actor, 'changedAt': at}
        threads.append(thread)
    else:
        thread = next((row for row in threads if row['id'] == thread_id and row['task'] == task), None)
        if thread is None:
            raise ReviewRefused('The discussion thread is unavailable for this resource')
    if action in ('start', 'reply'):
        if thread['state'] != 'open' or len(thread['messages']) >= 64:
            raise ReviewRefused('The thread is resolved or has reached its reply limit')
        thread['messages'].append({'author': actor, 'at': at, 'text': text,
                                   'requiredReviewer': actor != proposal['proposer'] and actor in target['requiredReviewers']})
    else:
        if actor != thread['messages'][0]['author'] and (
                actor == proposal['proposer'] or actor not in target['requiredReviewers']):
            raise ReviewRefused('The thread author or a required reviewer can change its state')
        state = 'resolved' if action == 'resolve' else 'open'
        if thread['state'] == state:
            raise ReviewRefused('The discussion thread state already changed')
        thread.update(state=state, changedBy=actor, changedAt=at)
    return out


def withdraw(proposal: dict, reviewer: str, task_id: str | None = None) -> dict:
    """Take back the decision `reviewer` left on one task, or all (task_id None). Pure: returns a copy.

    A task whose decision (approved or rejected) is the reviewer's goes back to in-progress and the withdrawal
    is recorded as an uncounted comment (the proposal schema has no other shape for it); any other task is left
    as it is, so it is safe to call for a review that no longer holds. Used when a pull request review is dismissed on GitHub.
    """
    out = copy.deepcopy(proposal)
    targets = out["tasks"] if task_id is None else [t for t in out["tasks"] if t["id"] == task_id]
    for task in targets:
        if task.get("reviewer") != reviewer or task["status"] not in ("approved", "rejected"):
            continue
        out.setdefault("reviews", []).append({"task": task["id"], "reviewer": reviewer, "decision": "comment",
                                              "counted": False, "comment": f"withdrew the {task['status']} decision"})
        task["status"] = "in-progress"
        task["reviewer"] = None
    out["status"] = _propose()._status(out["tasks"])
    return out


def issue_receipt(proposal: dict, policy, secret: str) -> str:
    """The signed receipt of an approved proposal. Refuses anything that is not fully approved."""
    if proposal.get("status") != "approved" or any(t["status"] != "approved" for t in proposal["tasks"]):
        raise ReviewRefused("a receipt needs every task approved")
    entries = []
    for layer, hashes in sorted(proposal["layers"].items()):
        reviewers = sorted({t["reviewer"] for t in proposal["tasks"] if t["layer"] == layer})
        entries.append({"layer": layer, **hashes, "reviewers": reviewers})
    if len(entries) != len({t["layer"] for t in proposal["tasks"]}):
        raise ReviewRefused("every task layer must be a protected layer")
    receipt = {"format": RECEIPT_FORMAT, "binding": binding(proposal), "layers": entries}
    for entry in entries:  # defense in depth: never sign what the gate would refuse
        _check_entry(entry, receipt, policy)
    return sign(receipt, secret)


def _check_entry(entry: dict, receipt: dict, policy) -> None:
    found = required_reviewers(policy, entry["layer"])
    if found is None or found["resource"] != entry["resource"]:
        raise ReviewRefused(f"{entry['resource']}: not a protected layer in the adopted policy")
    reviewers = entry["reviewers"]
    if not reviewers or any(r not in found["reviewers"] for r in reviewers):
        raise ReviewRefused(f"{entry['resource']}: reviewers do not satisfy the layer's reviewer grant")
    proposer = receipt["binding"]["proposer"]
    if proposer in reviewers and not _self_review_allowed(policy, entry["layer"], proposer):
        raise ReviewRefused(f"{entry['resource']}: the proposer is among the reviewers")


def verify_receipt(token: str, secret: str, policy) -> list[dict]:
    """The layer entries of a receipt whose signature verifies and whose reviewers satisfy the grant.

    Judged against the CURRENT policy's reviewer grants (the policy binding moves whenever a pin
    does, so it is not compared). Raises TokenError or ReviewRefused otherwise.
    """
    receipt = verify(token, secret)
    if receipt.get("format") != RECEIPT_FORMAT or not isinstance(receipt.get("layers"), list):
        raise TokenError("not an ontology receipt")
    for entry in receipt["layers"]:
        _check_entry(entry, receipt, policy)
    return receipt["layers"]


def write_token(root, proposal_id: str, token: str) -> None:
    """Atomically write a sealed proposal into the private store (the host verbs read it back)."""
    directory = Path(root) / STORE_DIR
    path = directory / f"{proposal_id}.json"
    fd, temporary = tempfile.mkstemp(dir=directory, prefix=".proposal-")
    try:
        with os.fdopen(fd, "w") as stream:
            stream.write(token + "\n")
        os.replace(temporary, path)
    except BaseException:
        if os.path.exists(temporary):
            os.unlink(temporary)
        raise


def store_proposal(root, proposal: dict, policy, secret: str) -> None:
    """Seal a prepared proposal and write it to `_internal/ontology-proposals/<id>.json`, mode 0600 in a 0700 tree."""
    directory = Path(root) / STORE_DIR
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    for path in (directory.parent, directory):
        path.chmod(0o700)
    write_token(root, proposal["id"], seal(proposal, policy, secret))
