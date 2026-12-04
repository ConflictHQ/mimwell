"""Carry a sealed ontology proposal on a GitHub pull request: `authoring.ontology.review: pr` (#570).

Two halves, both over a client that is injected (tests use a fake, nothing here opens a socket):

* open_pull_request: renders the sealed proposal (tasks, layers, semver classes, the check results of
  ontology.checks.status) as the pull request body, opens the PR from the proposal's branch to its base,
  and records the PR on a signed sidecar `_internal/ontology-proposals/<id>.pr.json`. The sidecar sits
  beside the proposal token because the proposal schema is closed; it is signed the same way, names the
  proposal's binding and the head commit the PR was opened at, and so cannot be moved to another proposal.
* sync_reviews: reads the PR's reviews and applies each one through ontology_proposal_review.review, the
  same function ontology.proposal.review runs. APPROVED is approve, CHANGES_REQUESTED is reject and
  COMMENTED is comment; a `task: <id>` line in the review body names a task, otherwise the review covers
  every task. A GitHub login counts only when the well maps it to a policy principal
  (`authoring.ontology.github_logins`, {login: principal}); an unmapped login is ignored, and a mapped
  principal the layer's reviewer grant does not name can only comment (review() decides). A review
  counts only when it was left on the commit the proposal sealed and the PR head is still that commit:
  moving the branch invalidates every review, as it invalidates the proposal token.

The review state never leaves this repository's own signing: GitHub is the place reviews are given, the
proposal token is still what the host trusts. Reads no clock.
"""
from __future__ import annotations

import fcntl
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from knowledge_policy import fingerprint, load_policy
from ontology_proposal_review import (STORE_DIR, ReviewRefused, TokenError, binding, review, seal, sign, unseal,
                                      verify, withdraw, write_token)

PR_FORMAT = "ontology-proposal-pr/v1"
SYNC_FORMAT = "ontology-proposal-pr-sync/v1"
MARKER = "<!-- ontology-proposal:{} -->"
STATES = {"APPROVED": "approve", "CHANGES_REQUESTED": "reject", "COMMENTED": "comment"}
TASK_LINE = re.compile(r"^\s*task:\s*(\S+)\s*$", re.MULTILINE)
REMOTE = re.compile(r"github\.com[:/]([A-Za-z0-9._-]+/[A-Za-z0-9._-]+?)(?:\.git)?/?$")
PAGE = 100


class PullRequestError(ValueError):
    pass


class GhClient:
    """The three GitHub calls this module needs, over `gh api` (GH_TOKEN or the gh login)."""

    def __init__(self, *, runner=subprocess.run, environ=None):
        self.runner = runner
        self.env = dict(os.environ if environ is None else environ)

    def _api(self, *args: str):
        try:
            done = self.runner(["gh", "api", *args], capture_output=True, text=True, env=self.env, timeout=60)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise PullRequestError(f"gh api failed: {exc}") from exc
        if done.returncode:
            raise PullRequestError(f"gh api failed: {(done.stderr or done.stdout).strip()[:300]}")
        try:
            return json.loads(done.stdout)
        except ValueError as exc:
            raise PullRequestError("gh api returned invalid JSON") from exc

    def create_pull(self, repo: str, *, title: str, head: str, base: str, body: str) -> dict:
        return self._api("-X", "POST", f"repos/{repo}/pulls", "-f", f"title={title}", "-f", f"head={head}",
                         "-f", f"base={base}", "-f", f"body={body}")

    def get_pull(self, repo: str, number: int) -> dict:
        return self._api(f"repos/{repo}/pulls/{number}")

    def list_reviews(self, repo: str, number: int) -> list[dict]:
        rows, page = [], 1
        while True:
            chunk = self._api(f"repos/{repo}/pulls/{number}/reviews?per_page={PAGE}&page={page}")
            rows.extend(chunk)
            if len(chunk) < PAGE:
                return rows
            page += 1


def repository_of(remote_url: str) -> str:
    """owner/name from a github.com remote URL, else PullRequestError."""
    found = REMOTE.search(remote_url.strip())
    if not found:
        raise PullRequestError("the origin remote is not a github.com repository")
    return found.group(1)


def _branch_name(ref: str) -> str:
    for prefix in ("refs/heads/", "origin/"):
        ref = ref.removeprefix(prefix)
    return ref


def _cell(value) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ")


def render_body(proposal: dict, checks: dict | None = None) -> str:
    """The sealed proposal as Markdown: what a reviewer reads on the pull request."""
    lines = [MARKER.format(proposal["id"]), "", f"Ontology proposal `{proposal['id']}`, status **{proposal['status']}**.",
             "", f"- base `{proposal['base']['ref']}` at `{proposal['base']['commit'][:12]}`, "
             f"registry `{proposal['base']['registrySha256'][:12]}`",
             f"- branch `{proposal['branch']['ref']}` at `{proposal['branch']['commit'][:12]}`, "
             f"registry `{proposal['branch']['registrySha256'][:12]}`"]
    if proposal.get("proposer"):
        lines.append(f"- proposer `{proposal['proposer']}`")
    lines += ["", "## Tasks", "", "| Task | Layer | Registry id | Change | Semver | Required reviewers | Status |",
              "|---|---|---|---|---|---|---|"]
    for task in proposal["tasks"]:
        reviewers = ", ".join(task.get("requiredReviewers", [])) or "none (cannot be approved)"
        lines.append("| " + " | ".join(_cell(v) for v in (
            task["id"], task["layer"], f"{task['section']} {task['registryId']}", task["change"],
            f"{task['semver']['class']}: {task['semver']['reason']}", reviewers, task["status"])) + " |")
    layers = proposal.get("layers", {})
    if layers:
        lines += ["", "## Protected layers", "", "| Layer | Before sha256 | After sha256 |", "|---|---|---|"]
        for name, row in sorted(layers.items()):
            lines.append(f"| {_cell(row['resource'])} | `{(row['beforeSha256'] or 'absent')[:12]}` | "
                         f"`{(row['afterSha256'] or 'absent')[:12]}` |")
    if checks is not None:
        lines += ["", f"## Checks: {checks.get('status', 'unknown')}", ""]
        if "error" in checks:
            lines.append(_cell(checks["error"]))
        for check in checks.get("checks", []):
            lines.append(f"- {check['id']}: **{check['status']}** {_cell(check.get('summary', ''))}".rstrip())
    lines += ["", "## Reviewing", "",
              "Review here as a policy reviewer. Approve or request changes covers every task; a line "
              "`task: <task id>` in the review text limits it to that task. Reviews left on any other commit "
              "than the one above do not count."]
    return "\n".join(lines) + "\n"


def _sidecar(root, proposal_id: str) -> Path:
    return Path(root) / STORE_DIR / f"{proposal_id}.pr.json"


def _write_sidecar(root, proposal: dict, secret: str, record: dict) -> None:
    payload = {"format": PR_FORMAT, "proposal": proposal["id"], "binding": fingerprint(binding(proposal)), **record}
    path = _sidecar(root, proposal["id"])
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=".proposal-pr-")
    try:
        with os.fdopen(fd, "w") as stream:
            stream.write(sign(payload, secret) + "\n")
        os.replace(temporary, path)
    except BaseException:
        if os.path.exists(temporary):
            os.unlink(temporary)
        raise


def read_pull_request(root, proposal: dict, secret: str) -> dict | None:
    """The PR recorded for `proposal`, None when it has none; TokenError when the record is not its own."""
    path = _sidecar(root, proposal["id"])
    if not path.exists():
        return None
    record = verify(path.read_text().strip(), secret)
    if (record.get("format") != PR_FORMAT or record.get("proposal") != proposal["id"]
            or record.get("binding") != fingerprint(binding(proposal))):
        raise TokenError("pull request record does not belong to this proposal")
    return record


def open_pull_request(root, proposal: dict, secret: str, client, repo: str, checks: dict | None) -> dict:
    """Open the PR carrying `proposal` and record it. The branch must already be on the remote."""
    created = client.create_pull(repo, title=f"Ontology proposal {proposal['id']}",
                                 head=_branch_name(proposal["branch"]["ref"]),
                                 base=_branch_name(proposal["base"]["ref"]), body=render_body(proposal, checks))
    number = created.get("number")
    if type(number) is not int:
        raise PullRequestError("GitHub did not return a pull request number")
    record = {"repo": repo, "number": number, "headCommit": proposal["branch"]["commit"], "synced": []}
    _write_sidecar(root, proposal, secret, record)
    return record


def plan_reviews(proposal: dict, head_sha: str, reviews: list[dict], logins: dict, synced) -> list[dict]:
    """The reviews to apply, oldest first: {id, principal, decision, task}. Pure.

    A review is skipped when already applied, when its login is not mapped, when its state is not a decision,
    or when it was left on a commit other than the sealed branch commit. When the PR head is no longer
    that commit, nothing applies.
    """
    sealed = proposal["branch"]["commit"]
    if head_sha != sealed:
        return []
    known = {t["id"] for t in proposal["tasks"]}
    plan = []
    for row in sorted(reviews, key=lambda r: r["id"]):
        login = (row.get("user") or {}).get("login")
        decision = STATES.get(row.get("state"))
        if row["id"] in synced or decision is None or login not in logins or row.get("commit_id") != sealed:
            continue
        named = [t for t in TASK_LINE.findall(row.get("body") or "") if t in known]
        for task in (named or [None]):
            plan.append({"id": row["id"], "principal": logins[login], "decision": decision, "task": task,
                         "comment": (row.get("body") or "").strip()[:2000] or None})
    return plan


def plan_withdrawals(proposal: dict, head_sha: str, reviews: list[dict], logins: dict, synced, withdrawn) -> list[dict]:
    """The applied reviews GitHub has since dismissed, oldest first: {id, principal, task}. Pure.

    Only a review that was applied (its id is in `synced`) and not yet withdrawn counts. A dismissed review does
    not withdraw a task the same login has decided again in a later review, which still stands. When the PR head
    is no longer the sealed commit nothing applies, as for plan_reviews.
    """
    if head_sha != proposal["branch"]["commit"]:
        return []
    known = {t["id"] for t in proposal["tasks"]}
    plan = []
    for row in sorted(reviews, key=lambda r: r["id"]):
        login = (row.get("user") or {}).get("login")
        if row.get("state") != "DISMISSED" or row["id"] not in synced or row["id"] in withdrawn or login not in logins:
            continue
        named = [t for t in TASK_LINE.findall(row.get("body") or "") if t in known]
        for task in (named or [t["id"] for t in proposal["tasks"]]):
            later = any((r.get("user") or {}).get("login") == login and r["id"] > row["id"]
                        and STATES.get(r.get("state")) in ("approve", "reject")
                        and task in ([t for t in TASK_LINE.findall(r.get("body") or "") if t in known] or [task])
                        for r in reviews)
            if not later:
                plan.append({"id": row["id"], "principal": logins[login], "task": task})
    return plan


def sync_reviews(root, proposal_id: str, policy, secret: str, client, logins: dict) -> dict:
    """Apply the PR's new reviews to the stored proposal, re-seal it and record what was applied."""
    store = Path(root) / STORE_DIR
    lock = os.open(store, os.O_RDONLY)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            proposal = unseal((store / f"{proposal_id}.json").read_text().strip(), secret, policy)
            record = read_pull_request(root, proposal, secret)
        except (OSError, TokenError) as exc:
            raise PullRequestError(f"proposal or its pull request is unavailable: {exc}") from exc
        if record is None:
            raise PullRequestError("this proposal has no pull request")
        head = (client.get_pull(record["repo"], record["number"]).get("head") or {}).get("sha")
        reviews = client.list_reviews(record["repo"], record["number"])
        plan = plan_reviews(proposal, head, reviews, logins, set(record["synced"]))
        applied, skipped = [], []
        for item in plan:
            try:
                proposal = review(proposal, policy, item["principal"], item["decision"], item["task"], item["comment"])
                applied.append({k: item[k] for k in ("id", "principal", "decision", "task")})
            except ReviewRefused as exc:
                skipped.append({"id": item["id"], "principal": item["principal"], "reason": str(exc)})
        synced = sorted(set(record["synced"]) | {i["id"] for i in plan})
        # Dismissals come after the new reviews, and only for reviews applied in an earlier sync or just now.
        gone = plan_withdrawals(proposal, head, reviews, logins, set(synced), set(record.get("withdrawn", [])))
        withdrawn = []
        for item in gone:
            proposal = withdraw(proposal, item["principal"], item["task"])
            withdrawn.append({k: item[k] for k in ("id", "principal", "task")})
        marked = sorted(set(record.get("withdrawn", [])) | {i["id"] for i in gone})
        if plan or gone:
            write_token(root, proposal_id, seal(proposal, policy, secret))
            _write_sidecar(root, proposal, secret, {**{k: record[k] for k in ("repo", "number", "headCommit")},
                                                    "synced": synced, "withdrawn": marked})
        return {"format": SYNC_FORMAT, "proposalId": proposal_id, "headCurrent": head == proposal["branch"]["commit"],
                "applied": applied, "skipped": skipped, "withdrawn": withdrawn, "status": proposal["status"]}
    finally:
        os.close(lock)


def main(argv=None) -> int:
    import argparse
    parser = argparse.ArgumentParser(description="Apply a pull request's reviews to a sealed ontology proposal.")
    parser.add_argument("proposal", help="the proposal id")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
    args = parser.parse_args(argv)
    try:
        secret = os.environ.get("KNOWLEDGE_POLICY_SECRET")
        if not secret:
            raise PullRequestError("KNOWLEDGE_POLICY_SECRET is required")
        config = json.loads((args.root / "client.config.json").read_text())
        authoring = config.get("authoring", {})
        policy = load_policy(args.root, authoring["governance"])
        logins = (authoring.get("ontology") or {}).get("github_logins") or {}
        report = sync_reviews(args.root, args.proposal, policy, secret, GhClient(), logins)
    except (PullRequestError, ValueError, OSError, KeyError) as exc:
        print(f"ontology_proposal_pr: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(report, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
