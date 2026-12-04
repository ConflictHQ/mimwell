#!/usr/bin/env python3
"""Action execution (#589, second slice): run a declared action type against one record.

`execute` takes an ontology (kinds and actionTypes), an action type id, the
parameters, a target record id and a caller ({"roles": [...], "clearance": level}),
validates the run with action_types.validate_action, and then

  - mode "direct":   proposes the change set through KnowledgeStore.propose and
                     commits it with KnowledgeStore.commit, so the store's own
                     policy still decides whether the actor may write;
  - mode "proposal": proposes it through KnowledgeStore.propose and stops. Review
                     and commit stay with the existing queue.

It never writes when validation refuses. Every run, applied, proposed or
refused, hands one receipt to `audit`; the CLI appends it with the engine's
append-only JSON-lines writer (context_service.usage_log). A receipt names the
actor, action, target, mode, outcome, refusal codes and a digest of the record
before and after. Parameter values that feed a property above the caller's
clearance are omitted, undeclared parameters are never copied, and the digests
cover only the properties the caller may read, so a receipt never carries a
value the caller could not have read.

Property values live in the record's content.data, keyed by property name.

Nothing here reads the clock unless `at` is omitted. Run as a CLI:

  python3 scripts/action_executor.py --authority brain.db --ontology brain-schema.json \
      --action pause-client --record client:acme --params '{"new_status": "paused"}' \
      --roles lead --clearance internal --actor ada@example.test --audit actions.jsonl
"""
from __future__ import annotations

import argparse
import json
import secrets
import sys
from copy import deepcopy
from pathlib import Path

from action_types import property_marking_rank, validate_action
from knowledge_policy import fingerprint
from markings import MARKINGS, redact_record

FORMAT = "action-receipt/v1"


def _visible_digest(kind: dict, data, clearance) -> str | None:
    if not isinstance(data, dict):
        return None
    return fingerprint(redact_record(data, kind.get("properties"), clearance, kind.get("markings")))


def _receipt_parameters(action_type, kind, parameters, clearance):
    """(shown, omitted): declared parameters only, minus those feeding a property above clearance."""
    reader = MARKINGS.index(clearance) if clearance in MARKINGS else 0
    hidden = {e["parameter"] for e in action_type.get("edits", [])
              if isinstance(e, dict) and property_marking_rank(kind, e.get("property")) > reader}
    declared = {p["name"] for p in action_type.get("parameters", []) if isinstance(p, dict)}
    params = parameters if isinstance(parameters, dict) else {}
    shown = {k: v for k, v in params.items() if k in declared and k not in hidden}
    omitted = sorted(k for k in params if k not in shown)
    return shown, omitted


def execute(store, ontology, action_id, parameters, record_id, caller, actor, audit, *, at=None, request_id=None) -> dict:
    """Run one action; always emits one receipt to `audit(entry)`, and returns it."""
    from knowledge_store import utcnow

    at = at or utcnow()
    clearance = caller.get("clearance") if isinstance(caller, dict) else None
    entry = {"format": FORMAT, "at": at, "actor": actor, "action": action_id, "target": record_id,
             "caller": {"roles": sorted(caller["roles"]) if isinstance(caller, dict) and isinstance(caller.get("roles"), list)
                        and all(isinstance(r, str) for r in caller["roles"]) else [],
                        "clearance": clearance if clearance in MARKINGS else "public"},
             "mode": None, "parameters": {}, "omittedParameters": [], "outcome": "refused", "refusals": [],
             "proposal": None, "request": None, "before": None, "after": None}

    def finish(codes=(), **fields):
        entry.update(fields)
        entry["refusals"] = list(codes)
        audit(entry)
        return entry

    types = {a.get("id"): a for a in ontology.get("actionTypes", []) if isinstance(a, dict)}
    action_type = types.get(action_id)
    if action_type is None:
        return finish(["unknown-action"])
    kinds = {k.get("id"): k for k in ontology.get("kinds", []) if isinstance(k, dict)}
    kind = kinds.get(action_type.get("kind"))
    if kind is None:
        return finish(["malformed-declaration"])
    entry["mode"] = action_type.get("mode")
    shown, omitted = _receipt_parameters(action_type, kind, parameters, entry["caller"]["clearance"])
    entry.update(parameters=shown, omittedParameters=omitted)

    current = store.get(record_id, actor, at=at)
    if not current or not current["record"] or current["withheldRelations"]:
        # Unknown, unreadable and withheld look the same to the caller.
        return finish(["record-unavailable"])
    record = current["record"]
    if record.get("kind") != action_type["kind"]:
        return finish(["record-kind-mismatch"])
    data = record["content"].get("data") or {}
    entry["before"] = _visible_digest(kind, data, entry["caller"]["clearance"])

    result = validate_action(action_type, kind, parameters, data, caller)
    if not result["ok"]:
        return finish(sorted({r["code"] for r in result["refusals"]}))

    changed = deepcopy(record)
    changed["content"].setdefault("data", {})
    for change in result["changes"]:
        changed["content"]["data"][change["property"]] = change["to"]
    request = {"id": request_id or secrets.token_hex(16), "record": record_id,
               "resource": store.contract.collections[record["collection"]]["resource"],
               "mutation": "correct", "expectedRevision": current["revision"],
               "reason": f"Action {action_id}", "evidence": [f"action-type:{action_id}"], "sourceResource": None}
    entry["request"] = request["id"]
    def withdraw(proposal):
        # A refused direct action must not leave a live proposal another actor could review and commit.
        try:
            sha = store.inspect(proposal, actor, at=at)["proposalSha256"]
            store.dispose(proposal, actor, "withdraw", f"Action {action_id} refused", expected_proposal_sha256=sha, at=at)
            return True
        except Exception:
            return False

    proposal = None
    try:
        made = store.propose(request, changed, actor, at=at)
        proposal = made["proposal"]
        if result["mode"] == "direct":
            if made["decision"].get("requiresReview"):
                raise RuntimeError("direct commit needs review")
            store.commit(proposal, actor, at=at)
        entry["proposal"] = proposal
    except Exception:  # the store's policy refused; its message may describe protected state, so only a code is kept
        # The proposal is named in the receipt only if it is still open.
        entry["proposal"] = proposal if proposal and not withdraw(proposal) else None
        return finish(["store-refused"])
    after = _visible_digest(kind, changed["content"]["data"], entry["caller"]["clearance"])
    return finish(outcome="applied" if result["mode"] == "direct" else "proposed", after=after)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--authority", type=Path, required=True, help="an existing native authority database")
    parser.add_argument("--ontology", type=Path, required=True, help="brain-schema.json (kinds, roles, actionTypes)")
    parser.add_argument("--action", required=True)
    parser.add_argument("--record", required=True)
    parser.add_argument("--params", default="{}", help="JSON object of parameter values")
    parser.add_argument("--roles", default="", help="comma-separated roles the caller holds")
    parser.add_argument("--clearance", default="public")
    parser.add_argument("--actor", required=True)
    parser.add_argument("--audit", type=Path, required=True, help="append-only receipt file (JSON lines)")
    args = parser.parse_args(argv)

    from context_service import usage_log
    from knowledge_store import SQLiteAuthority

    ontology = json.loads(args.ontology.read_text(encoding="utf-8"))
    caller = {"roles": [r for r in args.roles.split(",") if r], "clearance": args.clearance}
    store = SQLiteAuthority(args.authority, readonly=False)
    try:
        entry = execute(store, ontology, args.action, json.loads(args.params), args.record, caller, args.actor,
                        usage_log(args.audit))
    finally:
        store.close()
    print(json.dumps(entry, sort_keys=True))
    return 0 if entry["outcome"] != "refused" else 1


if __name__ == "__main__":
    sys.exit(main())
