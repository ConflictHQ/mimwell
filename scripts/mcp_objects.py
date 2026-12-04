#!/usr/bin/env python3
"""Object-set queries and action execution for the MCP server (#590, #589).

brain_mcp.py declares two tools and delegates to this module.

`query` runs an object-set query (object_sets.run) for one MCP caller. The
reader is the caller's own: the View's access gate, identity and clearance. The
query reads the same compiled graph the other read tools serve, through
`ViewStore`, which returns only the nodes and edges the View lets this caller
see. So a record, a link or a property the caller cannot read is absent before
the query filters, sorts, counts or follows a link.

`run_action` executes a declared action type (action_executor.execute) as the
caller. It is offered only when the server was given an `ActionRoute` and the
caller maps to a native principal with roles; the route supplies the store, the
roles and the receipt writer. The caller's clearance is the View's. A receipt
is written for every run, applied, proposed or refused.

Nothing here reads the clock or the network. Stores are opened by the route.
"""
from __future__ import annotations

import json

import marking_release
import markings
import object_sets
from action_executor import execute
from knowledge_operations import StoreError

ACTION_FAILED = "The action could not be run."
ACTION_RESULT_KEYS = ("action", "target", "mode", "outcome", "refusals", "proposal", "request")


class ObjectToolError(Exception):
    """A request the tool refuses; the message is safe to return to the caller."""


class ViewStore:
    """The brain_store accessor verbs over what one View may read."""

    def __init__(self, view):
        self.view = view

    def _node(self, node_id):
        """The node as this caller may read it: the View's own redaction, applied to
        the record and to its typed `data`, keyed by node kind as the server keys it."""
        node = self.view.node(node_id, raw=True)
        if node is None:
            return None
        out = self.view.redact(node)
        decl = marking_release.declaration(self.view.brain.marking_decls, node.get("kind"))
        if decl is not None and "data" in out:
            if isinstance(out["data"], dict):
                out = {**out, "data": markings.redact_record(out["data"], decl[0], self.view.clearance, decl[1],
                                                              getattr(decl, "default", None))}
            else:
                out = {k: v for k, v in out.items() if k != "data"}
        return out

    def get_node(self, node_id):
        return self._node(node_id)

    def search(self, text):
        wanted = str(text).lower()
        nodes = (self._node(n["id"]) for row, n in enumerate(self.view.brain.nodes)
                 if self.view.visible(row) and wanted in str(n.get("kind", "")).lower())
        return sorted((n for n in nodes if n is not None), key=lambda n: n["id"])

    def _readable(self, index, edge, node_id):
        view = self.view
        other = edge["target"] if edge["source"] == node_id else edge["source"]
        if view.scoped and not view._edge_mask[index]:
            return None
        if view.native_adopted:
            key = json.dumps(edge, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
            if key not in view.native_relations.get(edge["source"], set()):
                return None
        return self._node(other)

    def neighbors(self, node_id, direction="both", link=None):
        brain, found = self.view.brain, {}
        if self.view.node(node_id, raw=True) is None:
            return []
        for j in brain.adjacent.get(node_id, ()):
            edge = brain.edges[j]
            if link is not None and str(edge.get("rel") or "related_to") != link:
                continue
            outgoing, incoming = edge["source"] == node_id, edge["target"] == node_id
            if not ((direction in ("out", "both") and outgoing) or (direction in ("in", "both") and incoming)):
                continue
            other = self._readable(j, edge, node_id)
            if other is not None:
                found[other["id"]] = other
        return [found[i] for i in sorted(found)]

    def subgraph(self, ids):
        brain, wanted = self.view.brain, set(ids)
        nodes = {i: self._node(i) for i in wanted}
        edges = []
        for i in sorted(wanted):
            for j in brain.adjacent.get(i, ()):
                edge = brain.edges[j]
                if edge["source"] == i and edge["target"] in wanted and nodes[i] is not None \
                        and self._readable(j, edge, i) is not None:
                    edges.append(edge)
        return {"nodes": [nodes[i] for i in sorted(wanted) if nodes[i] is not None],
                "edges": sorted(edges, key=lambda e: (e["source"], e["target"], str(e.get("rel"))))}


def query(view, query_json):
    """The caller's answer to `query_json`; policy is applied before any result."""
    if not isinstance(query_json, dict):
        raise ObjectToolError("query must be an object-set query object")
    reader = object_sets.Reader(view.clearance, view.email, view.gate)
    try:
        # Markings are applied by ViewStore through the View, so no schema is passed.
        return object_sets.run(query_json, reader, store=ViewStore(view))
    except object_sets.QueryError as exc:
        raise ObjectToolError(str(exc)) from exc


class ActionRoute:
    """Operator wiring for run_action.

    `roles` maps a native principal to the ontology roles it holds, `audit` is
    the append-only receipt writer (action_executor's `audit`), and `open_store`
    is called with the principal and returns the native store to act on (it is
    closed after the run). `commit_grants` names principals that may commit.
    """

    def __init__(self, roles, audit, open_store, commit_grants=()):
        self.roles = {str(k): list(v) for k, v in dict(roles).items()}
        self.audit = audit
        self.open_store = open_store
        self.commit_grants = frozenset(commit_grants)

    def caller(self, actor, clearance):
        roles = self.roles.get(actor)
        return {"roles": roles, "clearance": clearance} if roles else None


class _Gated:
    """A store whose commit is refused for a principal without the commit grant."""

    def __init__(self, store, may_commit):
        self._store, self._may_commit = store, may_commit

    def __getattr__(self, name):
        return getattr(self._store, name)

    def commit(self, *args, **kwargs):
        if not self._may_commit:
            raise PermissionError("commit is not granted")
        return self._store.commit(*args, **kwargs)


def make_runner(route, ontology, actor, authorize, may_commit=None):
    """A `run(action_id, parameters, target, clearance) -> receipt` for one principal.

    `may_commit`, when given, is asked on every run (the host's `proposal.commit` grant);
    otherwise the route's own commit_grants decide."""
    def run(action_id, parameters, target, clearance):
        if authorize() != actor:
            raise ObjectToolError("The caller's identity changed; retry")
        caller = route.caller(actor, clearance)
        if caller is None:
            raise ObjectToolError("Running actions is not enabled for this caller.")
        committing = may_commit() if may_commit is not None else actor in route.commit_grants
        store = route.open_store(actor)
        try:
            return execute(_Gated(store, committing), ontology, action_id, parameters,
                           target, caller, actor, route.audit)
        finally:
            close = getattr(store, "close", None)
            if callable(close):
                close()
    return run


def run_action(view, arguments):
    """Run one declared action as the caller and return the receipt's public fields."""
    runner = getattr(view, "run_action", None)
    if runner is None:
        raise ObjectToolError("Running actions is not enabled for this caller.")
    action_id, target = arguments.get("action"), arguments.get("target")
    parameters = arguments.get("parameters", {})
    if not isinstance(action_id, str) or not action_id.strip() or len(action_id) > 256:
        raise ObjectToolError("action must be a non-empty string of at most 256 characters")
    if not isinstance(target, str) or not target.strip() or len(target) > 512:
        raise ObjectToolError("target must be a non-empty string of at most 512 characters")
    if not isinstance(parameters, dict):
        raise ObjectToolError("parameters must be an object")
    # The run may change the records the View was built from, so the adopted-authority recheck
    # of that View must not turn an applied action into a "view changed" error; the answer
    # below is the receipt, not a read of native data.
    view.state_changed = True
    try:
        receipt = runner(action_id, parameters, target, view.clearance)
    except (StoreError, OSError, ValueError, KeyError):
        # The store's or the filesystem's message can name a path or protected state: never returned.
        raise ObjectToolError(ACTION_FAILED) from None
    return {key: receipt[key] for key in ACTION_RESULT_KEYS}
