"""The well capability vocabulary, standard roles and effective access (#673).

docs/design/adr-well-access-model.md names twelve capabilities and a fixed
role table. This module maps them over what the engine already enforces and
adds no second policy engine: path reads, owners, restricted tools and
clearance still come from access_gate.Gate (the `access` block of
client.config.json); markings come from the four levels of access_gate and
scripts/markings.py. Role grants are data passed in, so a host can supply what
it manages. Nothing here reads files other than the role table, the clock or
the network: callers pass `now`.

  * `standard_roles()` loads scripts/standard-roles.json; `well_roles()` adds a
    well's own roles, accepted only as subsets of the twelve capabilities and
    never under a standard name.
  * `capabilities_of()` is what a principal may do. A closed or unparseable
    access block grants nothing; an open well grants viewer; an owner holds
    owner; every other role comes from an active grant. A grant that has
    expired (or whose expiry cannot be read) is inactive, and a grant to a team
    counts only while the principal is an active member.
  * Store reviewer grants (`reviewer_grants()`, from a store contract's readers
    and reviewers) count as reviewer grants. Typed owners in `access.owners`
    (`team:`, `agent:`, `app:` ids) resolve against the principal's teams and
    own typed id. `check_action()` also needs one of an action type's roles
    (#589) on top of run-actions.
  * Unattended agents are limited to read, search and propose. An agent acting
    for a person carries that person's capabilities and nothing more; an app
    holds only what it declares, never above its installing user.
  * `check()` answers one request on a surface (answer, traversal, export,
    federation), narrowed by path reads, restricted tools and markings, and
    names the capability in its denial. `who_can()` answers the other way.
  * `audit_entry()` is the log shape: capability, outcome, the acting principal
    and, for agents and apps, the person they act for.

Everything fails closed: an unknown role, kind, capability or marking grants
nothing and reveals nothing.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import access_gate
import markings

CAPABILITIES = ("discover", "read", "search", "export", "propose", "review", "edit", "run-actions",
                "manage-ontology", "federate", "administer", "vault")
ROLES_FILE = Path(__file__).with_name("standard-roles.json")
_PERSON, _AGENT, _APP = "person", "agent", "app"

# The existing tool names (Worker TOOLS, scripts/brain_mcp.py TOOLS) and the
# capability each exercises. A tool not listed here is not granted.
TOOL_CAPABILITY = {
    "search_graph": "search", "search_knowledge": "search", "search_records": "search",
    "query_objects": "search", "run_metric": "search",
    "read_doc": "read", "read_record": "read", "list_definitions": "read", "resolve_metric": "read",
    "read_correction_basis": "read", "task_context": "read",
    "propose_change": "propose", "run_action": "run-actions",
    "code_context": "read", "navigate": "read",
    "update_record": "edit", "add_record": "edit", "set_status": "edit",
}
# The Worker tools each MCP tool serves. This is the one table: scripts/brain_mcp.py
# (a host module, which may import this policy module but not the other way round)
# uses it as its own TOOL_SOURCES. The MCP tool is offered when it is not restricted
# itself and any source tool is allowed, as brain_mcp.tools() decides.
TOOL_SOURCES = {
    "search_records": ("search_graph", "search_knowledge"),
    "read_record": ("search_graph", "read_doc"),
    "list_definitions": ("search_graph",),
    "resolve_metric": ("search_graph",),
    "run_metric": ("search_graph",),
    "query_objects": ("search_graph",),
    "task_context": ("search_graph",),
}
# A derived output never exceeds its parts (ADR precedence 3): each surface
# needs the capabilities of every part it is built from, and is then filtered
# record by record.
SURFACES = {
    "answer": ("search",),
    "traversal": ("search", "read"),
    "export": ("read", "export"),
    "federation": ("read", "federate"),
}
_MARKINGS = access_gate.CLEARANCE_LEVELS


def standard_roles(path=ROLES_FILE) -> dict:
    """The standard role table: {role: frozenset of capabilities}. Raises ValueError if it is invalid."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    roles = {}
    for name, body in data["roles"].items():
        caps = body["capabilities"]
        if not caps or any(c not in CAPABILITIES for c in caps):
            raise ValueError(f"standard role {name} names an unknown capability")
        roles[name] = frozenset(caps)
    if tuple(data["capabilities"]) != CAPABILITIES:
        raise ValueError("standard-roles.json capabilities differ from scripts/capabilities.py")
    return roles


def unattended_ceiling(path=ROLES_FILE) -> frozenset:
    return frozenset(json.loads(Path(path).read_text(encoding="utf-8"))["unattended_ceiling"])


def well_roles(defined, standard=None):
    """The role table a well works with: standard roles plus the well's own.

    `defined` is {name: [capability, ...]}. A well role must be a non-empty
    subset of the twelve capabilities and may not reuse a standard name; a role
    that is not is left out. Returns (roles, problems).
    """
    roles = dict(standard if standard is not None else standard_roles())
    problems = []
    if defined is None:
        return roles, problems
    if not isinstance(defined, dict):
        return roles, ["well roles must be an object of {name: [capability, ...]}"]
    for name, caps in defined.items():
        if not isinstance(name, str) or not name:
            problems.append("well role names must be non-empty strings")
        elif name in roles:
            problems.append(f"role {name}: a standard role cannot be redefined")
        elif not isinstance(caps, list) or not caps or not all(isinstance(c, str) for c in caps):
            problems.append(f"role {name}: needs a non-empty list of capabilities")
        elif any(c not in CAPABILITIES for c in caps):
            unknown = sorted({c for c in caps if c not in CAPABILITIES}, key=str)
            problems.append(f"role {name}: unknown capability {', '.join(unknown)}; a well cannot invent capabilities")
        else:
            roles[name] = frozenset(caps)
    return roles, problems


class WellPolicy:
    """One well's access gate, role table and grants.

    `grants` is a list of {principal, role, expires?, granted_by?, reason?};
    `principal` is an identity (email) or a typed team id (`team:<guid>`).
    """

    def __init__(self, gate, grants=(), roles=None, clearance_map=None, store_rules=None):
        self.gate = gate
        self.clearance_map = clearance_map or {}
        self.grants = list(grants or ()) + reviewer_grants(store_rules)
        self.roles = roles if roles is not None else standard_roles()


def reviewer_grants(rules) -> list:
    """Reviewer grants from a store contract's rules ({readers, reviewers}).

    The store lets a person review only when named in both lists
    (knowledge_store source_reviewer, an exact match), so only such identities get the
    reviewer role; anything malformed yields none.
    """
    if not isinstance(rules, dict):
        return []
    readers, reviewers = rules.get("readers"), rules.get("reviewers")
    if not isinstance(readers, (list, tuple)) or not isinstance(reviewers, (list, tuple)):
        return []
    named = {r for r in readers if isinstance(r, str)}
    return [{"principal": r, "role": "reviewer", "granted_by": "store"}
            for r in reviewers if isinstance(r, str) and r in named]


def _aware(moment):
    if not isinstance(moment, datetime):
        raise TypeError("now must be a datetime")
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def _expired(grant, now) -> bool:
    """True when the grant has lapsed. An expiry present but unreadable counts as lapsed."""
    if "expires" not in grant or grant["expires"] is None:
        return False
    try:
        when = datetime.fromisoformat(str(grant["expires"]).replace("Z", "+00:00"))
    except ValueError:
        return True
    return _aware(when) <= _aware(now)


def _ident(value) -> str:
    return value.strip().lower() if isinstance(value, str) else ""


def active_grants(grants, principal, now) -> list:
    """The grants in force for a person: unexpired, and for a team only while a member."""
    me = _ident(principal.get("id"))
    teams = {t for t in principal.get("teams") or () if isinstance(t, str)}
    out = []
    for grant in grants or ():
        if not isinstance(grant, dict) or not isinstance(grant.get("role"), str) or _expired(grant, now):
            continue
        who = grant.get("principal")
        if isinstance(who, str) and who.startswith("team:"):
            if who in teams:
                out.append(grant)
        elif me and _ident(who) == me:
            out.append(grant)
    return out


def _typed_ids(principal) -> set:
    """The typed ids a principal can hold an owner by: `team:` ids from its teams,
    and its own id only when the id's kind prefix matches the principal's kind."""
    ids = {t for t in principal.get("teams") or () if isinstance(t, str) and t.startswith("team:")}
    own = principal.get("id")
    if isinstance(own, str) and principal.get("kind") in (_AGENT, _APP) and own.startswith(f"{principal['kind']}:"):
        ids.add(own)
    return {i for i in ids if access_gate._typed_principal(i) is not None}


def _typed_owner(gate, principal) -> bool:
    # Gate matches typed owners only against a host-verified token; here the
    # principal's own declared teams and id stand in, as for grants.
    return bool(_typed_ids(principal) & {o for o in getattr(gate, "_owners", ()) if isinstance(o, str)})


def _person_roles(policy, principal, now) -> frozenset:
    """The role names a person holds: viewer, owner (named or by typed owner), and active grants."""
    gate = policy.gate
    if gate.lockdown:
        return frozenset()
    identity = _ident(principal.get("id"))
    roles = {"viewer"}
    if gate.present and ((identity and gate.is_owner(identity)) or _typed_owner(gate, principal)):
        roles.add("owner")
    roles |= {g["role"] for g in active_grants(policy.grants, principal, now) if g["role"] in policy.roles}
    return frozenset(roles)


def _person_caps(policy, principal, now) -> frozenset:
    return frozenset().union(*(policy.roles[r] for r in _person_roles(policy, principal, now)))


def _acted_person(principal):
    """The person an agent or app acts for, else None. Nothing else is honoured."""
    if not isinstance(principal, dict) or principal.get("kind") not in (_AGENT, _APP):
        return None
    acts_for = principal.get("acts_for")
    return acts_for if isinstance(acts_for, dict) and acts_for.get("kind") == _PERSON else None


def _actor_id(principal) -> str:
    """The identity the gate sees, chosen as capabilities_of chooses: the person an
    agent or app acts for, else a person's or agent's own id. An app alone has none."""
    if not isinstance(principal, dict):
        return ""
    person = _acted_person(principal)
    if person is not None:
        return _ident(person.get("id"))
    return _ident(principal.get("id")) if principal.get("kind") in (_PERSON, _AGENT) else ""


def _clearance(policy, actor) -> str:
    """The higher of the access block's clearance and the markings clearance map, as brain_mcp computes it."""
    granted = (policy.gate.clearance_for(actor), markings.clearance_for(policy.clearance_map, actor))
    return max(granted, key=lambda level: _rank(level, _MARKINGS[0]))


def _holds_owner(policy, principal) -> bool:
    """Whether the principal is an owner by a typed id (the gate sees these only from a host-verified token)."""
    gate = policy.gate
    owner = _acted_person(principal) or principal
    return bool(gate.present and not gate.lockdown and _typed_owner(gate, owner))


def _can_read(policy, principal, path, actor) -> bool:
    return _holds_owner(policy, principal) or policy.gate.can_read(path, actor)


def _tool_allowed(policy, tool, actor, principal=None) -> bool:
    name = str(tool).lower()
    if principal is not None and _holds_owner(policy, principal):
        return True
    if not policy.gate.tool_allowed(name, actor):
        return False
    sources = TOOL_SOURCES.get(name)
    return sources is None or any(policy.gate.tool_allowed(s, actor) for s in sources)


def capabilities_of(policy, principal, now) -> frozenset:
    """What `principal` may do in the well. `principal` is {id, kind, teams?, acts_for?, unattended?, declares?}."""
    if not isinstance(principal, dict):
        return frozenset()
    kind = principal.get("kind")
    if kind == _PERSON:
        return _person_caps(policy, principal, now)
    person = _acted_person(principal)
    if kind == _AGENT:
        if person is not None:
            caps = _person_caps(policy, person, now)
            if not principal.get("unattended"):
                return caps
        else:
            caps = _person_caps(policy, principal, now)
        return caps & unattended_ceiling()
    if kind == _APP:
        declared = {c for c in principal.get("declares") or () if c in CAPABILITIES}
        return (_person_caps(policy, person, now) & declared) if person is not None else frozenset()
    return frozenset()


def _rank(level, fallback):
    return _MARKINGS.index(level) if isinstance(level, str) and level in _MARKINGS else _MARKINGS.index(fallback)


def _acting_for(principal):
    person = _acted_person(principal)
    return _ident(person.get("id")) if person is not None else None


def check(policy, principal, now, capability=None, *, surface=None, tool=None, record=None) -> dict:
    """One decision: {allowed, capability, reason, ...}, naming the capability that decided it.

    Give a `capability`, a `surface` (answer, traversal, export, federation) or
    a `tool` name. `record` is {paths?: [path], marking?: level}: the paths
    must be readable and the marking within the principal's clearance, as for
    any record read one at a time.
    """
    needs, label = (), capability
    if tool is not None:
        label = TOOL_CAPABILITY.get(str(tool).lower())
        needs = (label,) if label else ()
    elif surface is not None:
        needs = SURFACES.get(surface, ())
        label = needs[-1] if needs else None
    elif capability in CAPABILITIES:
        needs = (capability,)
    result = {"allowed": False, "capability": label, "surface": surface, "tool": tool}
    if not needs or any(c not in CAPABILITIES for c in needs):
        result["reason"] = f"unknown {'tool' if tool is not None else 'surface' if surface is not None else 'capability'}: nothing is granted"
        return result
    held = capabilities_of(policy, principal, now)
    for cap in needs:
        if cap not in held:
            result["capability"] = cap
            result["reason"] = f"{cap} is not held"
            return result
    actor = _actor_id(principal)
    if tool is not None and not _tool_allowed(policy, tool, actor, principal):
        result["reason"] = f"{label}: tool {tool} is restricted by the access block"
        return result
    if record is not None:
        paths = record.get("paths") if isinstance(record, dict) else None
        if not isinstance(record, dict) or (paths is not None and (
                not isinstance(paths, (list, tuple)) or not all(isinstance(p, str) for p in paths))):
            result["capability"] = "read"
            result["reason"] = "read: record is malformed"
            return result
        for path in paths or ():
            if not _can_read(policy, principal, path, actor):
                result["capability"] = "read"
                result["reason"] = f"read: {path} is restricted"
                return result
        marking = record.get("marking")
        if marking is not None and _rank(marking, _MARKINGS[-1]) > _rank(_clearance(policy, actor), _MARKINGS[0]):
            result["capability"] = "read"
            result["reason"] = "read: above the principal's clearance"
            return result
    result["allowed"] = True
    result["reason"] = "allowed"
    return result


def check_action(policy, principal, now, action_type) -> dict:
    """Whether the principal may run an action type (#589).

    Needs the run-actions capability, the run_action tool as the access block
    leaves it, and one of the action type's `roles` among the roles the person
    (or the person an agent or app acts for) holds. Names run-actions on denial.
    """
    decision = check(policy, principal, now, tool="run_action")
    if not decision["allowed"]:
        return decision
    wanted = action_type.get("roles") if isinstance(action_type, dict) else None
    person = _acted_person(principal) or principal
    held = _person_roles(policy, person, now)
    if not isinstance(wanted, list) or not wanted or not held & {r for r in wanted if isinstance(r, str)}:
        return {**decision, "allowed": False, "capability": "run-actions",
                "reason": "run-actions: none of the action type's roles is held"}
    return decision


def denial(decision) -> str:
    """The sentence for a refused decision, in the capability vocabulary."""
    return f"denied: {decision.get('capability') or 'unknown'} ({decision.get('reason')})"


def audit_entry(decision, principal, now) -> dict:
    """The audit shape: the capability checked, the outcome, who acted and for whom."""
    entry = {"event": "access-check", "capability": decision.get("capability"),
             "allowed": bool(decision.get("allowed")), "reason": decision.get("reason"),
             "principal": principal.get("id") if isinstance(principal, dict) else None,
             "at": _aware(now).isoformat()}
    for key in ("surface", "tool"):
        if decision.get(key):
            entry[key] = decision[key]
    acting = _acting_for(principal)
    if acting:
        entry["acting_for"] = acting
    return entry


def effective_access(policy, principal, now, *, paths=(), tools=()) -> dict:
    """What this principal can reach and do: capabilities, surfaces, and answers for the given paths and tools."""
    caps = capabilities_of(policy, principal, now)
    actor = _actor_id(principal)
    return {
        "capabilities": [c for c in CAPABILITIES if c in caps],
        "surfaces": [s for s, needs in SURFACES.items() if all(c in caps for c in needs)],
        "clearance": _clearance(policy, actor) if actor else _MARKINGS[0],
        "paths": {p: bool(caps) and "read" in caps and _can_read(policy, principal, p, actor) for p in paths},
        "tools": {t: check(policy, principal, now, tool=t)["allowed"] for t in tools},
    }


def who_can(policy, principals, now, *, surface=None, capability=None, record=None) -> list:
    """The ids among `principals` for whom the check passes: who can see a record, or use a surface."""
    return [p["id"] for p in principals
            if check(policy, p, now, capability, surface=surface, record=record)["allowed"]]


def visible_properties(policy, principal, now, properties) -> dict:
    """{name: marking} narrowed to what the principal's clearance covers; hidden unless `read` is held."""
    if "read" not in capabilities_of(policy, principal, now):
        return {}
    actor = _actor_id(principal)
    clearance = _rank(_clearance(policy, actor), _MARKINGS[0]) if actor else 0
    return {name: marking for name, marking in properties.items()
            if _rank(marking, _MARKINGS[-1]) <= clearance}
