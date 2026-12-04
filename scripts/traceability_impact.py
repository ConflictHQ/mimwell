#!/usr/bin/env python3
"""Traceability impact (#599): from a pull request to infrastructure and services.

`build_impact` extends the links of scripts/traceability.py across two more packs.
For every pull request in the github objects artifact (profiles/github.json) it
resolves, each only when the target exists:

- `infra_modules`: infrastructure modules (profiles/infrastructure.json) whose
  relative `source` directory holds a changed file. A module source that is not a
  relative path (a registry or git source) has no directory in the repository and
  never matches.
- `infra_resources`: the resources those modules declare. This is the set the change
  can reach, not proof that an apply changed them.
- `services`: architecture elements (profiles/architecture.json) whose
  `implemented_by` names a code module the pull request touched (the `touches` of its
  change trace, app/traceability.json).

The result is the `app/traceability-impact.json` artifact behind the `trace.impact`
kind (profiles/traceability-impact.json).

`impact_context` is `traceability.task_context` plus two sections, `resources` and
`services`, read the same way: through the object-set engine, so the reader's
access gate and property markings apply, and an absent reader is refused.

No file, clock or network access here, no argparse, no printing;
scripts/traceability-impact.py is the CLI.
"""
from __future__ import annotations

import posixpath

import object_sets
import traceability

ARTIFACT = "app/traceability-impact.json"
ELEMENTS = ("systems", "containers", "components", "interfaces", "datastores")
# Per section caps of the extra sections; the base sections keep traceability.LIMITS.
EXTRA_LIMITS = {"resources": 50, "services": 50}


def _source_dir(root: str, source: str) -> str | None:
    """Repository directory of a relative module source, or None."""
    if not source.startswith("."):
        return None
    path = posixpath.normpath(posixpath.join(root, source))
    return None if path.startswith("..") or path.startswith("/") else path


def _module_dirs(root: str, modules: list[dict]) -> list[tuple[str, str]]:
    """(directory, module id) of every module whose source resolves to a repository directory.

    Terraform resolves a relative source against the directory of the calling module,
    so each module is resolved through its `parent` chain, starting at `root`. A
    module reached through a registry or git source has no directory, nor do its children.
    """
    by_id = {m["id"]: m for m in modules}
    memo: dict[str, str | None] = {}

    def resolve(mid: str, seen: frozenset = frozenset()) -> str | None:
        if mid in memo:
            return memo[mid]
        mod = by_id[mid]
        parent = mod.get("parent")
        if not parent or parent not in by_id or parent in seen | {mid}:
            base = root
        else:
            base = resolve(parent, seen | {mid})
        source = mod.get("source")
        path = None if base is None else root if not source else _source_dir(base, source)
        memo[mid] = path
        return path

    return sorted((d, mid) for mid in by_id if (d := resolve(mid)) not in (None, "", ".") and by_id[mid].get("source"))


def build_impact(github: dict, trace: dict, infra: dict, arch: dict, infra_root: str = "") -> tuple[dict, list[dict]]:
    """The impact artifact and the dangling report.

    `infra_root` is the repository directory holding the Terraform root module;
    a module source is relative to its calling module, which starts at it. A pull request that reaches nothing gets no
    record. Records and the report are sorted, so the output is a pure function of
    the inputs.
    """
    root = infra_root.strip("/")
    resources = {r["id"] for r in infra.get("resources", [])}
    modules_by_id = {m["id"]: m for m in infra.get("modules", [])}
    modules_by_dir: dict[str, set[str]] = {}
    for directory, mid in _module_dirs(root, list(modules_by_id.values())):
        modules_by_dir.setdefault(directory, set()).add(mid)
    touched = {c["pull_request"]: set(c["touches"]) for c in trace.get("changes", [])}
    services_by_module: dict[str, set[str]] = {}
    for key in ELEMENTS:
        for element in arch.get(key, []):
            for mid in element.get("implemented_by", []):
                services_by_module.setdefault(mid, set()).add(element["id"])
    impacts, dangling = [], []
    for pr in sorted(github.get("pull_requests", []), key=lambda r: r["number"]):
        modules: set[str] = set()
        for path in pr.get("changed_files", []):
            path = posixpath.normpath(path)
            while path and not path.startswith("/"):
                modules.update(modules_by_dir.get(path, ()))
                path = posixpath.dirname(path)
        reached = set()
        for mid in sorted(modules):
            for rid in modules_by_id[mid].get("resources", []):
                if rid in resources:
                    reached.add(rid)
                else:
                    dangling.append({"pull_request": pr["id"], "link": "infra_resources", "target": rid,
                                     "reason": "no such resource"})
        mine = touched.get(pr["id"], set())
        services = sorted({eid for mid in mine for eid in services_by_module.get(mid, ())})
        if modules or services:
            impacts.append({"id": pr["id"], "title": f"Impact of pull request #{pr['number']}",
                            "pull_request": pr["id"], "infra_modules": sorted(modules),
                            "infra_resources": sorted(reached), "services": services})
    dangling.sort(key=lambda d: (d["pull_request"], d["link"], d["target"]))
    return {"impacts": impacts}, dangling


def impact_context(issue, reader: object_sets.Reader, *, schema: dict, store=None, limits: dict | None = None) -> dict:
    """`traceability.task_context` plus `resources` and `services`.

    `resources` are infrastructure resources and `services` architecture elements
    reached by the pull requests that reference the issue, each sorted by id and cut
    at its cap (`EXTRA_LIMITS`, overridable with `limits`, which may also carry the
    base caps). `limits` in the result states every cap and `truncated` every
    section that held more. The reader is required and the record sections come
    only from records the reader may read: a hidden pull request, impact record,
    resource or element is absent, and nothing is reached through it. An issue the
    reader cannot see gives empty sections.
    """
    if not isinstance(reader, object_sets.Reader):
        raise TypeError("impact_context needs a Reader; there is no unfiltered read")
    caps = dict(EXTRA_LIMITS)
    base = {}
    for name, value in (limits or {}).items():
        (caps if name in EXTRA_LIMITS else base)[name] = value
    if not all(isinstance(c, int) and not isinstance(c, bool) and 1 <= c < object_sets.MAX_LIMIT for c in caps.values()):
        raise ValueError(f"limits must be integers from 1 to {object_sets.MAX_LIMIT - 1}")
    out = traceability.task_context(issue, reader, schema=schema, store=store, limits=base or None)
    out["resources"], out["services"] = [], []
    out["limits"].update(caps)
    if out["issue"] is None:
        return out
    start = {"kind": "GithubIssue", "where": [{"property": "id", "eq": out["issue"]["id"]}]}
    to_impact = [{"link": "closes_issue", "direction": "in", "kind": "TraceChange"},
                 {"link": "traces_pull_request", "kind": "GithubPullRequest"},
                 {"link": "impact_of_pull_request", "direction": "in", "kind": "TraceImpact"}]
    queries = {"resources": to_impact + [{"link": "changes_infra_resource", "kind": "InfraResource"}],
               "services": to_impact + [{"link": "affects_service"}]}
    for name, steps in queries.items():
        rows = object_sets.run({"from": start, "traverse": steps, "sort": [{"property": "id"}],
                                "limit": caps[name] + 1}, reader, schema=schema, store=store)["records"]
        if len(rows) > caps[name]:
            out["truncated"].append(name)
        out[name] = rows[:caps[name]]
    return out
