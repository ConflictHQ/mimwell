#!/usr/bin/env python3
"""Traceability (#599): pull request links and the task context bundle for an issue.

`build_links` resolves two things for every pull request in the github objects
artifact (profiles/github.json), against the code graph (profiles/code.json):
the issue numbers its body references become `closes` (ids of github.issue
records) and its changed file paths become `touches` (ids of code.module
records). A target that does not exist is never written: it comes back in the
`dangling` report with the reason. The result is the `app/traceability.json`
artifact behind the `trace.change` kind (profiles/traceability.json). A record
also carries `specs` and `decisions` (sorted, only when non-empty): the spec and
decision ids that the touched modules and symbols reference explicitly in the code
graph (`implements_spec`, `follows_decision`). Nothing is read from PR text.
Given an explicit issue-to-story mapping, it also writes `issues`: one `trace.issue`
record per mapped issue, naming the stories (spec-node ids) it implements.

`task_context` answers "what should an agent read for this issue": the issue,
the pull requests that reference it, the modules those pull requests touched, the
symbols defined in those modules and the specs and decisions those modules and
symbols reference (the spec level above the issue), and the stories the issue
implements, through the object-set engine, so the reader's access gate and property
markings apply before anything is returned. `story_context` goes the other way: a
story and the issues that implement it.

No file, clock or network access here, no argparse, no printing;
scripts/traceability-links.py is the CLI.
"""
from __future__ import annotations

import re

import object_sets
from traceability_symbols import symbol_index, symbols_touched

ARTIFACT = "app/traceability.json"
# Per section caps of a task context bundle. Each section is cut at its cap after
# ordering, and `truncated` says which sections were cut.
LIMITS = {"pull_requests": 20, "modules": 50, "symbols": 200, "specs": 50, "decisions": 50, "stories": 20}
# The issues a story context lists.
STORY_ISSUES = 50
_ISSUE_ID = re.compile(r"(?:github\.issue:)?gh-issue-([1-9][0-9]*)$")


def build_links(github: dict, code: dict, repo: str | None = None,
                lines: dict[int, dict[str, list[int]]] | None = None,
                stories: dict[int, list[str]] | None = None) -> tuple[dict, list[dict]]:
    """The traceability artifact and the dangling report.

    `github` is app/github-objects.json, `code` is app/code-graph.json. A changed
    path resolves to the one module with that path; with several repositories in
    the graph, `repo` (owner/name) picks one, otherwise a path held by more than
    one repository is ambiguous and reported. Pull requests with no resolved link
    get no record. Records and the report are sorted, so the output is a pure
    function of the inputs.

    `lines` ({pull request number: {path: changed line numbers}}, from
    traceability_symbols.file_lines) adds `symbols`, the code symbols whose line span
    holds a changed line, to a record; without it no record carries `symbols`.

    `stories` ({issue number: [spec-node id, ...]}, an explicit mapping a person or
    tool supplied) adds `issues` to the artifact: one record per mapped issue that
    exists, with its sorted story ids. A number that is not an issue is dangling.
    Story ids are not checked here: the compile drops a link to a story the well does
    not hold. Without `stories`, `issues` is empty.
    """
    issues = {r["number"]: r["id"] for r in github.get("issues", [])}
    pr_numbers = {r["number"] for r in github.get("pull_requests", [])}
    by_path: dict[str, list[str]] = {}
    for mod in code.get("modules", []):
        if repo is None or mod["repository"] == repo:
            by_path.setdefault(mod["path"], []).append(mod["id"])
    refs = {r["id"]: r for c in ("modules", "symbols") for r in code.get(c, [])}
    index = symbol_index(code, repo) if lines else None
    changes, dangling = [], []
    for pr in sorted(github.get("pull_requests", []), key=lambda r: r["number"]):
        closes, touches = set(), set()
        for n in pr.get("linked_issues", []):
            if n in issues:
                closes.add(issues[n])
            else:
                reason = "is a pull request, not an issue" if n in pr_numbers else "no such issue"
                dangling.append({"pull_request": pr["id"], "link": "closes", "target": f"#{n}", "reason": reason})
        for path in pr.get("changed_files", []):
            hits = by_path.get(path, [])
            if len(hits) == 1:
                touches.add(hits[0])
            else:
                reason = "no such module" if not hits else "ambiguous: several repositories hold this path"
                dangling.append({"pull_request": pr["id"], "link": "touches", "target": path, "reason": reason})
        if closes or touches:
            record = {"id": pr["id"], "title": f"Links of pull request #{pr['number']}",
                      "pull_request": pr["id"], "closes": sorted(closes), "touches": sorted(touches)}
            symbols = symbols_touched((lines or {}).get(pr["number"], {}), code, repo, index)
            if symbols:
                record["symbols"] = symbols
            for field in ("specs", "decisions"):
                ids = sorted({i for m in [*touches, *symbols] for i in refs.get(m, {}).get(field, [])})
                if ids:
                    record[field] = ids
            changes.append(record)
    traced = []
    if stories is not None:
        for number in sorted(stories):
            ids = sorted(set(stories[number]))
            if number not in issues:
                reason = "is a pull request, not an issue" if number in pr_numbers else "no such issue"
                dangling.append({"pull_request": f"#{number}", "link": "stories", "target": ", ".join(ids),
                                 "reason": reason})
                continue
            if ids:
                traced.append({"id": issues[number], "title": f"Stories of issue #{number}",
                               "issue": issues[number], "stories": ids})
    dangling.sort(key=lambda d: (d["pull_request"], d["link"], d["target"]))
    return {"changes": changes, "issues": traced}, dangling


def read_stories(document) -> dict[int, list[str]]:
    """An issue-to-story mapping file: {"stories": {"<issue number>": ["spec:<id>", ...]}}."""
    mapping = document.get("stories") if isinstance(document, dict) else None
    if not isinstance(mapping, dict):
        raise ValueError('a stories file is {"stories": {"<issue number>": ["spec:<id>", ...]}}')
    out = {}
    for key, ids in mapping.items():
        if not (isinstance(key, str) and key.isdigit() and int(key) > 0):
            raise ValueError(f"stories: {key!r} is not an issue number")
        if not isinstance(ids, list) or not ids or any(not isinstance(i, str) or not i.startswith("spec:") for i in ids):
            raise ValueError(f"stories: issue {key} needs a non-empty list of spec:<id> story ids")
        out[int(key)] = ids
    return out


def _issue_node_id(issue) -> str:
    if isinstance(issue, int) and not isinstance(issue, bool) and issue > 0:
        return f"github.issue:gh-issue-{issue}"
    match = _ISSUE_ID.match(issue) if isinstance(issue, str) else None
    if not match:
        raise ValueError("issue must be a number, `gh-issue-<n>` or `github.issue:gh-issue-<n>`")
    return f"github.issue:gh-issue-{match.group(1)}"


def task_context(issue, reader: object_sets.Reader | None, *, schema: dict, store=None,
                 limits: dict | None = None) -> dict:
    """A bounded, deterministic bundle of what the well holds for one issue.

    Sections and their order, each cut at its cap (`LIMITS`, overridable with
    `limits`):

    - `issue`: the issue record, or None when it does not exist or the reader may
      not read it (the two look the same on purpose; every other section is then empty).
    - `pull_requests`: pull requests whose change trace references the issue, by number.
    - `modules`: modules those pull requests touched, by path.
    - `symbols`: symbols defined in those modules, by module, then first line.
    - `specs` and `decisions`: the spec nodes and decisions the touched modules and the
      symbols the pull requests changed reference explicitly (the code pack's `implements_spec` and `follows_decision`
      edges), by id. A reference to a record the well does not hold is absent.

    Ties break by record id. Everything is read through object_sets, so a record
    the reader may not read is absent, a property above their clearance is removed,
    and nothing is reached through an unreadable record: a pull request the reader
    cannot read contributes no modules or symbols either. `truncated` lists the
    sections that held more than their cap.
    """
    caps = dict(LIMITS, **(limits or {}))
    if set(caps) != set(LIMITS) or not all(isinstance(c, int) and not isinstance(c, bool) and 1 <= c < object_sets.MAX_LIMIT
                                           for c in caps.values()):
        raise ValueError(f"limits must name only {', '.join(LIMITS)}, each an integer from 1 to {object_sets.MAX_LIMIT - 1}")
    iid = _issue_node_id(issue)
    start = {"kind": "GithubIssue", "where": [{"property": "id", "eq": iid}]}
    to_prs = [{"link": "closes_issue", "direction": "in", "kind": "TraceChange"},
              {"link": "traces_pull_request", "kind": "GithubPullRequest"}]
    back = [{"link": "traces_pull_request", "direction": "in", "kind": "TraceChange"}]
    queries = {
        "pull_requests": {"from": start, "traverse": to_prs,
                          "sort": [{"property": "number"}]},
        "modules": {"from": start, "traverse": to_prs + back + [{"link": "touches_module", "kind": "CodeModule"}],
                    "sort": [{"property": "path"}]},
        "symbols": {"from": start, "traverse": to_prs + back + [
            {"link": "touches_module", "kind": "CodeModule"},
            {"link": "defined_in", "direction": "in", "kind": "CodeSymbol"}],
                    "sort": [{"property": "module"}, {"property": "line_start"}]},
    }

    queries["stories"] = {"from": start, "traverse": [{"link": "traces_issue", "direction": "in", "kind": "TraceIssue"},
                                                      {"link": "issue_implements_story"}],
                          "sort": [{"property": "id"}]}

    for name, rel in (("specs", "implements_spec"), ("decisions", "follows_decision")):
        # Reached through the modules the pull requests touched and through the symbols
        # their diffs changed (`touches_symbol`, present when the links were built from diffs).
        queries[name] = [{"from": start, "traverse": to_prs + back + [{"link": step, "kind": kind}, {"link": rel}],
                          "sort": [{"property": "id"}]}
                         for step, kind in (("touches_module", "CodeModule"), ("touches_symbol", "CodeSymbol"))]

    def read(query, cap):
        return object_sets.run(dict(query, limit=cap + 1), reader, schema=schema, store=store)["records"]

    found = read({"from": start}, 1)
    out = {"issue": found[0] if found else None, "pull_requests": [], "modules": [], "symbols": [],
           "specs": [], "decisions": [], "stories": [], "limits": {k: caps[k] for k in LIMITS}, "truncated": []}
    if out["issue"] is None:
        return out
    for name, query in queries.items():
        if isinstance(query, list):  # reached through modules and through their symbols: merge, dedupe, order by id
            merged = {r["id"]: r for q in query for r in read(q, caps[name])}
            rows = [merged[i] for i in sorted(merged)]
        else:
            rows = read(query, caps[name])
        if len(rows) > caps[name]:
            out["truncated"].append(name)
        out[name] = rows[:caps[name]]
    return out


def story_context(story: str, reader: object_sets.Reader | None, *, schema: dict, store=None,
                  limit: int = STORY_ISSUES) -> dict:
    """A story (a spec-node, by id) and the issues that implement it, sorted by number.

    The issues come from the explicit issue-to-story mapping (`trace.issue`). Read through
    the object-set engine like `task_context`: a story or issue the reader may not read is
    absent, and a story that is absent gives no issues. Ask `task_context` of each issue
    for its pull requests and code.
    """
    if not isinstance(story, str) or not story.startswith("spec:") or len(story) <= len("spec:"):
        raise ValueError("story must be a spec-node id, `spec:<id>`")
    if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit < object_sets.MAX_LIMIT:
        raise ValueError(f"limit must be an integer from 1 to {object_sets.MAX_LIMIT - 1}")
    found, start = None, None
    for kind in ("Story", "Spec"):  # spec-node compiles to either
        candidate = {"kind": kind, "where": [{"property": "id", "eq": story}]}
        rows = object_sets.run({"from": candidate, "limit": 1}, reader, schema=schema, store=store)["records"]
        if rows:
            found, start = rows[0], candidate
            break
    out = {"story": found, "issues": [], "limit": limit, "truncated": False}
    if found is None:
        return out
    rows = object_sets.run({"from": start, "traverse": [
        {"link": "issue_implements_story", "direction": "in", "kind": "TraceIssue"},
        {"link": "traces_issue", "kind": "GithubIssue"}], "sort": [{"property": "number"}], "limit": limit + 1},
        reader, schema=schema, store=store)["records"]
    out["issues"], out["truncated"] = rows[:limit], len(rows) > limit
    return out
