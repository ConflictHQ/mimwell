#!/usr/bin/env python3
"""Merge checks for an ontology proposal (#571).

    python3 scripts/ontology-merge-checks.py <proposal.json> [--recipe ID@VERSION] [--output FILE]

Runs on a proposal made by ontology-propose.py (#570), reads both of its commits
from git, works only in temporary copies and writes one report
(schemas/ontology-merge-checks.schema.json) with one result per check:

  1 compose        the branch registry composes; compose-schema.py --check and
                   check-brain-schema.py (the ontology check) pass on a copy of the
                   branch tree; the proposal still describes these two commits.
  2 recompile      the brain is recompiled from the base commit's sources under the
                   branch ontology; every node and edge is validated against the new
                   registry (payload schemas, kind mapping and id conventions, relation
                   domain and range) and each failing record is named, as is any record
                   that compiled under the base ontology and no longer does. Relation domain
                   and range are evaluated edge by edge even while records fail. Records held
                   in an adopted SQLite authority are read from a copy of its file (never
                   the live one) and checked under both registries beside the file-held
                   records; an authority that cannot be read is noted in the details.
  3 semver         the proposal's class (the highest class of its tasks, which must match
                   a fresh diff) is checked against check 2: breakage under any class but
                   major is a wrong classification. Fails closed.
  4 migration-plan a major proposal needs `migrationPlan` attached to it
                   (schemas/ontology-migration-plan.schema.json) covering every major task, and
                   the before/after conformance evidence of the adopted authority, made on a
                   copy (attached as `conformance`; a migration that would change a record or
                   event fails). When the plan is accepted, the records check 2 names are
                   covered by it and check 2 passes.
  5 compatibility  the brain-upgrade.py comparison between the base and branch trees for
                   --recipe, attached whole; skipped when no recipe is given. `--recipe auto`
                   chooses the recipe the instance adopted (see adopted_recipe); that comparison is
                   advisory (reported, never failing), because the stock recipe cannot describe an
                   instance's own ontology changes.

A check is `pass`, `fail` or `skipped`. The report is `blocked` when any check fails.
A check whose input failed earlier is skipped, and the report is blocked anyway.
Exit code 0 when passing, 2 when blocked, 1 when the checks could not run.

No clock and no randomness: the same proposal gives the same bytes. The live
well is never written; compiling and checking happen in temp copies of the
commits, run with this engine's own scripts and schemas.
"""
from __future__ import annotations

import argparse
import contextlib
import importlib.util
import json
import json_numbers as numeric_json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import ontology  # noqa: E402
from ontology_git import run as git_run  # noqa: E402
import ontology_merge_evidence as evidence  # noqa: E402
from jsonschema import Draft202012Validator  # noqa: E402

FORMAT = "ontology-merge-checks/v1"
CLASS_ORDER = ("patch", "minor", "major")
CHECK_IDS = ("compose", "recompile", "semver", "migration-plan", "compatibility")


class MergeCheckError(ValueError):
    pass


def _load(filename: str, name: str):
    spec = importlib.util.spec_from_file_location(name, HERE / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _schema(name: str) -> Draft202012Validator:
    return Draft202012Validator(json.loads((ROOT / "schemas" / name).read_text(encoding="utf-8")))


def _problems(validator, value) -> list[str]:
    return [f"{'/'.join(map(str, e.path)) or '$'}: {e.message}" for e in validator.iter_errors(value)]


def _result(check: str, status: str, summary: str, details=None, **extra) -> dict:
    out = {"id": check, "status": status, "summary": summary, "details": list(details or [])}
    out.update(extra)
    return out


def declared_class(proposal: dict) -> str:
    """The highest semver class among the tasks; a proposal with no tasks is a patch."""
    classes = [t["semver"]["class"] for t in proposal["tasks"]]
    return max(classes, key=CLASS_ORDER.index) if classes else "patch"


def _extract(root: Path, commit: str, prefix: str, destination: Path) -> Path:
    """Materialize exact regular Git blobs, without links, filters or export attributes."""
    if (not isinstance(prefix, str) or "\x00" in prefix or prefix.startswith("/")
            or prefix and any(part in ("", ".", "..") or part.lower() == ".git"
                              for part in prefix.removesuffix("/").split("/"))):
        raise MergeCheckError("the validation well prefix must be a plain relative directory")
    # git archive honors export-ignore/export-subst, so it can omit or rewrite
    # committed data. Read the tree and objects directly; no checkout filters run.
    listing = git_run(root, "ls-tree", "-r", "-z", "-l", "--full-tree", commit,
                      *(["--", ":(literal)" + prefix] if prefix else []),
                             capture_output=True, check=False)
    if listing.returncode or len(listing.stdout) > 32 * 1024 * 1024:
        raise MergeCheckError("the validation source tree cannot be inspected")
    rows, sizes, total = [], {}, 0
    for entry in listing.stdout.split(b"\0"):
        if not entry:
            continue
        metadata, separator, name = entry.partition(b"\t")
        fields = metadata.split()
        if (not separator or not name or len(fields) != 4
                or fields[0] not in (b"100644", b"100755") or fields[1] != b"blob"):
            raise MergeCheckError("validation snapshots require regular committed files; symbolic links and submodules are refused")
        if any(part in (b"", b".", b"..") or part.lower() == b".git" for part in name.split(b"/")):
            raise MergeCheckError("the validation source path is unsafe")
        if not fields[3].isdigit():
            raise MergeCheckError("the validation source size is invalid")
        size = int(fields[3])
        total += size
        if size > 128 * 1024 * 1024 or total > 512 * 1024 * 1024 or len(rows) >= 100_000:
            raise MergeCheckError("the validation source exceeds its file or byte bound")
        rows.append((name, fields[0], fields[2]))
        sizes[fields[2]] = size
    # Batch object reads avoid one subprocess per file while bounding each batch
    # to 16 MiB (or a single explicitly bounded larger blob).
    blobs, batch, batch_size = {}, [], 0

    def consume():
        if not batch:
            return
        result = git_run(root, "cat-file", "--batch",
                                input=b"\n".join(batch) + b"\n", capture_output=True, check=False)
        if result.returncode:
            raise MergeCheckError("the validation source blobs cannot be read")
        cursor = 0
        for oid in batch:
            header = oid + b" blob " + str(sizes[oid]).encode("ascii") + b"\n"
            if result.stdout[cursor:cursor + len(header)] != header:
                raise MergeCheckError("the validation source blob inventory changed")
            cursor += len(header)
            stop = cursor + sizes[oid]
            if result.stdout[stop:stop + 1] != b"\n":
                raise MergeCheckError("the validation source blob is truncated")
            blobs[oid] = result.stdout[cursor:stop]
            cursor = stop + 1
        if cursor != len(result.stdout):
            raise MergeCheckError("the validation source blob batch has unexpected output")

    for oid in sizes:
        if batch and (len(batch) >= 1024 or batch_size + sizes[oid] > 16 * 1024 * 1024):
            consume()
            batch, batch_size = [], 0
        batch.append(oid)
        batch_size += sizes[oid]
    consume()
    destination.mkdir(parents=True)
    for name, mode, oid in rows:
        path = destination / os.fsdecode(name)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(blobs[oid])
        path.chmod(0o755 if mode == b"100755" else 0o644)
    return destination / prefix if prefix else destination


def _with_engine(tree: Path) -> None:
    """Run this engine's own checks on a tree: its scripts and schemas replace the tree's."""
    if tree.is_symlink() or not tree.is_dir():
        raise MergeCheckError("the validation snapshot must be a real directory")
    # Validate both destinations before copying anything. An archived symlink
    # must not redirect a copy outside this disposable validation snapshot.
    for name in ("scripts", "schemas"):
        destination = tree / name
        if (destination.is_symlink() or destination.exists() and not destination.is_dir()
                or any(path.is_symlink() for path in destination.rglob("*"))):
            raise MergeCheckError("snapshot validation scripts and schemas cannot contain symbolic links")
    # Overlay copying retains untrusted modules (including json.py and cached
    # bytecode) beside the engine's scripts, where Python can import them.
    # Keep instance schema data, but run only this engine's complete code tree.
    if (tree / "scripts").exists():
        shutil.rmtree(tree / "scripts")
    for name in ("scripts", "schemas"):
        shutil.copytree(ROOT / name, tree / name, dirs_exist_ok=True,
                        ignore=shutil.ignore_patterns("__pycache__"))


def _run(tree: Path, script: str, *args: str) -> tuple[int, str]:
    if script not in ("compose-schema.py", "check-brain-schema.py"):
        raise MergeCheckError("the validation script is not an installed ontology check")
    directory = (tree / "scripts").absolute()
    selected = directory / script
    # -I excludes inherited Python paths and user startup hooks. Add only the
    # scripts tree _with_engine replaced with this installation's trusted code.
    bootstrap = ("import runpy,sys; directory,script,*arguments=sys.argv[1:]; "
                 "sys.path.insert(0,directory); sys.argv=[script,*arguments]; "
                 "runpy.run_path(script,run_name='__main__')")
    try:
        done = subprocess.run([sys.executable, "-I", "-c", bootstrap, str(directory), str(selected), *args],
                              cwd=tree, capture_output=True, text=True, check=False, timeout=30)
    except subprocess.TimeoutExpired:
        return 124, "Installed ontology validation exceeded its 30 second subprocess deadline"
    return done.returncode, (done.stdout + done.stderr).strip()


def check_compose(propose, root: Path, proposal: dict, prefix: str, branch_tree: Path) -> dict:
    details = []
    for side in ("base", "branch"):
        try:
            registry = propose.read_registry(root, proposal[side]["commit"], prefix)
        except propose.ProposalError as exc:
            return _result("compose", "fail", f"the {side} registry does not compose", [str(exc)])
        if registry["sha256"] != proposal[side]["registrySha256"]:
            details.append(f"the {side} registry composes to {registry['sha256']}, not the "
                           f"{proposal[side]['registrySha256']} the proposal records: the proposal is stale")
    for label, script in (("compose-schema.py --check", "compose-schema.py"),
                          ("check-brain-schema.py", "check-brain-schema.py")):
        args = ("--check",) if script == "compose-schema.py" else ()
        code, output = _run(branch_tree, script, *args)
        if code:
            details.append(f"{label} failed on the branch tree: {output}")
    if details:
        return _result("compose", "fail", "the branch registry does not pass the existing checks", details)
    return _result("compose", "pass", "the branch registry composes and passes schema-check and the ontology check")


@contextlib.contextmanager
def _validation_deferred():
    """Let gen-brain compile to the end so every failing record can be named afterwards."""
    saved = ontology.Registry.validate_records, ontology.Registry.validate_graph
    ontology.Registry.validate_records = lambda self, nodes, edges: None
    ontology.Registry.validate_graph = lambda self, graph, **kwargs: None
    try:
        yield
    finally:
        ontology.Registry.validate_records, ontology.Registry.validate_graph = saved


def _compile(gen_brain, tree: Path, held: tuple[list, list]) -> tuple[object, dict]:
    with _validation_deferred():
        registry = ontology.load_registry(tree)
        return registry, _load("ontology-preview.py", "ontology_preview_for_merge_checks").with_authority(
            gen_brain.build(str(tree)), *held)


def violations(registry, graph: dict) -> list[dict]:
    """One entry per failing node or edge, named by id, through the registry's own validation."""
    found = []
    for node in graph["nodes"]:
        try:
            registry.validate_records([node], [])
        except ontology.OntologyError as exc:
            found.append({"record": node["id"], "problems": str(exc).splitlines()})
    for edge in graph["edges"]:
        try:
            registry.validate_records([], [edge])
        except ontology.OntologyError as exc:
            found.append({"record": f"{edge.get('source')} -[{edge.get('rel')}]-> {edge.get('target')}",
                          "problems": str(exc).splitlines()})
    found = evidence.merge_relation_problems(found, registry, graph)
    if not found:
        try:
            registry.validate_graph(graph, require_binding=True)
        except ontology.OntologyError as exc:
            found.append({"record": "graph", "problems": str(exc).splitlines()})
    return found


def check_recompile(base_tree: Path, recompile_tree: Path, branch_composed: dict,
                    held: tuple[list, list] = ([], []), notes: list[str] = ()) -> dict:
    gen_brain = _load("gen-brain.py", "gen_brain_for_merge_checks")
    (recompile_tree / "brain-schema.json").write_text(
        numeric_json.dumps(branch_composed, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    try:
        base_registry, base_graph = _compile(gen_brain, base_tree, held)
        registry, graph = _compile(gen_brain, recompile_tree, held)
    except Exception as exc:  # noqa: BLE001 - any compile failure is a failed check, with its message
        return _result("recompile", "fail", "the brain does not recompile under the branch ontology",
                       [f"{type(exc).__name__}: {exc}", *notes], records=[])
    if registry is None:
        return _result("recompile", "skipped", "the branch registry declares no `registry` header, so records "
                       "cannot be validated against it", records=[])
    found = violations(registry, graph)
    if base_registry is not None:
        kept = {n["id"] for n in graph["nodes"]}
        for node in base_graph["nodes"]:
            if node["id"] not in kept:
                found.append({"record": node["id"], "problems": ["compiled under the base ontology and no "
                                                                  "longer compiles under the branch ontology"]})
    if found:
        names = ", ".join(v["record"] for v in found[:5]) + (" ..." if len(found) > 5 else "")
        return _result("recompile", "fail", f"{len(found)} record(s) fail under the branch ontology: {names}",
                       [f"{v['record']}: {'; '.join(v['problems'])}" for v in found] + list(notes), records=found)
    return _result("recompile", "pass", f"all {len(graph['nodes'])} node(s) and {len(graph['edges'])} edge(s) "
                   "validate under the branch ontology", notes, records=[])


def cover_with_plan(recompile: dict, plan: dict) -> dict:
    """A major proposal whose attached plan is accepted owns its breakage: the named records are the
    migration's work, so check 2 reports them but no longer fails. A recompile that did not complete
    (no records named) stays failed."""
    if recompile["status"] != "fail" or not recompile["records"] or plan["status"] != "pass":
        return recompile
    return _result("recompile", "pass", f"{len(recompile['records'])} record(s) break under the branch "
                   "ontology and are covered by the attached migration plan", recompile["details"],
                   records=recompile["records"])


def _classes(proposal: dict) -> list:
    return sorted((t["id"], t["semver"]["class"]) for t in proposal["tasks"])


def check_semver(propose, root: Path, proposal: dict, prefix: str, recompile: dict, compose: dict) -> dict:
    declared = declared_class(proposal)
    if compose["status"] != "pass":
        return _result("semver", "skipped", "the class cannot be confirmed until check 1 passes")
    broken = recompile["records"] or recompile["status"] == "fail"
    if broken and declared != "major":
        names = [v["record"] for v in recompile["records"]] or ["the recompile did not complete"]
        return _result("semver", "fail", f"wrongly classified {declared}: the recompile breaks "
                       + ", ".join(names[:5]), ["required class: major"])
    fresh = propose.build_proposal(root, proposal["base"]["commit"], proposal["branch"]["commit"],
                                   prefix=prefix, reviewers=proposal["reviewers"], exact_numbers=proposal.get("exactNumbers") is True)
    if _classes(fresh) != _classes(proposal):
        return _result("semver", "fail", "the proposal's tasks differ from a fresh diff of its two commits",
                       ["regenerate the proposal with ontology-propose.py"])
    if recompile["status"] == "skipped":
        return _result("semver", "pass", f"classified {declared}; the recompile had nothing to compare")
    return _result("semver", "pass", f"classified {declared}, consistent with the recompile")


def check_migration_plan(proposal: dict, root: Path | None = None, scratch: Path | None = None) -> dict:
    """Check 4. A major proposal also needs conformance evidence for the adopted authority, made on a copy
    of it under `scratch` from the well at `root`; a migration that changes a record or event, or evidence
    that cannot be produced, fails the check."""
    declared = declared_class(proposal)
    if declared != "major":
        return _result("migration-plan", "skipped", f"not required for a {declared} proposal")
    plan = proposal.get("migrationPlan")
    if plan is None:
        return _result("migration-plan", "fail", "a major proposal needs a migration plan attached as "
                       "`migrationPlan`; none is attached")
    problems = _problems(_schema("ontology-migration-plan.schema.json"), plan)
    if not problems:
        if plan["proposalId"] != proposal["id"]:
            problems.append(f"proposalId {plan['proposalId']} is not this proposal ({proposal['id']})")
        covered = {s["task"] for s in plan["steps"]}
        for task in proposal["tasks"]:
            if task["semver"]["class"] == "major" and task["id"] not in covered:
                problems.append(f"no step covers the major task {task['id']}")
    if problems:
        return _result("migration-plan", "fail", "the attached migration plan is not acceptable", problems)
    try:
        conformance = evidence.authority_conformance(root, scratch)
    except Exception as exc:  # noqa: BLE001 - evidence that cannot be made is a refusal, with its message
        return _result("migration-plan", "fail", "the before/after conformance evidence could not be made",
                       [f"{type(exc).__name__}: {exc}"])
    return _result("migration-plan", "pass", f"a migration plan with {len(plan['steps'])} step(s) covers every "
                   "major task and the conformance evidence holds", conformance=conformance)


def compatibility_report(base_root: Path, branch_root: Path, recipe: str, as_of: str) -> dict:
    """The brain-upgrade.py comparison between two trees, built with its own functions."""
    from brain_recipes import read_catalog  # noqa: PLC0415
    from brain_upgrade import compare, observe  # noqa: PLC0415
    identity, _, version = recipe.rpartition("@")
    if not identity or not version:
        raise MergeCheckError("recipe must be an exact id@version")
    sides = []
    for tree in (base_root, branch_root):
        sides.append(observe([read_catalog(tree)], tree,
                             {"id": identity, "version": version}, as_of=as_of))
    return compare(*sides)


ADOPTABLE_RECIPES = ("example.company", "example.topic", "example.personal", "example.project")


def adopted_recipe(tree: Path) -> str | None:
    """The `id@version` of the recipe a tree's instance adopted, or None when it cannot be told.

    An instance records its ontology composition (`profile.base` and `profile.overlays`) and its scope
    level, not the recipe it was scaffolded from, so the recipe is the one of the scaffold purposes whose
    ontology layers and scope level match, at the highest version in the tree's own catalog. None when
    there is no catalog or config, or not exactly one purpose matches."""
    config = tree / "client.config.json"
    if not (config.is_file() and ((tree / "recipes" / "catalog.json").is_file()
                                  or (tree / "recipes" / "catalog" / "index.json").is_file())):
        return None
    try:
        settings = json.loads(config.read_text(encoding="utf-8"))
        from brain_recipes import Catalog, read_catalog  # noqa: PLC0415
        document = read_catalog(tree)
        resolver = Catalog([document])
        profile = settings.get("profile") or {}
        want = (profile.get("base"), sorted(profile.get("overlays") or []), (settings.get("scope") or {}).get("level"))
        found = []
        for identity in ADOPTABLE_RECIPES:
            versions = [r["version"] for r in document["recipes"] if r.get("id") == identity and r.get("type") == "recipe"]
            if not versions:
                continue
            version = max(versions, key=lambda v: tuple(int(p) for p in v.split(".")))
            resolved, _ = resolver.resolve({"id": identity, "version": version})
            layers = resolved["ontologyLayers"]
            have = ([x["id"] for x in layers if x["role"] == "base"][0],
                    sorted(x["id"] for x in layers if x["role"] == "overlay"), resolved["scope"]["level"])
            if have == want:
                found.append(f"{identity}@{version}")
    except Exception:  # noqa: BLE001 - an instance whose recipe cannot be told has no automatic comparison
        return None
    return found[0] if len(found) == 1 else None


def check_compatibility(base_tree: Path, branch_tree: Path, recipe: str | None, as_of: str) -> dict:
    advisory = recipe == "auto"
    if advisory:
        recipe = adopted_recipe(base_tree)
        if not recipe:
            return _result("compatibility", "skipped", "--recipe auto found no single adopted recipe for this "
                           "instance, so no brain-upgrade comparison was made")
    if not recipe:
        return _result("compatibility", "skipped", "no --recipe given, so no brain-upgrade comparison was made")
    try:
        report = compatibility_report(base_tree, branch_tree, recipe, as_of)
    except Exception as exc:  # noqa: BLE001 - the tool's refusal is the check's failure
        if advisory:
            return _result("compatibility", "pass", f"advisory for {recipe}: the brain-upgrade comparison could "
                           "not be made against the stock recipe (an instance's own ontology layers differ from it)",
                           [f"{type(exc).__name__}: {exc}"])
        return _result("compatibility", "fail", "the brain-upgrade comparison could not be made",
                       [f"{type(exc).__name__}: {exc}"])
    blockers = [f"{b['reason']}" + (f" {b['domain']}:{b['id']}" if "domain" in b else "")
                for b in report["blockers"]]
    status = "fail" if report["status"] == "blocked" and not advisory else "pass"
    if advisory and blockers:
        return _result("compatibility", status, f"advisory for {recipe}: brain-upgrade reports {report['status']} "
                       f"({len(report['changes'])} change(s)); an instance's own ontology changes are expected to "
                       "differ from the stock recipe, so this does not block", blockers, report=report)
    return _result("compatibility", status, f"brain-upgrade reports {report['status']} for {recipe} "
                   f"({len(report['changes'])} change(s))", blockers, report=report)


def run_checks(root: Path, proposal: dict, *, prefix: str = "", recipe: str | None = None) -> dict:
    """Run all five checks for `proposal` against the git repository at `root`."""
    propose = _load("ontology-propose.py", "ontology_propose_for_merge_checks")
    preview = _load("ontology-preview.py", "ontology_preview_for_merge_checks")
    problems = _problems(_schema("ontology-proposal.schema.json"), proposal)
    if problems:
        raise MergeCheckError("not a valid ontology proposal: " + "; ".join(problems))
    base_commit, branch_commit = proposal["base"]["commit"], proposal["branch"]["commit"]
    as_of = propose._git(root, "show", "-s", "--format=%cI", base_commit).strip()
    with tempfile.TemporaryDirectory(prefix="ontology-merge-checks-") as scratch:
        scratch = Path(scratch)
        base_tree = _extract(root, base_commit, prefix, scratch / "base")
        branch_tree = _extract(root, branch_commit, prefix, scratch / "branch")
        _with_engine(branch_tree)
        compose = check_compose(propose, root, proposal, prefix, branch_tree)
        if compose["status"] == "pass":
            composed = propose.read_registry(root, branch_commit, prefix, exact_numbers=True)["composed"]
            shutil.copytree(base_tree, scratch / "recompile")
            notes, held, unread = [], ([], []), None
            try:
                held = preview.authority_records(root / prefix, scratch / "authority")
            except preview.AuthorityNeedsMigration as exc:
                if "migrationPlan" not in proposal:
                    unread = str(exc)
                notes.append(str(exc))
            except preview.PreviewError as exc:
                unread = str(exc)
            if unread:
                recompile = _result("recompile", "fail", "the adopted authority cannot be read, so the records it "
                                    "holds were not checked", [unread, *(n for n in notes if n != unread)],
                                    records=[])
            else:
                recompile = check_recompile(base_tree, scratch / "recompile", composed, held, notes)
        else:
            recompile = _result("recompile", "skipped", "check 1 failed", records=[])
        semver = check_semver(propose, root, proposal, prefix, recompile, compose)
        plan = check_migration_plan(proposal, root / prefix, scratch / "conformance")
        if declared_class(proposal) == "major":
            recompile = cover_with_plan(recompile, plan)
        compat = (check_compatibility(base_tree, branch_tree, recipe, as_of) if compose["status"] == "pass"
                  else _result("compatibility", "skipped", "check 1 failed"))
    checks = [compose, recompile, semver, plan, compat]
    blocked = any(c["status"] == "fail" for c in checks)
    return {"format": FORMAT, "proposalId": proposal["id"], "semver": declared_class(proposal),
            "base": proposal["base"]["commit"], "branch": proposal["branch"]["commit"],
            "status": "blocked" if blocked else "pass", "checks": checks}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("proposal", type=Path)
    parser.add_argument("--recipe", help="exact id@version for the brain-upgrade comparison (check 5), or `auto` for the recipe the instance adopted")
    parser.add_argument("--root", type=Path, default=ROOT, help="the engine directory (default: this one)")
    parser.add_argument("--output", type=Path, help="write the report here as well as to stdout")
    args = parser.parse_args(argv)
    try:
        propose = _load("ontology-propose.py", "ontology_propose_for_merge_checks")
        top = Path(propose._git(args.root, "rev-parse", "--show-toplevel").strip())
        prefix = propose._git(args.root, "rev-parse", "--show-prefix").strip()
        proposal = json.loads(args.proposal.read_text(encoding="utf-8"))
        report = run_checks(top, proposal, prefix=prefix, recipe=args.recipe)
    except (MergeCheckError, OSError, ValueError) as exc:
        print(f"ontology-merge-checks: {exc}", file=sys.stderr)
        return 1
    problems = _problems(_schema("ontology-merge-checks.schema.json"), report)
    if problems:
        print(f"ontology-merge-checks: report fails its own schema: {problems}", file=sys.stderr)
        return 1
    encoded = json.dumps(report, indent=1, ensure_ascii=False) + "\n"
    if args.output:
        args.output.write_text(encoded, encoding="utf-8")
    print(encoded, end="")
    return 2 if report["status"] == "blocked" else 0


if __name__ == "__main__":
    raise SystemExit(main())
