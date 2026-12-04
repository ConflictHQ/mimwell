"""Composable recipe contracts and deterministic, use-case-specific collection coverage.

The planner checks declarations and local component presence. It neither executes
discovered code nor claims that a deployment, policy or source assertion is verified.
"""
from __future__ import annotations

from collections import OrderedDict
from copy import deepcopy
import datetime as dt
import hashlib
import importlib.util
import json
import math
from pathlib import Path
import re
import shutil
from threading import Lock

from jsonschema import Draft202012Validator
from ontology import Registry, _acyclic

ROOT = Path(__file__).resolve().parents[1]
VERIFICATION = "recipes/verification.json"
RECEIPTS = "proofs/*/*cell-conformance.json"
# A capability a component ships but no hosted instance has yet passed acceptance for stays a gap
# (#627): the producing component is available, and the requirement is still not met.
ACCEPTANCE_PENDING = {"context.policy-aware": "hosted-acceptance-not-verified"}
# What a hosted acceptance receipt (schemas/capability-acceptance.schema.json) must show passing before
# it clears that gap; every check below must be present and "pass".
ACCEPTANCE_CHECKS = {"context.policy-aware": (
    "allowed-and-denied-actors", "nested-shared-participants", "field-ownership", "source-revision-change",
    "withheld-data", "uncertain-writer-outcome", "bounded-retrieval")}
ACCEPTANCE_SCHEMA = "schemas/capability-acceptance.schema.json"
# The instance declares who may qualify a capability, and where its context composition lives, here.
ACCEPTANCE_CONFIG = "acceptance.config.json"
# Same scheme and key pinning as federation enrollments (federation_enrollment.ALGORITHM): keys are
# {keyId: hex Ed25519 public key} declared by the instance, never carried by the receipt.
SIGNATURE_ALGORITHM = "ed25519/v1"
ARRAYS = ("consumers", "ontologyLayers", "collectionProfiles", "components", "requirements", "practices", "stores", "surfaces")
SINGLES = ("purpose", "subject", "scope", "runtime", "federation")


class RecipeError(ValueError):
    pass


def fingerprint(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()


def binding(value):
    return {"id": value["id"], "version": value["version"], "sha256": fingerprint(value)}


def _json_once(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise RecipeError(f"duplicate JSON key {key!r}")
            result[key] = value
        return result
    def constant(name):
        raise RecipeError(f"invalid JSON constant {name}")
    try:
        return json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise RecipeError(f"invalid JSON: {exc}") from exc


def _plain(path):
    if (not isinstance(path, str) or not path or path.startswith("/")
            or any(part in ("", ".", "..") for part in path.split("/")) or any(c in path for c in "\\:%?#")):
        raise RecipeError(f"not a plain relative path: {path!r}")
    return path


def _matches_pin(root, path, pinned, actual):
    """Whether `actual` satisfies a pin: the pinned bytes, or a recorded retained fork of them (#550).

    Reads app/.retained-forks.json itself (see retained_forks.py for the record), because this module
    ships in packaged components on its own.
    """
    if actual == pinned:
        return True
    try:
        entry = json.loads((Path(root) / "app" / ".retained-forks.json").read_text(encoding="utf-8"))["forks"][path]
    except (OSError, ValueError, KeyError, TypeError):
        return False
    return isinstance(entry, dict) and entry.get("sha256") == actual and entry.get("upstreamSha256") == pinned


def _read_pinned(root, pin, *, what):
    """The decoded JSON of the file `pin` ({path, sha256}) names under `root`; refuses a symlink or a
    file whose bytes differ from the pin."""
    if not isinstance(pin, dict) or set(pin) != {"path", "sha256"} or not isinstance(pin["sha256"], str):
        raise RecipeError(f"{what} needs a {{path, sha256}} pin")
    parts = _plain(pin["path"]).split("/")
    if any((root / "/".join(parts[:i])).is_symlink() for i in range(1, len(parts) + 1)):
        raise RecipeError(f"{what} cannot follow symlinks")
    raw = (root / pin["path"]).read_bytes()
    if not _matches_pin(root, pin["path"], pin["sha256"], hashlib.sha256(raw).hexdigest()):
        raise RecipeError(f"{what} changed since it was pinned")
    return _json_once(raw)


def instance_declaration(root, config=ACCEPTANCE_CONFIG):
    """What an instance declares for acceptance: `(qualifier keys, composition sha256, problem)`.

    The instance's `config` (default `acceptance.config.json`) is `{protocolVersion: "1.0", host,
    qualifiers}`: `host` is the path of its context host configuration and `qualifiers` maps a key id
    to a hex Ed25519 public key. The planner locates the composition itself through the host
    configuration's pinned `selection`, then that selection's pinned `composition`, refusing a file
    that differs from its pin, and digests the decoded document as canonical JSON (`fingerprint`:
    keys sorted, compact separators, UTF-8; NaN and Infinity refused when decoding; numbers are
    written as Python's json writes them, so 1 and 1.0 digest differently). Anything missing or unreadable gives no
    digest and a `problem` saying why, never a guess."""
    keys, problem = {}, None
    try:
        root = Path(root)
        declared = _json_once((root / _plain(config)).read_bytes())
        if (not isinstance(declared, dict) or set(declared) != {"protocolVersion", "host", "qualifiers"}
                or declared["protocolVersion"] != "1.0" or not isinstance(declared["qualifiers"], dict)):
            raise RecipeError("acceptance config needs exactly protocolVersion 1.0, host and qualifiers")
        keys = declared["qualifiers"]
        host = _json_once((root / _plain(declared["host"])).read_bytes())
        selection = _read_pinned(root, host.get("selection") if isinstance(host, dict) else None,
                                 what="context selection")
        composition = _read_pinned(root, selection.get("composition") if isinstance(selection, dict) else None,
                                   what="context composition")
        return keys, fingerprint(composition), None
    except (OSError, RecipeError, ValueError) as exc:
        problem = f"the instance composition could not be located: {exc}"
    return keys, None, problem


def acceptance_signing_bytes(receipt):
    """What a qualifier signs: every member of the receipt except `signature`, as canonical JSON
    (keys sorted, compact separators, UTF-8) and a newline, the encoding federation enrollments sign."""
    body = {key: value for key, value in receipt.items() if key != "signature"}
    return (json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False) + "\n").encode()


def _signature_gap(receipt, keys):
    """(reason, detail) when the receipt is unsigned, signed by a key the instance does not declare, or
    does not verify; None when its signature holds."""
    signature = receipt.get("signature")
    if signature is None:
        return "acceptance-receipt-unsigned", "the receipt carries no signature"
    if (not isinstance(signature, dict) or set(signature) != {"algorithm", "keyId", "value"}
            or signature["algorithm"] != SIGNATURE_ALGORITHM
            or not all(isinstance(signature[name], str) and signature[name] for name in ("keyId", "value"))):
        return "acceptance-receipt-invalid", f"signature must be {SIGNATURE_ALGORITHM} {{algorithm, keyId, value}}"
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:
        return ("acceptance-receipt-unverifiable",
                "the signature cannot be checked here: the cryptography package is not installed")
    pinned = keys.get(signature["keyId"]) if isinstance(keys, dict) else None
    try:
        public = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pinned))
    except (TypeError, ValueError):
        return "acceptance-receipt-untrusted-key", f"the instance declares no qualifier key {signature['keyId']!r}"
    try:
        public.verify(bytes.fromhex(signature["value"]), acceptance_signing_bytes(receipt))
    except (InvalidSignature, ValueError):
        return "acceptance-receipt-bad-signature", "the signature does not verify against the receipt content"
    return None


def acceptance_gap(receipt, *, capability, version, component, recipe, composition_sha256, problem, keys, writers, at):
    """Why a hosted acceptance receipt does not clear the gap for `capability`, as
    (reason, detail), or None when it does. None for `receipt` is the plain missing case.

    Cleared only when the receipt is signed by a qualifier key the instance declares, is well formed,
    names this capability, component, recipe, the digest of the instance's own composition and one of
    the recipe's declared writers, and every required check passed. A receipt for an older composition
    or older pins is stale; one naming something else is mismatched."""
    if receipt is None:
        return ACCEPTANCE_PENDING[capability], None
    if not isinstance(receipt, dict):
        return "acceptance-receipt-invalid", "the receipt must be a JSON object"
    if "signature" not in receipt:
        return "acceptance-receipt-unsigned", "the receipt carries no signature"
    try:
        _validate(receipt, json.loads((ROOT / ACCEPTANCE_SCHEMA).read_text(encoding="utf-8")))
    except RecipeError as exc:
        return "acceptance-receipt-invalid", str(exc)
    refused = _signature_gap(receipt, keys)
    if refused:
        return refused
    try:
        recorded = timestamp(receipt["recordedAt"])
    except RecipeError as exc:
        return "acceptance-receipt-invalid", f"recordedAt: {exc}"
    if recorded > at:
        return "acceptance-receipt-invalid", "receipt was recorded after the as-of time"
    checks = [row["check"] for row in receipt["results"]]
    repeated = sorted({check for check in checks if checks.count(check) > 1})
    if repeated:
        return "acceptance-receipt-invalid", "check recorded more than once: " + ", ".join(repeated)
    if (receipt["capability"]["id"], receipt["capability"]["version"]) != (capability, version):
        return "acceptance-receipt-mismatched", (
            f"receipt is for {receipt['capability']['id']}@{receipt['capability']['version']}, not {capability}@{version}")
    if receipt["component"]["id"] != component["id"]:
        return "acceptance-receipt-mismatched", (
            f"receipt qualified component {receipt['component']['id']}, the recipe selects {component['id']}")
    if receipt["recipe"]["id"] != recipe["id"]:
        return "acceptance-receipt-mismatched", (
            f"receipt qualified recipe {receipt['recipe']['id']}, this is {recipe['id']}")
    writer = (receipt["writer"]["store"], receipt["writer"]["practice"])
    if writer not in writers:
        return "acceptance-receipt-mismatched", (
            f"receipt writer {writer[0]}/{writer[1]} is not a declared authority writer of this recipe")
    if composition_sha256 is None:
        return "acceptance-receipt-mismatched", problem or "no instance composition was declared to compare"
    for label, held, current in (
            ("component version", receipt["component"]["version"], component["version"]),
            ("component sha256", receipt["component"]["sha256"], component["sha256"]),
            ("recipe", f"{receipt['recipe']['version']} {receipt['recipe']['sha256']}",
             f"{recipe['version']} {recipe['sha256']}"),
            ("composition sha256", receipt["composition"]["sha256"], composition_sha256)):
        if held != current:
            return "acceptance-receipt-stale", f"{label} changed since qualification: receipt {held}, current {current}"
    results = {row["check"]: row["result"] for row in receipt["results"]}
    failing = [check for check in ACCEPTANCE_CHECKS[capability] if results.get(check) != "pass"]
    if failing:
        return "acceptance-receipt-incomplete", "checks not passed: " + ", ".join(failing)
    return None


def timestamp(value):
    try:
        result = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
        if result.utcoffset() is None:
            raise ValueError("timezone required")
        return result.astimezone(dt.timezone.utc)
    except (TypeError, ValueError) as exc:
        raise RecipeError(f"invalid timezone-aware timestamp: {value!r}") from exc


CATALOG = "recipes/catalog.json"
CATALOG_DIR = "recipes/catalog"
CATALOG_INDEX = CATALOG_DIR + "/index.json"
CATALOG_FORMAT = "catalog-shards/v1"
CATALOG_KINDS = ("components", "recipes")
MAX_CATALOG_FILE = 16 * 1024 * 1024  # the per-file read cap of discovery and release packaging
MAX_CATALOG_SHARD = 8 * 1024 * 1024  # the write guard: a shard may not grow past half of that cap
_SHARD_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")


def _strict_json(raw, label):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise RecipeError(f"{label}: duplicate JSON member {key!r}")
            result[key] = value
        return result

    def reject(value):
        raise ValueError(f"non-standard JSON number {value}")

    try:
        return json.loads(raw, object_pairs_hook=pairs, parse_constant=reject)
    except (UnicodeDecodeError, ValueError) as exc:
        raise RecipeError(f"{label} is not valid JSON ({exc})") from exc


def catalog_shard_path(kind, identity):
    if not isinstance(identity, str) or not _SHARD_ID.fullmatch(identity) or ".." in identity:
        raise RecipeError(f"catalog {kind} id {identity!r} cannot name a shard file")
    return f"{CATALOG_DIR}/{kind}/{identity}.json"


def _catalog_json(value):
    return json.dumps(value, indent=2, ensure_ascii=False) + "\n"


def split_catalog(document):
    """The sharded form of a catalog document: {relative path: text}, one shard per
    component id and per recipe id (every version of it) beside a small index."""
    if not isinstance(document, dict) or set(document) - {"protocolVersion", "recipes", "components", "collectionProfiles"}:
        raise RecipeError("catalog document has members the sharded form does not carry")
    files = {CATALOG_INDEX: _catalog_json({
        "format": CATALOG_FORMAT, "protocolVersion": document.get("protocolVersion"),
        "collectionProfiles": document.get("collectionProfiles", [])})}
    for kind in CATALOG_KINDS:
        groups = {}
        for item in document.get(kind, []):
            groups.setdefault(item["id"], []).append(item)
        for identity, items in groups.items():
            path = catalog_shard_path(kind, identity)
            text = _catalog_json({"id": identity, kind: items})
            if len(text.encode()) > MAX_CATALOG_SHARD:
                raise RecipeError(f"{path} would be {len(text.encode())} bytes, over the {MAX_CATALOG_SHARD} byte "
                                  f"shard guard (the read cap is {MAX_CATALOG_FILE})")
            files[path] = text
    return files


def assemble_catalog(get, names):
    """Rebuild the catalog document from `get(relative) -> bytes | None` and
    `names(directory) -> file names`. The sharded layout wins over the legacy single
    file; None when neither exists. Shards are read in id order."""
    raw = get(CATALOG_INDEX)
    if raw is None:
        legacy = get(CATALOG)
        return None if legacy is None else _strict_json(legacy, CATALOG)
    index = _strict_json(raw, CATALOG_INDEX)
    if not isinstance(index, dict) or index.get("format") != CATALOG_FORMAT:
        raise RecipeError(f"{CATALOG_INDEX} is not a {CATALOG_FORMAT} index")
    document = {"protocolVersion": index.get("protocolVersion"), "recipes": [], "components": [],
                "collectionProfiles": index.get("collectionProfiles", [])}
    for kind in CATALOG_KINDS:
        for name in sorted(names(f"{CATALOG_DIR}/{kind}")):
            if not name.endswith(".json"):
                continue
            path = catalog_shard_path(kind, name[:-5])
            shard = _strict_json(get(path), path)
            if not isinstance(shard, dict) or shard.get("id") != name[:-5] or not isinstance(shard.get(kind), list) \
                    or any(not isinstance(item, dict) or item.get("id") != name[:-5] for item in shard[kind]):
                raise RecipeError(f"{path} must hold only {kind} with id {name[:-5]!r}")
            document[kind].extend(shard[kind])
    return document


def _tree_reader(root):
    root = Path(root)

    def get(relative):
        path = root / relative
        if not path.is_file():
            return None
        with path.open("rb") as stream:
            raw = stream.read(MAX_CATALOG_FILE + 1)
        if len(raw) > MAX_CATALOG_FILE:
            raise RecipeError(f"{relative} exceeds the {MAX_CATALOG_FILE} byte read cap")
        return raw

    def names(directory):
        path = root / directory
        return [item.name for item in path.iterdir() if item.is_file()] if path.is_dir() else []

    return get, names


def read_catalog(root=None):
    """The recipe catalog of a tree, from its shards or its legacy single file."""
    document = assemble_catalog(*_tree_reader(ROOT if root is None else root))
    if document is None:
        raise RecipeError(f"{CATALOG_INDEX} not found")
    return document


def _write_files(root, files):
    written = []
    for relative, text in files.items():
        path = Path(root) / relative
        if not path.is_file() or path.read_text(encoding="utf-8") != text:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
            written.append(relative)
    return written


def write_catalog(root, document):
    """Write the catalog back in the layout the tree already has: shards (only the files
    whose text changed) or the legacy single file (see migrate_catalog). Returns the
    relative paths written."""
    root = Path(root)
    if (root / CATALOG).is_file() and not (root / CATALOG_INDEX).is_file():
        return _write_files(root, {CATALOG: _catalog_json(document)})
    return _write_files(root, split_catalog(document))


def migrate_catalog(root):
    """Convert a tree's legacy single-file catalog to shards. Idempotent. When shards
    already sit beside the single file (a template update brought them), the single
    file's own entries are merged in, and a coordinate both hold with different content
    is refused rather than a side chosen. Returns the relative paths written."""
    root = Path(root)
    legacy = root / CATALOG
    if not legacy.is_file():
        return []
    document = _strict_json(legacy.read_bytes(), CATALOG)
    if (root / CATALOG_INDEX).is_file():
        sharded = read_catalog(root)
        for kind in CATALOG_KINDS:
            held = {(item["id"], item["version"]): item for item in sharded[kind]}
            for item in document.get(kind, []):
                key = (item["id"], item["version"])
                if key not in held:
                    sharded[kind].append(item)
                elif fingerprint(held[key]) != fingerprint(item):
                    raise RecipeError(f"{kind} {key[0]}@{key[1]} differs between {CATALOG} and the shards; "
                                      "resolve it by hand before migrating")
        document = sharded
    written = _write_files(root, split_catalog(document))
    legacy.unlink()
    return [CATALOG, *written]


def _validate(value, schema):
    errors = sorted(Draft202012Validator(schema).iter_errors(value), key=lambda e: str(e.path))
    if errors:
        raise RecipeError("\n".join(f"/{'/'.join(map(str, e.path))}: {e.message}" for e in errors))


class CatalogValidationCache:
    """Bounded successful JSON-schema validations, never declarations or views.

    Catalog owns private copies of the actual decoded input and current schema.
    References outside that schema cannot participate in this content cache.
    Resolution, duplicate checks, pins and permissions remain uncached.
    """

    def __init__(self, capacity=8):
        if type(capacity) is not int or capacity < 1:
            raise ValueError("Invalid catalog validation cache capacity")
        self.capacity, self.validated, self.lock = capacity, OrderedDict(), Lock()

    @staticmethod
    def _json(value, *, schema=False):
        pending = [value]
        seen = set()
        while pending:
            item = pending.pop()
            if type(item) in (dict, list):
                if id(item) in seen:
                    return False
                seen.add(id(item))
            if type(item) is dict:
                if any(type(key) is not str for key in item):
                    return False
                if schema and "$ref" in item and (not isinstance(item["$ref"], str) or not item["$ref"].startswith("#")):
                    return False
                pending.extend(item.values())
            elif type(item) is list:
                pending.extend(item)
            elif type(item) not in (str, int, bool, float, type(None)) or type(item) is float and not math.isfinite(item):
                return False
        return True

    def validate(self, document, schema):
        document, schema = deepcopy(document), deepcopy(schema)
        # tuple/list and numeric/string map keys can encode alike but validate
        # differently. Only exact decoded JSON values can reuse a success.
        if not self._json(document) or not self._json(schema, schema=True):
            _validate(document, schema)
            return document
        key = (fingerprint(document), fingerprint(schema))
        with self.lock:
            if key in self.validated:
                self.validated.move_to_end(key)
                return document
        _validate(document, schema)
        with self.lock:
            self.validated[key] = None
            self.validated.move_to_end(key)
            while len(self.validated) > self.capacity:
                self.validated.popitem(last=False)
        return document


_CATALOG_VALIDATION = CatalogValidationCache()


def _unique(items, label, key=lambda x: x["id"]):
    result = {}
    for item in items:
        identity = key(item)
        if identity in result:
            raise RecipeError(f"{label}: duplicate {identity!r}")
        result[identity] = item
    return result


def duplicate_identities(documents):
    """(section, id, version) for every entry in recipes, components or
    collectionProfiles that repeats an exact (id, version) pair already seen in
    the given raw catalog documents. Reads the documents directly and reports
    every section's duplicates, independent of and before any Catalog is built."""
    duplicates = []
    for section in ("recipes", "components", "collectionProfiles"):
        seen = set()
        for doc in documents:
            for item in doc.get(section, []):
                pair = (item["id"], item["version"])
                if pair in seen:
                    duplicates.append((section, *pair))
                else:
                    seen.add(pair)
    return duplicates


PROFILE_HISTORY = "profiles/history"


def layer_file(root, identity, revision):
    """The file that holds ontology layer `identity` at `revision`, relative to `root`.

    That is the installed `profiles/<id>.json` when it declares that revision, else the retained copy
    `profiles/history/<id>@<revision>.json` when there is one (`make successors` keeps the superseded
    revision there when a profile's revision is bumped, #897), else the installed profile, whose revision
    then fails the planner's version check."""
    current = f"profiles/{identity}.json"
    retained = f"{PROFILE_HISTORY}/{identity}@{revision}.json"
    if not _safe_file(root, retained):
        return current
    try:
        installed = json.loads((Path(root) / current).read_text(encoding="utf-8")).get("revision") \
            if _safe_file(root, current) else None
    except (OSError, ValueError, AttributeError):
        installed = None
    return current if installed == revision else retained


def _safe_file(root, relative):
    path = Path(relative)
    if path.is_absolute() or ".." in path.parts or any(
            (root / Path(*path.parts[:i])).is_symlink() for i in range(1, len(path.parts) + 1)):
        raise RecipeError(f"component file must be local and cannot follow symlinks: {relative}")
    return (root / path).is_file()


class Catalog:
    def __init__(self, documents, engine_root=ROOT):
        self.root = Path(engine_root)
        self.schema = json.loads((ROOT / "schemas/recipe-catalog.schema.json").read_text())
        merged = {key: [] for key in ("recipes", "components", "collectionProfiles")}
        for doc in documents:
            doc = _CATALOG_VALIDATION.validate(doc, self.schema)
            for key in merged:
                merged[key].extend(doc[key])
        self.index = {key: _unique(items, key, lambda x: (x["id"], x["version"])) for key, items in merged.items()}

    def get(self, section, reference):
        key = (reference["id"], reference["version"])
        try:
            return self.index[section][key]
        except KeyError as exc:
            raise RecipeError(f"{section}: unavailable declaration {key[0]}@{key[1]}") from exc

    def resolve(self, reference):
        ordered, visiting, seen = [], set(), {}

        def walk(ref):
            item = self.get("recipes", ref)
            key = (item["id"], item["version"])
            if key in visiting:
                raise RecipeError(f"recipe inheritance cycle at {key}")
            if item["id"] in seen:
                if seen[item["id"]] != item["version"]:
                    raise RecipeError(f"recipe dependency version collision: {item['id']}")
                return
            visiting.add(key)
            for parent in item["extends"]:
                walk(parent)
            visiting.remove(key)
            seen[item["id"]] = item["version"]
            ordered.append(item)

        walk(reference)
        final = ordered[-1]
        if final["type"] != "recipe":
            raise RecipeError("a fragment cannot be executed as a complete recipe")
        output = {key: deepcopy(final[key]) for key in ("id", "version", "type", "extends")}
        arrays = {key: {} for key in ARRAYS}
        for layer in ordered:
            for key in SINGLES:
                if key not in layer:
                    continue
                if key in output and output[key] != layer[key]:
                    raise RecipeError(f"recipe {layer['id']}: conflicting {key}; no implicit override")
                output[key] = deepcopy(layer[key])
            for key in ARRAYS:
                for value in layer.get(key, []):
                    identity = value["id"]
                    if identity in arrays[key] and arrays[key][identity] != value:
                        raise RecipeError(f"recipe {layer['id']}: {key} collision for {identity}")
                    arrays[key][identity] = deepcopy(value)
        output.update({key: list(values.values()) for key, values in arrays.items()})
        _validate(output, {"$ref": "#/$defs/resolved", "$defs": self.schema["$defs"]})
        return output, [binding(layer) for layer in ordered]

    def ontology(self, recipe):
        layers = recipe["ontologyLayers"]
        bases = [x for x in layers if x["role"] == "base"]
        if len(bases) != 1:
            raise RecipeError("recipe requires exactly one ontology base")
        files = {layer["id"]: layer_file(self.root, layer["id"], layer["version"]) for layer in layers}
        for layer in layers:
            if not _safe_file(self.root, files[layer["id"]]):
                raise RecipeError(f"ontology profile is not installed: {layer['id']}")
        spec = importlib.util.spec_from_file_location("recipe_composer", ROOT / "scripts/compose-schema.py")
        composer = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(composer)
        composer.PROFILES = str(self.root / "profiles")

        def load(name):
            # A retained revision is read and checked as the composer's own loader reads an installed one.
            if name not in files or not files[name].startswith(PROFILE_HISTORY + "/"):
                return composer._load_overlay(name)
            try:
                data = json.loads((self.root / files[name]).read_text(encoding="utf-8"), object_pairs_hook=OrderedDict)
            except json.JSONDecodeError as exc:
                raise composer.CompositionError(f"{files[name]} is not valid JSON: {exc}") from exc
            if data.get("overlay") != name:
                raise composer.CompositionError(
                    f"{files[name]} declares overlay={data.get('overlay')!r}, expected {name!r}")
            return data

        try:
            declaration = composer.compose(bases[0]["id"], [x["id"] for x in layers if x["role"] == "overlay"],
                                           _load_layer=load)
        except SystemExit as exc:
            raise RecipeError(str(exc)) from exc
        if "registry" not in declaration:
            raise RecipeError("selected ontology requires semantic registry support")
        for layer in layers:
            if declaration["registry"]["layers"].get(layer["id"]) != layer["version"]:
                raise RecipeError(f"ontology layer version mismatch: {layer['id']}@{layer['version']}")
        return Registry(declaration)

    def questions(self, recipe, ontology):
        questions, profiles = {}, []
        use_cases = {case for consumer in recipe["consumers"] for case in consumer["useCases"]}
        for ref in recipe["collectionProfiles"]:
            profile = self.get("collectionProfiles", ref)
            profiles.append(binding(profile))
            for question in profile["questions"]:
                if question["id"] in questions:
                    raise RecipeError(f"duplicate collection question: {question['id']}")
                term = ontology.terms.get(question["category"])
                if term is None or term["scheme"] != "collection":
                    raise RecipeError(f"question {question['id']}: unknown collection category")
                if question["useCase"] not in use_cases:
                    raise RecipeError(f"question {question['id']}: no consumer for use case {question['useCase']}")
                questions[question["id"]] = {**question, "profile": binding(profile)}
        if not questions:
            raise RecipeError("a recipe must declare at least one collection question")
        return questions, profiles

    def components(self, recipe):
        selected, walking = {}, set()

        def visit(ref):
            component = self.get("components", ref)
            identity = component["id"]
            if identity in walking:
                raise RecipeError(f"component dependency cycle: {identity}")
            if identity in selected:
                if selected[identity]["version"] != ref["version"]:
                    raise RecipeError(f"component version collision: {identity}")
                return
            walking.add(identity)
            for dep in component["dependencies"]:
                visit(dep)
            walking.remove(identity)
            selected[identity] = component

        for ref in recipe["components"]:
            visit(ref)
        providers = {}
        for identity, component in selected.items():
            for capability in component["provides"]:
                if capability["id"] in providers:
                    raise RecipeError(f"ambiguous capability providers: {capability['id']}")
                providers[capability["id"]] = {**capability, "component": identity}
        graph, observations = {}, {}
        for identity, component in selected.items():
            implementation = component["implementation"]
            files = _unique(implementation["files"], f"component {identity} files", lambda f: f["path"])
            missing_files, changed_files = [], []
            for path, descriptor in files.items():
                if not _safe_file(self.root, path):
                    missing_files.append(path)
                elif not _matches_pin(self.root, path, descriptor["sha256"],
                                      hashlib.sha256((self.root / path).read_bytes()).hexdigest()):
                    changed_files.append(path)
            missing_runtimes = [name for name in implementation["runtimes"] if shutil.which(name) is None]
            reasons = []
            if implementation["mode"] != "local":
                reasons.append("external implementation is not observed by this local planner")
            elif not implementation["files"]:
                raise RecipeError(f"local component {identity} requires implementation files")
            if missing_files:
                reasons.append("missing files: " + ", ".join(missing_files))
            if changed_files:
                reasons.append("file revision mismatch: " + ", ".join(changed_files))
            if missing_runtimes:
                reasons.append("missing runtimes: " + ", ".join(missing_runtimes))
            graph[identity] = [dep["id"] for dep in component["dependencies"]]
            for need in component["requires"]:
                provider = providers.get(need["id"])
                if provider is None or provider["version"] != need["version"]:
                    reasons.append(f"missing producer/version for {need['id']}@{need['version']}")
                else:
                    graph[identity].append(provider["component"])
            observations[identity] = {"binding": binding(component), "localReasons": reasons,
                                      "verification": "pinned-file-fingerprints-and-executable-presence", "runtimeVerified": False}
        _acyclic(graph, "component requirements")
        available = {key for key, value in observations.items() if not value["localReasons"]}
        while True:
            reduced = {key for key in available if all(dep in available for dep in graph[key])}
            if reduced == available:
                break
            available = reduced
        for identity, observation in observations.items():
            observation["available"] = identity in available
            observation["unavailableDependencies"] = sorted(set(graph[identity]) - available)
        return providers, observations

    def runtime_verified(self, recipe):
        """Whether every store the recipe declares as an authority (#200, replacing
        the always-False top-level `runtimeVerified`) has a green cell-conformance
        receipt for its driver, as summarized in this engine root's
        recipes/verification.json (#562). The summary is generated from the engine's
        proofs/*/*cell-conformance.json, which instances do not carry:
        `knowledge-store.py conformance` (#224) for the driver-backed cells (sqlite,
        postgres, mysql), or, for `files` — a read-only reference with no server and
        so no conformance cell of its own — the fixed set of authority contract tests
        that build or target it directly (`proofs/ks7/files_cell_conformance.py`,
        #325). Every shipped example scaffolds `files` by default (the
        files-by-default ADR, docs/design/adr-authority-per-brain-kind.md), so this is
        the receipt that makes a shipped recipe reachable, not a recipe with literally
        no authority store (which has nothing a conformance suite verifies and reports
        verified). This is still a local, static check: it trusts the receipt's own
        claim rather than re-running the suite (component-level `runtimeVerified`
        above stays False for the same reason this module's docstring gives — it does
        not execute discovered code)."""
        needed = sorted({store["driver"] for store in recipe["stores"] if store["authorities"]})
        if not needed:
            return True
        try:
            summary = json.loads((self.root / VERIFICATION).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return False
        verified_drivers = set(summary.get("drivers") or ()) if isinstance(summary, dict) else set()
        return all(driver in verified_drivers for driver in needed)

    def plan(self, reference, *, as_of, assessment=None, acceptance=None, instance=None):
        """`acceptance` is a signed hosted acceptance receipt and `instance` the root of the instance that
        declares its qualifier keys and context composition (`instance_declaration`); the planner reads
        and digests both itself and together they may clear an acceptance-pending gap."""
        at = timestamp(as_of)
        keys, composition_sha256, problem = (
            instance_declaration(instance) if instance is not None
            else ({}, None, "no instance was given to locate its composition"))
        recipe, lineage = self.resolve(reference)
        ontology = self.ontology(recipe)
        questions, profiles = self.questions(recipe, ontology)
        providers, components = self.components(recipe)
        practices = {p["id"]: p for p in recipe["practices"]}
        authorities = []
        requirements = list(recipe["requirements"])
        for store in recipe["stores"]:
            if store["authorities"] and not set(store["roles"]).intersection({"records", "evidence", "journal", "external-authority"}):
                raise RecipeError(f"projection/backup {store['id']} cannot claim source authority")
            if store["authorities"] and store.get("writerPractice") not in practices:
                raise RecipeError(f"store {store['id']}: authority needs a declared writer practice")
            for authority in store["authorities"]:
                for previous in authorities:
                    same_collection = authority["collection"] == previous["collection"] or "*" in (authority["collection"], previous["collection"])
                    overlapping = bool(set(authority["fields"]) & set(previous["fields"])) or "*" in authority["fields"] or "*" in previous["fields"]
                    if same_collection and overlapping:
                        raise RecipeError(f"authority collision: {store['id']} and {previous['store']}")
                authorities.append({**authority, "store": store["id"]})
            requirements.extend({**need, "required": store["required"]} for need in store["requires"])
        for surface in recipe["surfaces"]:
            requirements.extend({**need, "required": True} for need in surface["requires"])
        needs = {}
        for need in requirements:
            old = needs.get(need["id"])
            if old and old["version"] != need["version"]:
                raise RecipeError(f"capability requirement version collision: {need['id']}")
            needs[need["id"]] = {**need, "required": need.get("required", True) or bool(old and old["required"])}
        required_gaps, optional_gaps = [], []
        for identity, need in sorted(needs.items()):
            provider = providers.get(identity)
            detail = None
            reason = "missing-producer" if provider is None else "version-mismatch" if provider["version"] != need["version"] else (
                "unavailable-component" if not components[provider["component"]]["available"] else
                ACCEPTANCE_PENDING.get(identity))
            if identity in ACCEPTANCE_PENDING and reason == ACCEPTANCE_PENDING[identity]:
                found = acceptance_gap(
                    acceptance, capability=identity, version=need["version"], at=at,
                    component=components[provider["component"]]["binding"], recipe=binding(recipe),
                    composition_sha256=composition_sha256, problem=problem, keys=keys,
                    writers={(store["id"], store.get("writerPractice")) for store in recipe["stores"] if store["authorities"]})
                reason, detail = found if found else (None, None)
            if reason:
                (required_gaps if need["required"] else optional_gaps).append(
                    {"capability": identity, "version": need["version"], "reason": reason, **({"detail": detail} if detail else {})})
        for runtime in recipe["runtime"]["requires"]:
            if shutil.which(runtime) is None:
                required_gaps.append({"runtime": runtime, "reason": "missing-runtime"})
        if recipe["runtime"]["mode"] == "hosted":
            required_gaps.append({"runtime": "hosted", "reason": "deployment-not-verified-by-local-planner"})
        coverage = assess(questions, assessment, at)
        return {"protocolVersion": "1.0", "asOf": at.isoformat(), "recipe": recipe, "binding": binding(recipe),
                "lineage": lineage, "ontology": ontology.binding(), "collectionProfiles": profiles,
                "components": components, "requiredGaps": required_gaps, "optionalGaps": optional_gaps,
                "requirementsSatisfied": not required_gaps, "runtimeVerified": self.runtime_verified(recipe),
                "evidenceInventory": deepcopy(assessment["evidence"]) if assessment else [],
                "coverage": coverage, "coverageSatisfied": all(c["state"] in ("sufficient", "not-applicable") for c in coverage)}


def assess(questions, document, at):
    if document is None:
        document = {"protocolVersion": "1.0", "evidence": [], "assessments": []}
    schema = json.loads((ROOT / "schemas/collection-assessment.schema.json").read_text())
    _validate(document, schema)
    evidence = _unique(document["evidence"], "evidence")
    assessments = _unique(document["assessments"], "assessments", lambda x: x["question"])
    if set(assessments) - questions.keys():
        raise RecipeError("assessment names an unknown collection question")
    for source in evidence.values():
        if timestamp(source["observedAt"]) > at:
            raise RecipeError(f"evidence {source['id']}: observation is after as-of")
    output = []
    for identity, question in sorted(questions.items()):
        assessment = assessments.get(identity)
        entry = {"question": identity, "useCase": question["useCase"], "category": question["category"],
                 "text": question["text"], "cadence": deepcopy(question["cadence"]),
                 "evidenceRequirements": deepcopy(question["evidence"]),
                 "profile": question["profile"], "criterion": question["criterion"], "ownerRole": question["ownerRole"],
                 "state": "missing", "reasons": ["no assessment"], "evidence": []}
        if assessment:
            if assessment["useCase"] != question["useCase"]:
                raise RecipeError(f"question {identity}: assessment belongs to another use case")
            reviewed = timestamp(assessment["reviewedAt"])
            if reviewed > at:
                raise RecipeError(f"question {identity}: review is after as-of")
            if set(assessment["evidence"]) - evidence.keys():
                raise RecipeError(f"question {identity}: unknown evidence reference")
            sources = [evidence[key] for key in sorted(set(assessment["evidence"]))]
            reasons = []
            stale = assessment["profile"] != question["profile"] or assessment["criterion"] != question["criterion"]
            if stale:
                reasons.append("collection profile or criterion changed")
            age = dt.timedelta(days=question["cadence"]["maxAgeDays"])
            if at - reviewed > age or any(at - timestamp(s["observedAt"]) > age for s in sources):
                stale = True
                reasons.append("review or evidence exceeds collection cadence")
            if any(s["revision"] != s["currentRevision"] for s in sources):
                stale = True
                reasons.append("evidence revision changed")
            if any(timestamp(s["observedAt"]) > reviewed for s in sources):
                stale = True
                reasons.append("evidence observation is newer than review")
            if assessment["decision"] == "not-applicable":
                if not question["allowNotApplicable"] or sources:
                    raise RecipeError(f"question {identity}: not-applicable is disallowed or carries evidence")
                state = "not-applicable"
            else:
                if len({s["lineage"] for s in sources}) < question["evidence"]["minSources"]:
                    reasons.append("insufficient independent source lineages")
                if set(question["evidence"]["modalities"]) - {s["modality"] for s in sources}:
                    reasons.append("required evidence modalities missing")
                if assessment["decision"] != "sufficient":
                    reasons.append("review has not established sufficiency")
                state = "missing" if not sources else "partial" if reasons else "sufficient"
            if stale:
                state = "stale"
            entry.update({"state": state, "reasons": reasons, "evidence": [s["id"] for s in sources],
                          "reviewedAt": assessment["reviewedAt"],
                          "reviewedBy": assessment["reviewedBy"], "reason": assessment["reason"]})
        output.append(entry)
    return output


def verification_summary(root=ROOT):
    """recipes/verification.json for `root`: the drivers with a green
    cell-conformance receipt under proofs/, and the receipts it was read from.
    None when the root carries no receipts (an instance)."""
    root = Path(root)
    receipts = sorted(root.glob(RECEIPTS))
    if not receipts:
        return None
    drivers = set()
    for path in receipts:
        doc = json.loads(path.read_text(encoding="utf-8"))
        for cell in (doc.get("cells") or {}).values():
            receipt = cell.get("receipt") or {}
            if receipt.get("format") != "cell-conformance/v1" or receipt.get("result") != "green":
                continue
            driver = (receipt.get("cell") or "").partition("authority=")[2].split(",")[0].strip()
            if driver:
                drivers.add(driver)
    return {"$comment": "Generated by scripts/recipe-verification.py from the engine's conformance receipts; "
                        "recipe runtime verification reads this, not the receipts (#562).",
            "format": "recipe-verification/v1", "drivers": sorted(drivers),
            "receipts": [{"path": path.relative_to(root).as_posix(),
                          "sha256": hashlib.sha256(path.read_bytes()).hexdigest()} for path in receipts]}
