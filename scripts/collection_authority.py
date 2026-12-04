"""Pure selection rules for an explicit, private Studio collection authority.

This does not select the brain's global authority or authorize any operation.
The host still proves the current native path, contract, policy and actor.
"""
from copy import deepcopy
import re
import sys


FORMAT = "studio-collection-authority/v1"
KINDS = {"studio.app": "App", "studio.component": "Component"}
PREFIXES = tuple(kind + ":" for kind in KINDS)


def selection(settings):
    brain = settings.get("brain") or {}
    if "collectionAuthority" not in brain:
        return None
    value = brain["collectionAuthority"]
    required = {"format", "store", "binding", "principalsByUid", "operatorUids", "collections"}
    if (not sys.platform.startswith(("darwin", "linux"))
            or "authority" in brain or not isinstance(value, dict) or set(value) != required
            or value.get("format") != FORMAT
            or brain.get("store", "json") not in ("json", "both")
            or not isinstance(value.get("store"), str) or not value["store"]
            or not isinstance(value.get("binding"), str)
            or not re.fullmatch(r"[a-f0-9]{64}", value["binding"])
            or not isinstance(value.get("collections"), dict) or len(value["collections"]) != 2
            or any(not isinstance(key, str) or not key for key in value["collections"])
            or any(not isinstance(kind, str) for kind in value["collections"].values())
            or set(value["collections"].values()) != set(KINDS)
            or not isinstance(value.get("principalsByUid"), dict)
            or not value["principalsByUid"]
            or any(not isinstance(key, str) or not re.fullmatch(r"[0-9]+", key)
                   or not isinstance(actor, str) or not actor.strip()
                   for key, actor in value["principalsByUid"].items())
            or not isinstance(value.get("operatorUids"), list)
            or any(not isinstance(uid, str) or uid not in value["principalsByUid"]
                   for uid in value["operatorUids"])
            or len(set(value["operatorUids"])) != len(value["operatorUids"])):
        raise ValueError("Explicit Studio collection authority is invalid or ambiguous")
    sources = (settings.get("knowledge") or {}).get("sources", [])
    documents = (settings.get("knowledge") or {}).get("jsonDocs", [])
    roots = (settings.get("assistant") or {}).get("docRoots", [])
    for item in [*sources, *documents, *roots]:
        path = item.get("path") if isinstance(item, dict) else item
        if isinstance(path, str) and (path.strip("/") in ("", ".")
                or any(part in ("_internal", "apps", "..") for part in path.replace("\\", "/").split("/"))):
            raise ValueError("Legacy sources cannot include the selected private Studio route")
    return deepcopy(value)


def validate_contract(selected, contract):
    collections = {key: value["kind"] for key, value in contract.collections.items()}
    if (not contract.studio_apps_enabled or contract.authority != selected["store"]
            or contract.binding != selected["binding"]
            or collections != selected["collections"]
            or contract.cell["authority"] != "sqlite"
            or contract.cell["blobs"] not in ("fs", "db-blob")
            or contract.blob_store is None
            or any(group["store"] != contract.authority
                   for value in contract.collections.values() for group in value["fields"])):
        raise ValueError("Studio collection authority differs from its exact selected contract")


def validate_record(selected, record):
    kind = selected["collections"].get(record.get("collection"))
    if (kind is None or record.get("kind") != kind or not isinstance(record.get("id"), str)
            or not record["id"].startswith(kind + ":") or len(record["id"]) <= len(kind) + 1):
        raise ValueError("Native record is outside its selected Studio collection namespace")


def refuse_legacy_records(settings, records, *, kind=None):
    """Inspect semantic identity fields only; text and nested business data stay opaque."""
    selected = selection(settings)
    if selected is None:
        return
    if kind in (*KINDS, *KINDS.values()):
        raise ValueError("Selected Studio collections have no legacy file writer")
    for record in records:
        if not isinstance(record, dict):
            continue
        if (record.get("kind") in (*KINDS, *KINDS.values())
                or isinstance(record.get("collection"), str)
                and record["collection"] in selected["collections"]
                or any(isinstance(record.get(key), str) and record[key].startswith(PREFIXES)
                       for key in ("id", "key"))):
            raise ValueError("Legacy record conflicts with the selected Studio collection namespace")


def refuse_legacy_declaration(settings, declaration, artifact):
    """Bind file publication to current declared IDs AND compiled node labels."""
    if selection(settings) is None:
        return
    kinds = declaration.get("kinds") if isinstance(declaration, dict) else None
    if not isinstance(kinds, list) or len(kinds) > 10000:
        raise ValueError("Current semantic file declaration is unavailable")
    seen, matched = set(), False
    for item in kinds:
        if (not isinstance(item, dict) or not isinstance(item.get("id"), str)
                or not item["id"] or item["id"] in seen):
            raise ValueError("Current semantic file declaration is ambiguous")
        seen.add(item["id"])
        if item.get("artifact") != artifact:
            continue
        matched = True
        nodes = item.get("node")
        nodes = [] if nodes is None and "node" in item else [nodes] if isinstance(nodes, str) else nodes
        if (not isinstance(nodes, list) or any(not isinstance(node, str) or not node for node in nodes)):
            raise ValueError("Current compiled node declaration is unavailable")
        for kind in [item["id"], *nodes]:
            refuse_legacy_records(settings, [], kind=kind)
    if not matched:
        raise ValueError("Selected file has no current semantic declaration")
