"""Configuration-free ordering and search values shared by read stores and encoders."""
import json


# The fields search() matches over, in order. This is the SINGLE definition of
# the search haystack: both backends (and the SQLite `search_text` column that
# brain-sqlite.py precomputes) build from this exact list so search() returns
# byte-identical results regardless of backend. search() semantics are a hard
# parity contract (#4 audit / #22 parity test): a case-insensitive SUBSTRING
# match across these fields, results stably sorted by id.
_SEARCH_FIELDS = ("id", "title", "text", "kind")

def edge_sort_key(edge: dict) -> tuple:
    """Order complete relationship rows without collapsing distinct evidence.

    Endpoint/relation triples are traversal coordinates, not record identities.
    The full payload breaks ties deterministically; exact repeated rows survive.
    """
    return (edge["source"], edge["target"], edge.get("rel") or "",
            json.dumps(edge, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False))

def search_haystack(node: dict) -> str:
    """The lowercased text search() matches a query substring against. Joining
    `_SEARCH_FIELDS` with a space and lowercasing is the WHOLE contract — keep
    this the only place it is built so the JSON backend, the SQLite backend, and
    the precomputed `search_text` column can never drift apart."""
    return " ".join(str(node.get(k, "")) for k in _SEARCH_FIELDS).lower()
