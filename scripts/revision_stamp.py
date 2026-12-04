"""Revision stamps and the minimum-revision read option for served answers (#672, #603).

A well that is served from more than one place answers with eventual consistency
(docs/design/adr-multi-cluster-wells.md): every answer says which revision of the
well it was read from, and a reader may demand a minimum revision. A well that
cannot show it has reached that revision refuses instead of answering.

This module is the one shared helper. ``RevisionStamped`` wraps any WSGI
application (the MCP server, the context API, the portal API) so that

* every successful answer carries an ``X-Brain-Revision`` header, and
* a request carrying ``X-Brain-Minimum-Revision`` gets a ``409`` with the stable
  body ``{"error": "revision-behind"}`` when the well is behind it.

The refusal is decided after the wrapped application has answered, and only
replaces a successful answer, so a caller the application refuses (401, 403, 404)
learns nothing about the well's revision from this option.

Revisions are opaque identifiers (a content hash or a commit id). Until the log
supplies an order, a well can show it has reached a minimum only by being at that
revision; any other revision is refused as ``revision-unordered`` (not proven
behind, not provably ahead). A host that knows the order passes
``covers(current, minimum)``: True satisfies, False is ``revision-behind``, None
is ``revision-unordered``.

The stamped revision must be the policy-scoped revision of the caller's snapshot
(the fingerprint of what the caller can see), never the global journal head, or
the stamp leaks activity outside the caller's scope. The wrapped application
reports the revision it actually read in ``environ[REVISION_ENVIRON]``; the
wrapper reads that after the application ran. The ``revision(environ)`` callable
is only the fallback for an application that does not report one.
"""
import json

REVISION_HEADER = "X-Brain-Revision"
MINIMUM_HEADER = "X-Brain-Minimum-Revision"
BEHIND_ERROR = "revision-behind"
UNORDERED_ERROR = "revision-unordered"
UNKNOWN_ERROR = "revision-unknown"
REVISION_ENVIRON = "brain.revision"
INVALID_ERROR = "invalid-minimum-revision"
_MINIMUM_KEY = "HTTP_" + MINIMUM_HEADER.upper().replace("-", "_")


class RevisionBehind(Exception):
    """The well has not reached the revision the reader demanded.

    ``args[0]`` is the stable error code: revision-behind when the well is proven
    behind, revision-unordered when no order can tell, revision-unknown when the
    well's own revision is unknown.
    """


def valid_revision(value):
    """A revision is a non-empty printable ASCII token of at most 256 characters."""
    return (isinstance(value, str) and 0 < len(value) <= 256
            and all(33 <= ord(char) <= 126 for char in value))


def check_minimum(current, minimum, *, covers=None):
    """Return when ``current`` satisfies ``minimum``; raise RevisionBehind otherwise.

    An unknown current revision (None) never satisfies a minimum.
    """
    if not valid_revision(minimum):
        raise ValueError("A minimum revision is a printable token of at most 256 characters")
    if current is None or not valid_revision(current):
        raise RevisionBehind(UNKNOWN_ERROR)
    if current == minimum:
        return
    verdict = covers(current, minimum) if covers is not None else None
    if verdict is True:
        return
    raise RevisionBehind(BEHIND_ERROR if verdict is False else UNORDERED_ERROR)


def stamp_headers(headers, revision):
    """The header list with this revision stamped, replacing any earlier stamp."""
    kept = [(name, value) for name, value in headers if name.lower() != REVISION_HEADER.lower()]
    if valid_revision(revision):
        kept.append((REVISION_HEADER, revision))
    return kept


def _error(status, code):
    body = json.dumps({"error": code}, separators=(",", ":")).encode()
    return status, body, [("Content-Type", "application/json"), ("Content-Length", str(len(body))),
                          ("Cache-Control", "no-store")]


class RevisionStamped:
    """WSGI wrapper stamping answers with the well's current revision.

    The stamped revision is the one the wrapped application reports in
    ``environ[REVISION_ENVIRON]`` (the revision of the snapshot it read, scoped to
    the caller). ``revision`` is a fallback callable taking the request ``environ``
    and returning that scoped revision, or None when unknown; it is read before
    the application runs, so it never claims a newer revision than the answer.
    """

    _phrases = {400: "Bad Request", 409: "Conflict"}

    def __init__(self, application, revision, *, covers=None):
        self.application = application
        self.revision = revision
        self.covers = covers

    def _current(self, environ):
        try:
            current = self.revision(environ)
        except Exception:
            return None
        return current if valid_revision(current) else None

    def __call__(self, environ, start_response):
        fallback = self._current(environ)
        minimum = environ.get(_MINIMUM_KEY)
        captured = {}

        def capture(status, headers, exc_info=None):
            captured["status"], captured["headers"] = status, list(headers)
            return lambda data: None  # write() is not used by the wrapped applications

        chunks = self.application(environ, capture)
        try:
            body = list(chunks)
        finally:
            close = getattr(chunks, "close", None)
            if close is not None:
                close()
        code = int(captured["status"].split(" ", 1)[0])
        reported = environ.get(REVISION_ENVIRON)
        current = reported if valid_revision(reported) else fallback
        if code < 400 and minimum is not None:
            try:
                check_minimum(current, minimum, covers=self.covers)
            except ValueError:
                return self._refuse(start_response, *_error(400, INVALID_ERROR))
            except RevisionBehind as refusal:
                return self._refuse(start_response, *_error(409, str(refusal)))
        headers = captured["headers"]
        if code < 400:
            headers = stamp_headers(headers, current)
        start_response(captured["status"], headers)
        return body

    def _refuse(self, start_response, status, body, headers):
        start_response(f"{status} {self._phrases[status]}", headers)
        return [body]
