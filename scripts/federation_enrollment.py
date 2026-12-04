"""Enrollment and consent for publish-upward (#213).

A child brain's owner enrolls with a parent by writing an entry under
`federation.enrollments[]` in the child's client.config.json: the parent's scope
address, what is released (`publishes.kinds`, `.records`, `.rules`), the parent
audience, and optionally an expiry. An enrollment has no expiry unless the owner
sets one: `expires` may be left out or null, and `sign()` writes it as null.
`sign()` stamps `issued` and signs the entry with the
child's host signing key (Ed25519, host-owned, never in config). The signed entry
travels in every envelope the child exports to that parent, so the parent holds a
consent record it can verify against a key it pinned independently.

An enrollment may carry a `ceiling` (#606): the highest marking level
(`markings.MARKINGS`) the child's owner lets the feed and publish-up release to
this parent. It is signed with the rest: an entry that has one is signed under
`brain-enrollment/v2`, one without keeps the `brain-enrollment/v1` body, so
existing signatures still verify and a ceiling added or removed after signing
fails verification. With no ceiling only `public` is released. Releases above
`public` are audited by enrollment_ceiling.

A rule is `{"id", "kind", "label"}`: every record of that kind carrying that
label. Withholds and access restrictions still win over any enrollment.
`withdrawn: true` (re-signed) releases nothing; the parent retracts what it holds.
The signature also carries `digest`, the sha256 of the signed fields, so a
reader without the key (the portal's sharing card) can tell an entry edited
after signing from a current one.

The enrollment says what may leave; the seal binds one envelope to it (#325).
`seal()` signs, with a pinned host key, the envelope's content digest (origin,
payload and manifest, the enrollment included), a per-parent `sequence` (a
positive integer the child increments on every export, stored as a 64-bit
integer and capped at 2^53 - 1 so canonical JSON carries it exactly; at one
export a second that lasts about 285 million years) and `sealed`, the
RFC 3339 UTC time of sealing (information only; it orders nothing). The parent
refuses an envelope whose seal does not match its content (a repack, even with
nodes the enrollment covers) or whose `sequence` is not above the last one it
admitted from that origin (a replay, such as a pre-withdrawal envelope after
the withdrawal). The refusal receipt names that last sequence.

No time-based lockout exists anywhere: no maximum age, no staleness window, no
key or signature expiry, and no clock comparison between seals, so neither clock
skew nor a child idle for years or decades can lock it out. Replay ordering
compares only with the last envelope accepted from that child.

Keys and ledgers. A child that loses or rotates its host key re-enrolls: the
parent pins the new public key under a new keyId for the same origin (the trust
file maps origin to {keyId: key}, old and new side by side), the owner re-signs
the enrollment with the new key, and exports continue the sequence. What the
parent holds is keyed by origin, never by key, so nothing is lost or retracted.
A child that lost its sequence counter exports once with a sequence above the
one the parent's refusal receipt names. A parent that lost its ledger accepts
the next validly sealed envelope from each origin and records the reset
(warning `ledger-reset`); it never refuses forever. Every proposal still goes
through the parent's own review.

Retention is the default. Federation never archives, retracts, hides or evicts
a record as a side effect of idleness, expiry or elapsed time; only an explicit
withdrawal by the child removes records at the parent. Archival, if wanted, is
a separate explicit lifecycle; none exists here.

Expiry pauses; it never retracts. After `expires` the parent keeps everything
it already holds from that origin and still admits its sealed envelopes, but
takes in no new or changed record from them until the owner renews the
enrollment (re-signs it with a later expiry). Withdrawals are still honored
after expiry: a record or kind the envelope no longer carries, or
`withdrawn: true`, becomes a retract proposal, so a child can always pull its
data back. Only an explicit withdrawal retracts.

`admit()` is the parent's check before intake. Any failure refuses the whole
envelope with a `brain-publication-refusal/v1` receipt (reason codes and counts,
never content).
"""
from __future__ import annotations

from copy import deepcopy
import datetime
import hashlib

import re

from context_bundle import encode
import markings
from knowledge_interchange import PORTABLE_FORMAT, digest, pack

FORMAT = "brain-enrollment/v1"
FORMAT_CEILING = "brain-enrollment/v2"
SEAL = "brain-envelope-seal/v1"
REFUSAL = "brain-publication-refusal/v1"
ALGORITHM = "ed25519/v1"
REASONS = ("no-enrollment", "untrusted-key", "bad-signature", "no-seal", "bad-seal")
FIELDS = ("parent", "publishes", "audience", "expires", "withdrawn")
SIGNED = FIELDS + ("issued", "signature")
OPTIONAL = ("ceiling",)
UTC = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z")


class EnrollmentError(ValueError):
    pass


class Refused(EnrollmentError):
    def __init__(self, receipt):
        super().__init__(f"envelope refused: {', '.join(receipt['reasons'])}")
        self.receipt = receipt


def _strings(value, label):
    if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value) or len(set(value)) != len(value):
        raise EnrollmentError(f"enrollment {label} must be a list of distinct non-empty strings")


def when(value):
    try:
        parsed = datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (AttributeError, ValueError):
        raise EnrollmentError("enrollment times must be ISO 8601 with a zone") from None
    if parsed.tzinfo is None:
        raise EnrollmentError("enrollment times must be ISO 8601 with a zone")
    return parsed


def check(enrollment, *, signed=True):
    """Shape check. `signed=False` accepts an owner's draft (no issued/signature)."""
    keys = set(enrollment) - {"$comment"} - set(OPTIONAL) if isinstance(enrollment, dict) else None
    drafts = [set(FIELDS), set(FIELDS) - {"expires"}, set(SIGNED)]
    if keys not in ([set(SIGNED)] if signed else drafts):
        raise EnrollmentError(f"enrollment needs exactly {', '.join(SIGNED if signed else FIELDS)}")
    parent = enrollment["parent"]
    if not isinstance(parent, str) or parent.count(":") != 1 or not all(parent.split(":")):
        raise EnrollmentError("enrollment parent must be a scope address <level>:<id>")
    publishes = enrollment["publishes"]
    if not isinstance(publishes, dict) or set(publishes) != {"kinds", "records", "rules"}:
        raise EnrollmentError("enrollment publishes needs kinds, records and rules")
    _strings(publishes["kinds"], "kinds")
    _strings(publishes["records"], "records")
    if not isinstance(publishes["rules"], list) or not all(
            isinstance(r, dict) and set(r) == {"id", "kind", "label"} and all(isinstance(v, str) and v for v in r.values())
            for r in publishes["rules"]):
        raise EnrollmentError("enrollment rules are {id, kind, label}")
    _strings([r["id"] for r in publishes["rules"]], "rule ids")
    _strings(enrollment["audience"], "audience")
    if not enrollment["audience"]:
        raise EnrollmentError("enrollment audience must name who at the parent may see it")
    if enrollment.get("expires") is not None:
        when(enrollment["expires"])
    if not isinstance(enrollment["withdrawn"], bool):
        raise EnrollmentError("enrollment withdrawn must be true or false")
    if "ceiling" in enrollment and not (isinstance(enrollment["ceiling"], str) and enrollment["ceiling"] in markings.MARKINGS):
        raise EnrollmentError(f"enrollment ceiling must be one of {', '.join(markings.MARKINGS)}")
    if signed:
        when(enrollment["issued"])
        signature = enrollment["signature"]
        if (not isinstance(signature, dict) or set(signature) != {"algorithm", "keyId", "digest", "value"}
                or signature["algorithm"] != ALGORITHM or not all(isinstance(v, str) and v for v in signature.values())):
            raise EnrollmentError(f"enrollment signature must be {ALGORITHM} {{algorithm, keyId, digest, value}}")
    return enrollment


def _signed_keys(enrollment):
    return FIELDS + ("issued",) + tuple(k for k in OPTIONAL if k in enrollment)


def fields_digest(enrollment):
    """sha256 of the signed fields alone (no child): what the sharing card recomputes."""
    return hashlib.sha256(encode({k: enrollment[k] for k in _signed_keys(enrollment)})).hexdigest()


def _body(enrollment, child):
    body = {k: deepcopy(enrollment[k]) for k in _signed_keys(enrollment)}
    return encode({"format": FORMAT_CEILING if "ceiling" in enrollment else FORMAT, "child": child, **body})


def signed_copy(enrollment):
    """The signed entry as it travels: every signed field, the ceiling when it has one."""
    return {k: deepcopy(enrollment[k]) for k in SIGNED + OPTIONAL if k in enrollment}


def ceiling(enrollment):
    """The highest marking level this enrollment releases: its signed ceiling, else `public`."""
    return enrollment.get("ceiling", markings.LEAST_RESTRICTIVE)


def _public(keys, key_id):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    pinned = (keys or {}).get(key_id)
    if not isinstance(pinned, str):
        raise EnrollmentError("untrusted-key")
    try:
        return Ed25519PublicKey.from_public_bytes(bytes.fromhex(pinned))
    except ValueError:
        raise EnrollmentError("untrusted-key") from None


def sign(enrollment, *, child, key, key_id, issued):
    """Signed copy of an owner's entry. `key` is the child's Ed25519 private key."""
    check(enrollment, signed=False)
    draft = {k: deepcopy(enrollment.get(k)) for k in FIELDS}
    if "ceiling" in enrollment:
        draft["ceiling"] = enrollment["ceiling"]
    when(issued)
    draft["issued"] = issued
    draft["signature"] = {"algorithm": ALGORITHM, "keyId": key_id, "digest": fields_digest(draft),
                          "value": key.sign(_body(draft, child)).hex()}
    return draft


def verify(enrollment, *, child, keys):
    """`keys` maps keyId to the parent's independently pinned hex public key."""
    from cryptography.exceptions import InvalidSignature
    check(enrollment)
    public = _public(keys, enrollment["signature"]["keyId"])
    try:
        public.verify(bytes.fromhex(enrollment["signature"]["value"]), _body(enrollment, child))
    except (InvalidSignature, ValueError):
        raise EnrollmentError("bad-signature") from None
    if enrollment["signature"]["digest"] != fields_digest(enrollment):
        raise EnrollmentError("bad-signature")
    return enrollment


def sequence_ok(value):
    """A seal sequence: a positive integer no larger than 2^53 - 1 (exact in canonical JSON)."""
    return isinstance(value, int) and not isinstance(value, bool) and 0 < value < 2 ** 53


def utc_ok(value):
    """RFC 3339 UTC with a four-digit year (`Z`, optional fraction): durable for decades."""
    return isinstance(value, str) and UTC.fullmatch(value) is not None and when(value) is not None


def _seal_body(envelope, sequence, sealed):
    """What a seal signs: the child, the parent, the sequence, `sealed`, and the
    digest of everything in the envelope except the seal itself."""
    manifest = {k: v for k, v in envelope["manifest"].items() if k != "seal"}
    content = digest({"origin": envelope["origin"], "manifest": manifest, "payload": envelope["payload"]},
                     PORTABLE_FORMAT)
    return encode({"format": SEAL, "child": envelope["origin"]["id"], "parent": manifest["enrollment"]["parent"],
                   "sequence": sequence, "sealed": sealed, "content": content})


def seal(envelope, *, key, key_id, sequence, sealed):
    """The envelope repacked with a seal over its content. `sequence` must be
    above the child's previous one for this parent; `sealed` is RFC 3339 UTC."""
    if not sequence_ok(sequence) or not utc_ok(sealed):
        raise EnrollmentError("a seal needs a positive sequence below 2^53 and an RFC 3339 UTC time")
    manifest = {k: v for k, v in envelope["manifest"].items() if k != "seal"}
    body = _seal_body({**envelope, "manifest": manifest}, sequence, sealed)
    manifest["seal"] = {"algorithm": ALGORITHM, "keyId": key_id, "sequence": sequence, "sealed": sealed,
                        "value": key.sign(body).hex()}
    return pack(envelope["payload"], envelope["origin"], manifest, format=PORTABLE_FORMAT)


def verify_seal(envelope, *, keys):
    """The seal's (sequence, sealed), once its signature over this envelope checks out."""
    from cryptography.exceptions import InvalidSignature
    value = envelope["manifest"].get("seal")
    if value is None:
        raise EnrollmentError("no-seal")
    if (not isinstance(value, dict) or set(value) != {"algorithm", "keyId", "sequence", "sealed", "value"}
            or value["algorithm"] != ALGORITHM or not sequence_ok(value["sequence"])
            or not all(isinstance(value[k], str) and value[k] for k in ("keyId", "sealed", "value"))):
        raise EnrollmentError("bad-seal")
    public = _public(keys, value["keyId"])
    try:
        if not utc_ok(value["sealed"]):
            raise ValueError
        public.verify(bytes.fromhex(value["value"]), _seal_body(envelope, value["sequence"], value["sealed"]))
    except (InvalidSignature, ValueError):
        raise EnrollmentError("bad-seal") from None
    return value["sequence"], value["sealed"]


def expired(enrollment, at):
    """True once an unwithdrawn enrollment's `expires` has passed (never, with no
    expiry): intake pauses until the owner renews it."""
    return (not enrollment["withdrawn"] and enrollment["expires"] is not None
            and when(enrollment["expires"]) <= when(at))


def find(federation, parent):
    """The child's one signed enrollment with `parent`, from its `federation` config."""
    matches = [e for e in (federation or {}).get("enrollments") or [] if isinstance(e, dict) and e.get("parent") == parent]
    if len(matches) != 1:
        raise EnrollmentError(f"expected exactly one federation.enrollments entry for {parent}, found {len(matches)}")
    return check(matches[0])


def names(node):
    return set(node if isinstance(node, list) else [node] if node else [])


def selector(enrollment, node_kinds, withheld=()):
    """A predicate over compiled nodes: does this enrollment release it?

    `node_kinds` maps a kind id to its compiled node kind(s). Withheld kind ids
    never match, whatever the enrollment says."""
    if enrollment["withdrawn"]:
        return lambda node: False
    blocked = set().union(*(names(node_kinds.get(k)) for k in withheld)) if withheld else set()
    kinds = set().union(*(names(node_kinds.get(k)) for k in enrollment["publishes"]["kinds"])) - blocked
    records = set(enrollment["publishes"]["records"])
    rules = [(names(node_kinds.get(r["kind"])) - blocked, r["label"]) for r in enrollment["publishes"]["rules"]]

    def selects(node):
        if node.get("kind") in blocked:
            return False
        labels = node.get("labels") if isinstance(node.get("labels"), list) else []
        return (node.get("kind") in kinds or node.get("id") in records
                or any(node.get("kind") in ruled and label in labels for ruled, label in rules))
    return selects


def admit(envelope, *, parent, keys, node_kinds, at, last=None):
    """The parent's check before intake: enrollment signed by a pinned key for
    this origin and enrolled with this parent; the envelope sealed by a pinned
    key over exactly this content with a sequence above `last` (the sequence of
    the last envelope the parent admitted from this origin, None for none); and
    every node inside the enrollment. Nothing here compares clocks, and expiry
    refuses nothing (see plan()). Returns (enrollment, (sequence, sealed)), or
    raises Refused carrying the receipt."""
    origin = envelope["origin"]["id"]
    nodes = envelope["payload"]["nodes"]
    enrollment = (envelope.get("manifest") or {}).get("enrollment")
    reasons, exceeding, sealed = [], [], None
    try:
        if enrollment is None:
            raise EnrollmentError("no-enrollment")
        verify(enrollment, child=origin, keys=(keys or {}).get(origin))
        sealed = verify_seal(envelope, keys=(keys or {}).get(origin))
    except EnrollmentError as exc:
        reasons.append(str(exc) if str(exc) in REASONS else "invalid-enrollment")
    else:
        if enrollment["parent"] != parent:
            reasons.append("other-parent")
        if last is not None and sealed[0] <= last:
            reasons.append("replayed")
        selects = selector(enrollment, node_kinds)
        exceeding = [n for n in nodes if not selects(n)]
        if exceeding:
            reasons.append("exceeds-enrollment")
    if reasons:
        raise Refused({
            "format": REFUSAL, "origin": deepcopy(envelope["origin"]), "sha256": envelope["sha256"], "parent": parent,
            "at": at, "reasons": reasons, "lastSequence": last,
            "enrollment": hashlib.sha256(encode(enrollment)).hexdigest() if isinstance(enrollment, dict) else None,
            "exceeding": {"nodes": len(exceeding), "kinds": sorted({n.get("kind") for n in exceeding})},
        })
    return enrollment, sealed
