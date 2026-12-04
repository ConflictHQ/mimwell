"""Embedded micro-vaults: secrets as encrypted key-vault objects in a well (#775).

A well may hold a secret (an API key, a password, a token found in source
material) as a `vault` object: a small JSON file `vault/<id>.vault.json` marked
`client-restricted` whose payload is ciphertext only (AES-256-GCM from the
`cryptography` package the engine already uses). The key is per well and is
never stored in the well: it comes from the WELL_VAULT_KEY environment variable
(base64 of 32 bytes) or from a host key provider, a callable `key_id -> bytes`.

  * Everything else refers to a secret by its reference, `vault:<id>`. The
    compiled brain, the served JSON, the feed, publish-up and any model context
    carry the reference only; none of them reads `vault/`, and
    `reference_only()` is the check a host runs on a derived artifact.
  * `read()` decrypts only for a person who passes capabilities.check for a
    read of a `client-restricted` record (the clearance) AND for the `vault`
    capability on the same record (capabilities.CAPABILITIES; the owner role
    holds it, any other role holds it only by a well-defined role or a grant).
  * Every read, write and rotation, allowed or refused, is reported to the
    `audit` sink in the capabilities.audit_entry() shape. Entries carry the
    vault id and operation, never a value.
  * `rotate()` re-encrypts every vault object in place under a new key.

Nothing here reads the clock or the network: callers pass `now`.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
from pathlib import Path

import capabilities

KIND = "vault"
MARKING = "client-restricted"
SCHEMA = 1
ALGORITHM = "AES-256-GCM"
DIRECTORY = "vault"
SUFFIX = ".vault.json"
KEY_ENV = "WELL_VAULT_KEY"
REFERENCE = re.compile(r"^vault:([a-z0-9]{12,64})$")
_ID = re.compile(r"^[a-z0-9]{12,64}$")


class VaultError(Exception):
    """A refusal. The message is a short code and never carries a secret."""


def reference(vault_id: str) -> str:
    return f"vault:{vault_id}"


def env_key_provider(environ=None):
    """The default host key provider: one per-well key from WELL_VAULT_KEY, whatever the key id."""
    source = os.environ if environ is None else environ

    def provide(key_id):
        raw = source.get(KEY_ENV)
        if not raw:
            raise VaultError("key-unavailable")
        try:
            return base64.b64decode(raw, validate=True)
        except ValueError:
            raise VaultError("key-unavailable") from None
    return provide


def _aead(key):
    if not isinstance(key, bytes) or len(key) != 32:
        raise VaultError("key-unavailable")
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError:
        raise VaultError("crypto-adapter-unavailable") from None
    return AESGCM(key)


def _key(keys, key_id):
    try:
        return keys(key_id)
    except VaultError:
        raise
    except Exception:
        raise VaultError("key-unavailable") from None


def _aad(vault_id):
    return f"{KIND}:{vault_id}".encode()


def _path(root, vault_id):
    if not isinstance(vault_id, str) or not _ID.match(vault_id):
        raise VaultError("invalid-vault-id")
    return Path(root) / DIRECTORY / f"{vault_id}{SUFFIX}"


def vault_id_for(value: str, key: bytes) -> str:
    """A stable id for a value, keyed so it cannot be used to guess the value."""
    return hmac.new(key, value.encode("utf-8"), hashlib.sha256).hexdigest()[:24]


def seal(vault_id, value, key, key_id, label=None):
    """The vault object for `value`: ciphertext and metadata only."""
    nonce = os.urandom(12)
    ciphertext = _aead(key).encrypt(nonce, value.encode("utf-8"), _aad(vault_id))
    obj = {"kind": KIND, "schema": SCHEMA, "id": vault_id, "marking": MARKING,
           "algorithm": ALGORITHM, "key_id": key_id,
           "nonce": base64.b64encode(nonce).decode("ascii"),
           "ciphertext": base64.b64encode(ciphertext).decode("ascii")}
    if label:
        obj["label"] = str(label)
    return obj


def unseal(obj, key):
    if not isinstance(obj, dict) or obj.get("kind") != KIND or obj.get("algorithm") != ALGORITHM:
        raise VaultError("invalid-vault-object")
    try:
        nonce = base64.b64decode(obj["nonce"], validate=True)
        ciphertext = base64.b64decode(obj["ciphertext"], validate=True)
        return _aead(key).decrypt(nonce, ciphertext, _aad(obj["id"])).decode("utf-8")
    except VaultError:
        raise
    except Exception:
        raise VaultError("decrypt-failed") from None


def _load(root, vault_id):
    path = _path(root, vault_id)
    try:
        obj = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise VaultError("vault-not-found") from None
    if not isinstance(obj, dict) or obj.get("id") != vault_id:
        raise VaultError("invalid-vault-object")
    return obj


def _store(root, obj):
    path = _path(root, obj["id"])
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def list_ids(root):
    base = Path(root) / DIRECTORY
    if not base.is_dir():
        return []
    return sorted(p.name[:-len(SUFFIX)] for p in base.glob(f"*{SUFFIX}") if _ID.match(p.name[:-len(SUFFIX)]))


def _audit(audit, operation, vault_id, decision, principal, now):
    entry = capabilities.audit_entry(decision, principal, now)
    entry.update({"event": f"vault-{operation}", "operation": operation, "vault": vault_id})
    if audit is not None:
        audit(entry)
    return entry


def _decide(policy, principal, now, capability):
    """One decision: the well capability plus clearance for a client-restricted record, then the vault capability."""
    record = {"marking": MARKING}
    decision = capabilities.check(policy, principal, now, capability, record=record)
    if not decision["allowed"]:
        return decision
    # Only a person holds the vault capability; an agent or app never does, even acting for a reader.
    if not isinstance(principal, dict) or principal.get("kind") != "person":
        return {**decision, "allowed": False, "capability": "vault",
                "reason": "vault: only a person can hold the vault capability"}
    held = capabilities.check(policy, principal, now, "vault", record=record)
    return decision if held["allowed"] else held


def read(root, vault_id, *, policy, principal, now, keys, audit=None):
    """Decrypt one vault object for an authorized principal; refuse and audit otherwise."""
    decision = _decide(policy, principal, now, "read")
    _audit(audit, "read", vault_id, decision, principal, now)
    if not decision["allowed"]:
        raise VaultError(capabilities.denial(decision))
    obj = _load(root, vault_id)
    return unseal(obj, _key(keys, obj.get("key_id")))


def write(root, value, *, policy, principal, now, keys, key_id="v1", label=None, audit=None):
    """Store `value` as a vault object and return its reference. Needs edit as well as the vault capability."""
    decision = _decide(policy, principal, now, "edit")
    key = _key(keys, key_id) if decision["allowed"] else None
    vault_id = vault_id_for(value, key) if key else "0" * 24
    _audit(audit, "write", vault_id, decision, principal, now)
    if not decision["allowed"]:
        raise VaultError(capabilities.denial(decision))
    _store(root, seal(vault_id, value, key, key_id, label))
    return reference(vault_id)


def rotate(root, *, policy, principal, now, keys, new_key_id, audit=None):
    """Re-encrypt every vault object in place under `new_key_id`; returns the ids rotated."""
    decision = _decide(policy, principal, now, "administer")
    _audit(audit, "rotate", "*", decision, principal, now)
    if not decision["allowed"]:
        raise VaultError(capabilities.denial(decision))
    new_key = _key(keys, new_key_id)
    _aead(new_key)
    staged = []
    for vault_id in list_ids(root):
        obj = _load(root, vault_id)
        value = unseal(obj, _key(keys, obj.get("key_id")))
        staged.append(seal(vault_id, value, new_key, new_key_id, obj.get("label")))
    for obj in staged:
        _store(root, obj)
        _audit(audit, "rotate", obj["id"], decision, principal, now)
    return [obj["id"] for obj in staged]


def reference_only(text, root):
    """Vault ids named by `text` without being a reference: ciphertext or nonce of a vault object in `root`.

    Run on a derived artifact (compiled brain, served JSON, feed, publish-up output, model context).
    A non-empty result means vault content leaked.
    """
    leaked = []
    for vault_id in list_ids(root):
        obj = _load(root, vault_id)
        if any(isinstance(obj.get(f), str) and obj[f] in text for f in ("ciphertext", "nonce")):
            leaked.append(vault_id)
    return leaked
