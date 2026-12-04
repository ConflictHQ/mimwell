"""Intake detection of secret-shaped values, moved into the well's vault (#775).

`find_secrets(text)` returns the spans of secret-shaped values in `text`: the
gitleaks default ruleset (scripts/gitleaks-default-rules.json, vendored as data
by scripts/gen-gitleaks-rules.py; the binary is never run) plus six engine
patterns for private key blocks, cloud and source-host token prefixes, and
`password`/`secret`/`token`/`api_key` assignments. `vaultize()`
stores each value as a vault object (scripts/well_vault.py) and returns the text
with every value replaced by its `vault:<id>` reference, so plaintext never
stays in a record. Values already written as a reference are left alone.
The engine's own fixture allowlist (scripts/leak-baselines/engine.toml) is not
reused: its exemptions are scoped to engine-written receipt paths, and nothing
of that scope applies to intake text, so a hex value after `token:` or
`password:` is vaulted like any other. The default rules' own allowlists
(placeholders such as `${VAR}`) and entropy thresholds are kept.
"""
from __future__ import annotations

import json
import math
import re
import sys
from pathlib import Path

import well_vault


# (rule id, pattern, group holding the value)
RULES = (
    ("private-key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S), 0),
    ("aws-access-key-id", re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"), 1),
    ("github-token", re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,})\b"), 1),
    ("slack-token", re.compile(r"\b(xox[abprs]-[A-Za-z0-9-]{10,})\b"), 1),
    ("bearer-token", re.compile(r"(?i)\bbearer\s+([A-Za-z0-9._~+/=-]{20,})"), 1),
    ("assigned-secret", re.compile(
        r"(?i)\b(?:password|passwd|secret|token|api[_-]?key)\b[\"']?\s*[:=]\s*[\"']?([^\s\"',;]{8,})"), 1),
)

GITLEAKS_RULES = Path(__file__).resolve().parent / "gitleaks-default-rules.json"
_default = None


def _gitleaks():
    """The vendored gitleaks default rules with their regexes compiled, loaded once."""
    global _default
    if _default is None:
        data = json.loads(GITLEAKS_RULES.read_text(encoding="utf-8"))
        rules = []
        for rule in data["rules"]:
            allow = [dict(a, regexes=[re.compile(r, re.ASCII) for r in a.get("regexes", [])])
                     for a in rule.get("allowlists", [])]
            rules.append((rule, re.compile(rule["regex"], re.ASCII), allow))  # Go RE2 \b \w \d \s are ASCII
        top = data["allowlist"]
        _default = (rules, [re.compile(r, re.ASCII) for r in top["regexes"]], [w.lower() for w in top["stopwords"]])
    return _default


def _entropy(value):
    counts = {c: value.count(c) for c in set(value)}
    return -sum(n / len(value) * math.log2(n / len(value)) for n in counts.values())


def _group(rule, match):
    """The secret group gitleaks reports: `secretGroup`, else the first non-empty capture, else the match."""
    if "secretGroup" in rule:
        return rule["secretGroup"]
    for number in range(1, (match.re.groups or 0) + 1):
        if match.group(number):
            return number
    return 0


def _allowed(allow, secret, match, line):
    """True when a rule's allowlist entry excuses this finding (condition OR by default)."""
    target = {"match": match.group(0), "line": line}.get(allow.get("regexTarget"), secret)
    checks = [bool(r.search(target)) for r in allow.get("regexes", [])]
    checks += [w.lower() in secret.lower() for w in allow.get("stopwords", [])]
    return bool(checks) and (all(checks) if allow.get("condition") == "AND" else any(checks))


def _gitleaks_spans(text):
    rules, global_regexes, global_stopwords = _gitleaks()
    lowered = text.lower()
    found = []
    for rule, pattern, allow in rules:
        if rule["keywords"] and not any(k in lowered for k in rule["keywords"]):
            continue
        for match in pattern.finditer(text):
            group = _group(rule, match)
            value = match.group(group)
            if not value or well_vault.REFERENCE.match(value):
                continue
            if rule.get("entropy") and _entropy(value) < rule["entropy"]:
                continue
            low = value.lower()
            if any(r.search(value) for r in global_regexes) or any(w in low for w in global_stopwords):
                continue
            line_start = text.rfind("\n", 0, match.start()) + 1
            line_end = text.find("\n", match.end())
            line = text[line_start:len(text) if line_end < 0 else line_end]
            if any(_allowed(a, value, match, line) for a in allow):
                continue
            start, end = match.span(group)
            found.append((start, end, rule["id"]))
    return found


def find_secrets(text):
    """Non-overlapping (start, end, rule) spans of secret-shaped values, in order.

    A value already written as a vault reference is not a secret.
    """
    found = _gitleaks_spans(text)
    for rule, pattern, group in RULES:
        for match in pattern.finditer(text):
            start, end = match.span(group)
            value = match.group(group)
            if well_vault.REFERENCE.match(value):
                continue
            found.append((start, end, rule))
    found.sort(key=lambda span: (span[0], -span[1]))
    spans, last = [], -1
    for start, end, rule in found:
        if start >= last:
            spans.append((start, end, rule))
            last = end
    return spans


def opted_in_vaultizer(root, config, *, principal, now, keys=None, key_id="v1", audit=None):
    """A text -> text callable that vaultizes into the well at `root`, or None when the well has not opted in.

    The well opts in with `"intake": {"vaultize": true}` in its client config (#775); the default is off.
    `keys` defaults to the environment's WELL_VAULT_KEY. The callable raises well_vault.VaultError when `principal` may not write the vault or no key is set,
    so a caller that opted in never gets unvaulted text back. Every vault write is audited: to `audit` when
    given, else one JSON line per entry on stderr; an entry never carries a value.
    """
    block = config.get("intake") if isinstance(config, dict) else None
    if not isinstance(block, dict) or block.get("vaultize") is not True:
        return None
    import access_gate
    import capabilities
    policy = capabilities.WellPolicy(access_gate.Gate(config.get("access")), [])
    keys = keys or well_vault.env_key_provider()
    audit = audit or (lambda entry: print(json.dumps(entry, sort_keys=True), file=sys.stderr))

    def vault(text):
        def store(value, rule):
            return well_vault.write(root, value, policy=policy, principal=principal, now=now,
                                    keys=keys, key_id=key_id, label=rule, audit=audit)
        return vaultize(text, store)[0]
    return vault


def vaultize(text, store):
    """Replace each secret-shaped value with a vault reference.

    `store(value, rule)` puts the value in the vault and returns `vault:<id>`
    (bind well_vault.write for the acting principal). Returns (text, references).
    """
    out, refs, cursor = [], [], 0
    for start, end, rule in find_secrets(text):
        ref = store(text[start:end], rule)
        out.append(text[cursor:start])
        out.append(ref)
        refs.append(ref)
        cursor = end
    out.append(text[cursor:])
    return "".join(out), refs
