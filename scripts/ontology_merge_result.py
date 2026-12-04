"""Authenticate complete, request-bound ontology merge outcomes (#962).

The public operation must hold the ontology proposal-store lock while writing
or inspecting these outcomes. A prepared receipt must not be observed before
the merge's publication or rollback has completed.
"""
from copy import deepcopy
import os
from pathlib import Path
import re
import stat

from knowledge_policy import fingerprint
from knowledge_store import StoreError
from ontology_proposal_review import MAX_TOKEN, TOKEN_VERSION, sign, verify
from ontology_source_proposal import _stable

FORMAT = 'ontology-merge-result/v1'
KIND = 'ontology-merge-result'
DIRECTORY = '_internal/ontology-merges/results'
IDENTITY_FIELDS = ('attemptId', 'proposalId', 'proposalSha256', 'policySha256', 'targetRef', 'targetCommit',
                   'branchRef', 'branchCommit', 'migrationPlanSha256', 'recipe', 'inputSha256')
SHA = re.compile(r'[a-f0-9]{64}')
COMMIT = re.compile(r'(?:[a-f0-9]{40}|[a-f0-9]{64})')


def _require(condition):
    if not condition:
        raise StoreError('The native merge outcome is unavailable or inconsistent')


def _matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _directory(root, *, create=False):
    directory = Path(root)
    _require(directory.is_absolute() and directory.resolve() == directory)
    for part in Path(DIRECTORY).parts:
        directory = directory / part
        if create:
            directory.mkdir(mode=0o700, exist_ok=True)
        info = directory.lstat()
        _require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid() and not info.st_mode & 0o077)
    return directory


def result_id(basis):
    """Known before applying: another completion cannot stand in for this request."""
    try:
        _require(isinstance(basis, dict) and basis.get('format') == 'ontology-merge-basis/v1')
        identity = {field: basis[field] for field in IDENTITY_FIELDS}
        _require(_matches(re.compile(r'[a-f0-9]{32}'), identity['attemptId']))
        _require(_matches(re.compile(r'[a-f0-9]{16}'), identity['proposalId']))
        for field in ('proposalSha256', 'policySha256', 'inputSha256'):
            _require(_matches(SHA, identity[field]))
        for field in ('targetCommit', 'branchCommit'):
            _require(_matches(COMMIT, identity[field]))
        for field in ('targetRef', 'branchRef'):
            value = identity[field]
            _require(value == 'HEAD' and field == 'targetRef' or isinstance(value, str)
                and re.fullmatch(r'refs/heads/[A-Za-z0-9][A-Za-z0-9._/-]{0,199}', value) is not None
                and '..' not in value and '//' not in value and '/.' not in value and not value.endswith(('/', '.', '.lock')))
        _require(identity['migrationPlanSha256'] is None or _matches(SHA, identity['migrationPlanSha256']))
        recipe = identity['recipe']
        _require(recipe is None or isinstance(recipe, str)
            and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}@[0-9]+\.[0-9]+\.[0-9]+', recipe) is not None)
        return fingerprint({'format': 'ontology-merge-identity/v1', **identity})
    except (KeyError, TypeError, ValueError) as error:
        raise StoreError('The native merge observation is invalid') from error


def make_result(receipt, basis, actor, policy_after):
    try:
        identity = result_id(basis)
        _require(isinstance(actor, str) and bool(actor.strip()) and _matches(SHA, policy_after))
        _require(isinstance(receipt, dict) and receipt.get('format') == 'ontology-merge-receipt/v1'
            and receipt['proposalId'] == basis['proposalId'] and receipt['mergeChecks'] == 'pass'
            and receipt['branch']['commit'] == basis['branchCommit']
            and receipt['migrationPlanSha256'] == basis['migrationPlanSha256'])
        if 'commit' in receipt:
            _require(_matches(COMMIT, receipt['commit']))
        if 'resultId' in basis:
            _require(basis['resultId'] == identity)
        if 'reportSha256' in basis:
            _require(_matches(SHA, basis['reportSha256']))
        return {'format': FORMAT, 'resultId': identity, 'basis': deepcopy(basis), 'completedBy': actor,
            'policySha256After': policy_after, 'status': 'committed' if 'commit' in receipt else 'pending-commit',
            'receiptSha256': fingerprint(receipt), 'receipt': deepcopy(receipt)}
    except (KeyError, TypeError, ValueError) as error:
        raise StoreError('The native merge receipt does not match its observation') from error


def make_failure(basis, actor, policy_after, rollback):
    """An authenticated failed migration requires the merger's verified restore.

    The fixed diagnostic exposes no exception text, private route or profile
    definition. Hashes describe the native write set, not unrelated user files.
    """
    try:
        identity = result_id(basis)
        _require(isinstance(actor, str) and bool(actor.strip()) and policy_after == basis['policySha256'])
        _require(isinstance(rollback, dict) and set(rollback) == {'format', 'targetRef', 'targetCommit',
            'indexSha256', 'writtenFilesSha256', 'authorityFilesSha256', 'targetUnchanged',
            'indexUnchanged', 'writtenFilesRestored', 'authorityRestored'})
        _require(rollback['format'] == 'ontology-merge-rollback/v1'
            and rollback['targetRef'] == basis['targetRef'] and rollback['targetCommit'] == basis['targetCommit'])
        for field in ('targetUnchanged', 'indexUnchanged', 'writtenFilesRestored', 'authorityRestored'):
            _require(rollback[field] is True)
        for field in ('writtenFilesSha256', 'authorityFilesSha256'):
            _require(_matches(SHA, rollback[field]))
        _require(rollback['indexSha256'] is None or _matches(SHA, rollback['indexSha256']))
        _require('resultId' not in basis or basis['resultId'] == identity)
        _require('reportSha256' not in basis or _matches(SHA, basis['reportSha256']))
        failure = {'code': 'authority-migration-failed',
            'message': 'The authority migration failed. Native verification confirmed the merge was rolled back.',
            'rollback': deepcopy(rollback)}
        return {'format': FORMAT, 'resultId': identity, 'basis': deepcopy(basis), 'completedBy': actor,
            'policySha256After': policy_after, 'status': 'migration-failed',
            'failureSha256': fingerprint(failure), 'failure': failure}
    except (KeyError, TypeError, ValueError) as error:
        raise StoreError('The native migration failure could not be authenticated') from error


def validate_result(result):
    _require(isinstance(result, dict))
    if result.get('status') == 'migration-failed':
        expected = make_failure(result['basis'], result['completedBy'], result['policySha256After'],
            result['failure']['rollback'])
    else:
        expected = make_result(result['receipt'], result['basis'], result['completedBy'], result['policySha256After'])
    _require(result == expected)


def store_result(root, result, secret, *, write):
    """Use the merger's transaction writer; every refusal removes this outcome too."""
    validate_result(result)
    token = sign({'version': TOKEN_VERSION, 'kind': KIND, 'result': result}, secret)
    _require(len(token) <= MAX_TOKEN)
    _directory(root, create=True)
    relative = f"{DIRECTORY}/{result['resultId']}.token"
    path = Path(root) / relative
    _require(not path.exists() and not path.is_symlink())
    write(relative, (token + '\n').encode('utf-8'))
    path.chmod(0o600)


def load_result(root, identity, secret, *, missing_ok=False):
    """Verify custody and the complete signed result, including commit and conformance."""
    _require(_matches(SHA, identity))
    try:
        path = _directory(root) / f'{identity}.token'
        raw, pin = _stable(path, cap=MAX_TOKEN + 1)
        _require(pin['mode'] == 0o600)
        payload = verify(raw.decode('utf-8').strip(), secret)
        _require(isinstance(payload, dict) and set(payload) == {'version', 'kind', 'result'}
            and payload.get('version') == TOKEN_VERSION and payload.get('kind') == KIND)
        result = payload['result']
        _require(isinstance(result, dict) and result['resultId'] == identity)
        validate_result(result)
        return result
    except FileNotFoundError as error:
        if missing_ok:
            return None
        raise StoreError('The native merge outcome is unavailable or invalid') from error
    except (OSError, KeyError, TypeError, ValueError, UnicodeError) as error:
        raise StoreError('The native merge outcome is unavailable or invalid') from error
