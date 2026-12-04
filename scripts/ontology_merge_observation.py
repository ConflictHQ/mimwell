"""Native plan-bound merge readiness; observations confer no write authority (#962).

The public host owns authorization and the proposal-directory lock. Applying an
observation must recompute and compare its basis under that same lock.
"""
from copy import deepcopy
import json
from pathlib import Path
import re
import secrets

from knowledge_policy import fingerprint
from knowledge_store import StoreError
from ontology_merge_result import result_id
from ontology_proposal_review import MAX_TOKEN, TOKEN_VERSION, ReviewRefused, TokenError, issue_receipt, sign, verify
from ontology_source_proposal import _stable
from authority_maintenance import AuthorityBusy, AuthorityLease

OBSERVATION_KIND = 'ontology-merge-observation'
MAX_AUTHORITY_FILE = 256 * 1024 * 1024


def _inputs(root, merger):
    """Git commits bind file-backed inputs; mutable authority bytes and routing need their own before-state digest.

    A standby migration's after-snapshot includes newly produced metadata and
    is evidence about a prediction, rather than an input version to compare.
    """
    settings = json.loads((Path(root) / 'client.config.json').read_text())
    authority = (settings.get('brain') or {}).get('authority')
    if not authority:
        return {'authority': None}
    try:
        path = merger._authority_file(root, settings)
        if path is None:
            return {'authority': {'binding': authority['binding'], 'status': 'unsupported'}}
        def capture():
            files = {}
            for label, source in [('database', path), ('wal', path.with_name(path.name + '-wal'))]:
                try:
                    _, info = _stable(source, cap=MAX_AUTHORITY_FILE)
                    files[label] = {key: info[key] for key in ('bytes', 'sha256')}
                except FileNotFoundError:
                    if label == 'database':
                        raise
                    files[label] = None
            return files
        # Opening the live SQLite file, even with mode=ro, can create WAL/SHM
        # sidecars. Bind stable bytes without opening a database connection.
        files = capture()
        if capture() != files:
            raise StoreError('The native authority changed while reading merge inputs')
        selection_sha = fingerprint({'format': 'ontology-authority-selection/v1', 'store': authority['store'],
            'binding': authority['binding'], 'driver': 'sqlite', 'relativePath': path.relative_to(Path(root)).as_posix()})
        return {'authority': {'binding': authority['binding'], 'selectionSha256': selection_sha, 'files': files}}
    except (ValueError, OSError):
        return {'authority': {'binding': authority.get('binding'), 'status': 'unavailable'}}


def open_observation(token, *, actor, authority, secret):
    """Authenticate the original complete report digest, without recomputing a volatile prediction."""
    try:
        value = verify(token, secret)
        if (not isinstance(value, dict)
                or set(value) != {'version', 'kind', 'principal', 'authority', 'basis', 'ready'}
                or value['version'] != TOKEN_VERSION or value['kind'] != OBSERVATION_KIND
                or value['principal'] != actor or value['authority'] != authority or value['ready'] is not True):
            raise StoreError('The native merge observation does not match this caller')
        basis = value['basis']
        if (not isinstance(basis, dict) or basis.get('resultId') != result_id(basis) or not isinstance(basis.get('reportSha256'), str)
                or re.fullmatch(r'[a-f0-9]{64}', basis['reportSha256']) is None):
            raise StoreError('The native merge observation is inconsistent')
        return value
    except (ValueError, KeyError, TypeError) as error:
        raise StoreError('The native merge observation is unavailable or invalid') from error


def validate_current(token, current, *, actor, authority, secret):
    """Bind an apply request to fresh native readiness, inside the host's lock.

    The caller must still enforce the current apply grant and keep the merge's
    own policy, ref and input guards. A previous observation grants nothing.
    """
    original = open_observation(token, actor=actor, authority=authority, secret=secret)
    try:
        if not isinstance(current, dict) or current.get('status') != 'ready':
            raise StoreError('Native merge readiness must pass again before applying')
        fresh = open_observation(current['observationToken'], actor=actor, authority=authority, secret=secret)
        evidence = {k: v for k, v in current.items() if k not in ('basis', 'observationToken')}
        if fresh['basis'] != current['basis'] or fresh['basis']['reportSha256'] != fingerprint(evidence):
            raise StoreError('The native merge readiness report is inconsistent')
        # Preserve the original full evidence digest. A new standby migration
        # prediction may carry different output metadata; inputs must match.
        observation_fields = {'attemptId', 'resultId', 'reportSha256'}
        old_inputs = {k: v for k, v in original['basis'].items() if k not in observation_fields}
        new_inputs = {k: v for k, v in fresh['basis'].items() if k not in observation_fields}
        if old_inputs != new_inputs:
            raise StoreError('The native merge inputs changed; refresh readiness')
        return deepcopy(original['basis'])
    except StoreError:
        raise
    except (KeyError, TypeError, ValueError) as error:
        raise StoreError('The native merge readiness is unavailable or invalid') from error


def observe(root, proposal_id, policy, secret, *, actor, authority, migration_plan=None, recipe=None, managed=False):
    import ontology_proposal_host as host
    propose, top, prefix = host._repository(root)
    merger = host._script('ontology-merge.py', 'ontology_merge_observation_kernel')
    proposal = host._read_signed(root, proposal_id, secret)
    proposal_sha = fingerprint(proposal)
    target_ref = propose._git(top, 'rev-parse', '--symbolic-full-name', 'HEAD').strip()
    target = propose._git(top, 'rev-parse', '--verify', 'HEAD^{commit}').strip()
    declared_branch = proposal['branch']['ref']
    branch_ref = declared_branch if declared_branch.startswith('refs/heads/') else 'refs/heads/' + declared_branch

    def branch_tip():
        try:
            return propose._git(top, 'rev-parse', '--verify', branch_ref + '^{commit}').strip()
        except ValueError:
            return None

    branch = branch_tip()
    inputs = _inputs(root, merger)
    input_sha = fingerprint(inputs)
    basis = {'format': 'ontology-merge-basis/v1', 'attemptId': secrets.token_hex(16),
        'proposalId': proposal_id, 'proposalSha256': proposal_sha,
        'policySha256': policy.binding['sha256'], 'targetRef': target_ref, 'targetCommit': target,
        'branchRef': branch_ref, 'branchCommit': proposal['branch']['commit'],
        'migrationPlanSha256': fingerprint(migration_plan) if migration_plan is not None else None,
        'recipe': recipe, 'inputSha256': input_sha}
    identity = result_id(basis)

    def guard():
        if (host._policy(root).binding != policy.binding
                or fingerprint(host._read_signed(root, proposal_id, secret)) != proposal_sha
                or propose._git(top, 'rev-parse', '--symbolic-full-name', 'HEAD').strip() != target_ref
                or propose._git(top, 'rev-parse', '--verify', 'HEAD^{commit}').strip() != target
                or branch_tip() != branch or fingerprint(_inputs(root, merger)) != input_sha):
            raise StoreError('The native merge observation changed; refresh readiness')

    guard()
    registry = propose.read_registry(top, target, prefix)
    main_moved = (registry['sha256'] != proposal['base']['registrySha256']
                  or managed and target != proposal['base']['commit'])
    branch_moved = branch != proposal['branch']['commit']
    policy_current = True
    try:
        host._read(root, proposal_id, policy, secret)
    except StoreError:
        policy_current = False
    approved = False
    if policy_current:
        try:
            issue_receipt(proposal, policy, secret)
            approved = True
        except (ReviewRefused, TokenError):
            pass

    settings = json.loads((Path(root) / 'client.config.json').read_text())
    base = (settings.get('profile') or {}).get('base', 'core')
    layers = {task['layer'] for task in proposal['tasks']}
    paths = [f'{prefix}profiles/{layer}.json' for layer in layers | {base}] + [prefix + relative for relative in
        ('brain-schema.json', 'client.config.json', settings['authoring']['governance']['path'], 'app/brain.json', 'app/brain-meta.json')]
    local_sqlite = (settings.get('brain') or {}).get('store', 'json') in ('sqlite', 'both')
    if local_sqlite:
        paths.append(prefix + 'app/brain.db')
    clean = True
    try:
        merger._refuse_dirty(top, paths)
    except merger.MergeRefused:
        clean = False

    projection_available = True
    if local_sqlite:
        from ontology_merge_projection import Projection
        try:
            codec = merger._load('brain-sqlite.py', 'brain_sqlite_for_merge_readiness')
            Projection(root, codec, merger._authority_file(root, settings)).preflight()
        except (OSError, ValueError):
            projection_available = False

    checks, checks_status = None, 'not-run'
    if not main_moved and not branch_moved and policy_current:
        checked = deepcopy(proposal)
        if migration_plan is not None:
            checked['migrationPlan'] = deepcopy(migration_plan)
        try:
            checks = merger.checks.run_checks(top, checked, prefix=prefix, recipe=recipe)
            checks_status = checks['status']
        except (ValueError, OSError):
            checks_status = 'unavailable'
    guard()
    authority_status = 'not-adopted' if inputs['authority'] is None else 'unavailable'
    if inputs['authority'] is not None and 'files' in inputs['authority']:
        try:
            with AuthorityLease(merger._authority_file(root, settings), exclusive=True):
                authority_status = 'available'
        except AuthorityBusy:
            authority_status = 'busy'
        except (ValueError, OSError):
            pass
    reasons = []
    if main_moved:
        reasons.append('main-ontology-moved')
    if not policy_current:
        reasons.append('policy-changed')
    if branch_moved:
        reasons.append('proposal-branch-moved')
    if not approved:
        reasons.append('approval-required')
    if not clean:
        reasons.append('working-tree-dirty')
    if not projection_available:
        reasons.append('compiled-projection-unavailable')
    if inputs['authority'] is not None and inputs['authority'].get('status') in ('unsupported', 'unavailable'):
        reasons.append('authority-input-unavailable')
    if authority_status in ('busy', 'unavailable'):
        reasons.append('authority-' + authority_status)
    if checks_status != 'pass':
        reasons.append('checks-' + checks_status)
    status = 'rebase-required' if main_moved or not policy_current else 'blocked' if reasons else 'ready'
    report = {'format': 'ontology-merge-readiness/v1', 'proposalId': proposal_id, 'status': status, 'reasons': reasons,
        'gates': {'review': 'approved' if approved else 'pending', 'checks': checks_status,
            'refs': 'current' if not main_moved and not branch_moved and policy_current else 'stale',
            'workingTree': 'clean' if clean else 'dirty', 'authority': authority_status},
        'refs': {'target': {'ref': target_ref, 'commit': target},
            'branch': {'ref': branch_ref, 'recorded': proposal['branch']['commit'], 'current': branch}},
        'checks': checks, 'inputs': inputs}
    basis['resultId'] = identity
    basis['reportSha256'] = fingerprint(report)
    token = None
    if status == 'ready':
        if not isinstance(actor, str) or not actor.strip() or not isinstance(authority, str) or not authority.strip():
            raise StoreError('A native caller and authority are required for merge readiness')
        token = sign({'version': TOKEN_VERSION, 'kind': OBSERVATION_KIND, 'principal': actor,
            'authority': authority, 'basis': basis, 'ready': True}, secret)
        if len(token) > MAX_TOKEN:
            raise StoreError('The native merge observation exceeds its signed limit')
    return {**report, 'basis': basis, 'observationToken': token}
