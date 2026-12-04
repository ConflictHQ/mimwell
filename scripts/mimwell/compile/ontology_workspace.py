"""Native branch creation and authenticated creation metadata.

Internal primitives only. The host supplies the logical well identity, enrolled
principal and Git identity, signing key, clock and fresh authorization callback.
No request may supply those trusted values. This module never checks out a ref,
uses the ordinary index, executes branch code or writes a live data authority.
"""
from copy import deepcopy
from concurrent.futures import ThreadPoolExecutor
import hashlib
import hmac
import json
from pathlib import Path
import re
import tempfile
import uuid

from context_host import decode
from . import ontology_source_branch as source
from . import ontology_workspace_git as git_metadata

MAIN = 'refs/heads/main'
METADATA_PATH = '.mimwell/ontology-branch.json'
FORMAT = 'ontology-branch-metadata/v1'
MAX_METADATA = git_metadata.MAX_METADATA
SHA = re.compile(r'[a-f0-9]{40}')
FIELDS = {'format', 'wellId', 'branchId', 'branchRef', 'baseRef', 'baseCommit',
          'creationCommit', 'title', 'description', 'createdBy', 'createdAt', 'gitIdentity'}
DOMAIN = b'mimwell.ontology.branch-metadata/v1\0'


class WorkspaceError(ValueError):
    pass


def _require(value, message):
    if not value:
        raise WorkspaceError(message)


def _json(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, allow_nan=False,
                      separators=(',', ':')).encode('utf-8')


def _text(value, maximum, *, empty=False, multiline=False):
    if not isinstance(value, str) or len(value) > maximum or not empty and not value.strip():
        return False
    try:
        value.encode('utf-8')
    except UnicodeError:
        return False
    return not any(ord(c) < 32 and not (multiline and c in '\n\r\t') or ord(c) == 127 for c in value)


def _selection(well_id, prefix):
    try:
        identity = uuid.UUID(well_id.removeprefix('urn:uuid:'))
    except (AttributeError, ValueError) as error:
        raise WorkspaceError('A registered logical well identity is required') from error
    _require(well_id == 'urn:uuid:' + str(identity) and identity.int != 0,
             'A registered logical well identity is required')
    _require(isinstance(prefix, str) and prefix.startswith('refs/heads/') and prefix.endswith('/')
             and len(prefix) <= 180, 'A registered ontology branch prefix is required')
    source._branch_ref(prefix + 'probe')


def _key(secret):
    _require(isinstance(secret, str), 'An existing native branch signing key is required')
    try:
        key = secret.encode('utf-8')
    except UnicodeError as error:
        raise WorkspaceError('An existing native branch signing key is required') from error
    _require(32 <= len(key) <= 16384, 'An existing native branch signing key is required')
    return key


def _repository(root):
    root = Path(root).absolute()
    _require(root.resolve(strict=True) == root and root.is_dir(), 'Select a real normalized ontology root')
    repository = source._git(root, 'rev-parse', '--show-toplevel', max_bytes=4096).removesuffix(b'\n').decode('utf-8')
    prefix = source._git(root, 'rev-parse', '--show-prefix', max_bytes=4096).removesuffix(b'\n').decode('utf-8')
    _require(not prefix.startswith('/') and not any(p in ('.', '..') for p in prefix.split('/'))
             and not any(ord(c) < 32 for c in prefix), 'Invalid ontology repository prefix')
    return root, Path(repository), prefix


def _tip(repository, ref):
    value = source._git(repository, 'rev-parse', '--verify', '--end-of-options', ref + '^{commit}',
                        max_bytes=128).strip().decode('ascii')
    _require(SHA.fullmatch(value), 'Unsupported ontology branch commit identity')
    return value


def _guard(authorize, context):
    _require(callable(authorize) and authorize(deepcopy(context)) is True,
             'Current native branch authorization is required')


def _validate_metadata(document, well_id, ref):
    _require(isinstance(document, dict) and set(document) == FIELDS, 'Invalid branch metadata')
    _require(document['format'] == FORMAT and document['wellId'] == well_id and document['branchRef'] == ref
             and document['baseRef'] == MAIN
             and all(isinstance(document[key], str) and SHA.fullmatch(document[key])
                     for key in ('baseCommit', 'creationCommit')), 'Branch metadata does not match its selection')
    try:
        identity = uuid.UUID(document['branchId'])
    except (ValueError, AttributeError, TypeError) as error:
        raise WorkspaceError('Invalid branch creation identity') from error
    _require(identity.version == 4 and str(identity) == document['branchId'], 'Invalid branch creation identity')
    _require(_text(document['title'], 200) and _text(document['description'], 2000, empty=True, multiline=True)
             and _text(document['createdBy'], 256), 'Invalid branch creation fields')
    _, _, moment = source.publication_identity(document['gitIdentity'], document['createdAt'])
    _require(moment.isoformat(timespec='milliseconds').replace('+00:00', 'Z') == document['createdAt'],
             'Invalid branch creation time')


def create_branch(root, branch, *, expected_main, well_id, branch_prefix, title, description,
                  actor, identity, now, secret, authorize, before_publish=None, prepared=None):
    """Create a new main-based branch and preserve an authenticated creation event.

    A first empty commit anchors creation to the observed main commit. A second
    commit carries signed metadata naming that anchor, avoiding a self-referential
    commit hash. Both remain unreachable until one atomic ref transaction succeeds. An internal
    prepared change can stage canonical source output in that same transaction.
    The host must recheck its UID/session, grants, source policy and registration
    at every authorization callback, and bound the exact reply before publication.
    """
    _selection(well_id, branch_prefix)
    key = _key(secret)
    target = source._branch_ref(branch)
    _require(target != MAIN and target.startswith(branch_prefix), 'Create a branch under its registered feature prefix')
    _require(isinstance(expected_main, str) and SHA.fullmatch(expected_main), 'Observe main before creating a branch')
    _require(_text(title, 200) and _text(description, 2000, empty=True, multiline=True), 'Invalid branch title or description')
    _require(_text(actor, 256), 'An enrolled native branch principal is required')
    name, email, moment = source.publication_identity(deepcopy(identity), now)
    root, repository, prefix = _repository(root)
    info = root.stat()
    root_identity = info.st_dev, info.st_ino
    context = {'operation': 'ontology.branch.create', 'wellId': well_id, 'baseRef': MAIN,
               'baseCommit': expected_main, 'branchRef': target, 'title': title, 'description': description,
               'principal': actor, 'gitIdentity': {'name': name, 'email': email}}

    if prepared is not None:
        prepared = deepcopy(prepared)
        context['sourceChange'] = deepcopy(prepared.report) if isinstance(prepared, source.PreparedBranch) else None

    def guard():
        current = root.stat()
        _require(not root.is_symlink() and (current.st_dev, current.st_ino) == root_identity,
                 'Ontology branch root changed')
        _guard(authorize, context)
        _require(_tip(repository, MAIN) == expected_main, 'Main changed; observe it again')

    guard()
    if prepared is not None:
        from .ontology_workspace_save import verify_prepared
        verify_prepared(root, prepared, MAIN, expected_main)
    source._git(repository, 'check-ref-format', target)
    relative = prefix + METADATA_PATH
    _require(not source._git(repository, 'ls-tree', '-z', expected_main, '--', ':(literal)' + relative, max_bytes=4096),
             'The reserved branch metadata path already exists on main')
    ancestor = source._git(repository, 'ls-tree', '-z', expected_main, '--', ':(literal)' + prefix + '.mimwell', max_bytes=4096)
    _require(not ancestor or ancestor.startswith(b'040000 tree '), 'The reserved metadata directory is not a Git tree')
    branch_id = str(uuid.uuid4())
    commit_time = moment.strftime('%Y-%m-%dT%H:%M:%SZ')
    environment = {'GIT_AUTHOR_NAME': name, 'GIT_AUTHOR_EMAIL': email,
                   'GIT_COMMITTER_NAME': name, 'GIT_COMMITTER_EMAIL': email,
                   'GIT_AUTHOR_DATE': commit_time, 'GIT_COMMITTER_DATE': commit_time}
    tree = source._git(repository, 'rev-parse', '--verify', expected_main + '^{tree}', max_bytes=128).strip().decode('ascii')
    message = ('Create ontology branch\n\nMimwell-Branch-Id: ' + branch_id + '\n').encode('utf-8')
    creation = source._git(repository, 'commit-tree', tree, '-p', expected_main,
                           input_bytes=message, env_extra=environment, max_bytes=128).strip().decode('ascii')
    metadata = {'format': FORMAT, 'wellId': well_id, 'branchId': branch_id, 'branchRef': target,
                'baseRef': MAIN, 'baseCommit': expected_main, 'creationCommit': creation,
                'title': title, 'description': description, 'createdBy': actor,
                'createdAt': moment.isoformat(timespec='milliseconds').replace('+00:00', 'Z'),
                'gitIdentity': {'name': name, 'email': email}}
    signature = hmac.new(key, DOMAIN + _json(metadata), hashlib.sha256).hexdigest()
    raw = _json({**metadata, 'signature': signature}) + b'\n'
    _require(len(raw) <= MAX_METADATA, 'Branch metadata exceeds its limit')
    blob = source._git(repository, 'hash-object', '-w', '--stdin', input_bytes=raw, max_bytes=128).strip().decode('ascii')
    with tempfile.TemporaryDirectory(prefix='ontology-branch-index-') as temporary:
        scratch = Path(temporary).resolve()
        scratch.chmod(0o700)
        private = {'GIT_INDEX_FILE': str(scratch / 'index')}
        source._git(repository, 'read-tree', expected_main, env_extra=private)
        source._git(repository, 'update-index', '--add', '--cacheinfo', '100644,' + blob + ',' + relative, env_extra=private)
        if prepared is not None:
            from .ontology_workspace_save import stage_prepared
            stage_prepared(repository, prefix, private, prepared)
        tree = source._git(repository, 'write-tree', env_extra=private, max_bytes=128).strip().decode('ascii')
    commit = source._git(repository, 'commit-tree', tree, '-p', creation,
                         input_bytes=b'Record ontology branch creation\n', env_extra=environment,
                         max_bytes=128).strip().decode('ascii')
    result = {'format': 'ontology-workspace-created/v1', 'branch': target, 'commit': commit,
              'metadata': metadata, 'metadataSha256': hashlib.sha256(raw).hexdigest()}
    if before_publish is not None:
        before_publish(deepcopy(result))
    guard()
    transaction = ('start\nverify ' + MAIN + ' ' + expected_main + '\ncreate ' + target + ' ' + commit
                   + '\nprepare\ncommit\n').encode('ascii')
    source._git(repository, 'update-ref', '--stdin', input_bytes=transaction, env_extra=environment)
    return result


def _checked_metadata(repository, ref, commit, raw, well_id, key):
    if raw is None:
        return None
    document = decode(raw)
    _require(isinstance(document, dict) and set(document) == FIELDS | {'signature'}, 'Invalid branch metadata')
    signature = document.pop('signature')
    _require(isinstance(signature, str) and re.fullmatch('[a-f0-9]{64}', signature), 'Invalid branch metadata signature')
    _validate_metadata(document, well_id, ref)
    expected = hmac.new(key, DOMAIN + _json(document), hashlib.sha256).hexdigest()
    _require(hmac.compare_digest(expected, signature), 'Branch metadata could not be verified')
    git_metadata.verify_creation(repository, document['creationCommit'], document['baseCommit'], commit)
    return document


def _view(ref, commit, metadata):
    return {'format': 'ontology-workspace-inspection/v1', 'branch': ref, 'commit': commit,
            'state': 'main' if ref == MAIN else 'unmanaged' if metadata is None else 'managed', 'metadata': metadata}


def proposal_readiness(root, branch, main_commit):
    try:
        source._git(root, 'merge-base', '--is-ancestor', main_commit, branch['commit'], max_bytes=128)
    except source.SourceBranchError:
        return 'behind-main'
    changed = source._git(root, 'diff', '--name-only', '-z', main_commit, branch['commit'], '--', 'profiles/')
    return 'ready' if changed else 'unchanged'


def inspect_branch(root, branch, *, well_id, branch_prefix, secret, authorize):
    """Read verified creation metadata from a ref; never infer it from its tip."""
    _selection(well_id, branch_prefix)
    key = _key(secret)
    ref = source._branch_ref(branch)
    _require(ref == MAIN or ref.startswith(branch_prefix), 'Select a registered ontology branch')
    root, repository, prefix = _repository(root)
    context = {'operation': 'ontology.branch.inspect', 'wellId': well_id, 'branchRef': ref}
    _guard(authorize, context)
    commit = _tip(repository, ref)
    context['commit'] = commit
    raw = None if ref == MAIN else git_metadata.metadata_blobs(repository, prefix + METADATA_PATH, [commit])[commit]
    metadata = _checked_metadata(repository, ref, commit, raw, well_id, key)
    if raw is not None:
        context['metadataSha256'] = hashlib.sha256(raw).hexdigest()
    _guard(authorize, context)
    _require(_tip(repository, ref) == commit, 'Ontology branch changed; inspect it again')
    return _view(ref, commit, metadata)



def list_branches(root, *, well_id, branch_prefix, secret, authorize, limit=50, after=None, complete=None):
    """Page native branch metadata with a stable ref snapshot and no tip inference.

    Main is included on the first page. Other local refs outside the registered
    prefix are never listed. A changed selected ref or page boundary refuses the
    response; the host supplies fresh read authorization at each callback.
    A host can encode the page via complete before the final snapshot check.
    """
    _selection(well_id, branch_prefix)
    key = _key(secret)
    _require(type(limit) is int and 1 <= limit <= 200, 'Invalid branch page size')
    _require(after is None or isinstance(after, str) and after.startswith(branch_prefix)
             and source._branch_ref(after) == after, 'Invalid branch page cursor')
    root, repository, prefix = _repository(root)
    context = {'operation': 'ontology.branch.list', 'wellId': well_id, 'after': after, 'limit': limit}
    _guard(authorize, context)

    def snapshot():
        # Git sorts full refs bytewise. Retain one extra row to prove
        # continuation; bound the complete command output before parsing.
        raw = source._git(repository, 'for-each-ref', '--sort=refname',
                          '--format=%(refname) %(objectname) %(objecttype)', branch_prefix, max_bytes=1024 * 1024)
        rows = []
        for line in raw.decode('ascii').splitlines():
            ref, commit, kind = line.split(' ')
            _require(ref.startswith(branch_prefix) and SHA.fullmatch(commit) and kind == 'commit',
                     'Invalid ontology branch ref')
            if after is None or ref > after:
                rows.append((ref, commit))
                if len(rows) > limit:
                    break
        main = _tip(repository, MAIN)
        return main, rows

    before = snapshot()
    rows = before[1][:limit]
    blobs = git_metadata.metadata_blobs(repository, prefix + METADATA_PATH, [commit for _, commit in rows])
    views = []
    if after is None:
        inspection = {'operation': 'ontology.branch.inspect', 'wellId': well_id, 'branchRef': MAIN}
        _guard(authorize, inspection)
        inspection['commit'] = before[0]
        _guard(authorize, inspection)
        views.append(_view(MAIN, before[0], None))
    if rows:
        # Parallelize only immutable Git/HMAC proof work. All current-identity
        # callbacks and final disclosure checks remain on the caller's thread.
        with ThreadPoolExecutor(max_workers=min(4, len(rows))) as pool:
            futures = [pool.submit(_checked_metadata, repository, ref, commit, blobs[commit], well_id, key)
                       for ref, commit in rows]
            try:
                for (ref, commit), future in zip(rows, futures):
                    inspection = {'operation': 'ontology.branch.inspect', 'wellId': well_id, 'branchRef': ref}
                    _guard(authorize, inspection)
                    metadata = future.result()
                    inspection['commit'] = commit
                    if blobs[commit] is not None:
                        inspection['metadataSha256'] = hashlib.sha256(blobs[commit]).hexdigest()
                    _guard(authorize, inspection)
                    views.append(_view(ref, commit, metadata))
            except BaseException:
                for future in futures:
                    future.cancel()
                raise
    result = {'format': 'ontology-workspace-list/v1', 'branches': views,
              'nextCursor': rows[-1][0] if len(before[1]) > limit else None}
    response = complete(result) if complete is not None else result
    _guard(authorize, context)
    _require(snapshot() == before, 'Ontology branches changed; refresh the branch list')
    return response


def inspect_sources(root, branch, *, well_id, branch_prefix, secret, authorize,
                    policy, actor, now, editable_layers):
    """Compose committed branch sources under adopted main's read authority.

    A proposed layer is expected to differ from main's pinned bytes. The adopted
    policy authorizes disclosure using main's exact resource pins; candidate
    config/policy never supplies permissions. Only registered mutable overlays
    may differ. This is a source view, not a branch-scoped record query.
    """
    view = inspect_branch(root, branch, well_id=well_id, branch_prefix=branch_prefix,
                          secret=secret, authorize=authorize)
    main = source.read_branch(root, MAIN)
    authorization = source.authorize_sources(policy, main.basis, actor=actor, now=now)
    _require(isinstance(editable_layers, (list, tuple))
             and all(isinstance(name, str) and name in main.layers[1:] for name in editable_layers)
             and len(set(editable_layers)) == len(editable_layers),
             'Select registered mutable ontology overlays')
    selected = source.read_branch(root, view['branch'])
    _require(selected.basis['commit'] == view['commit'], 'Ontology branch changed; inspect it again')
    _require(selected.layers == main.layers, 'A branch cannot select another ontology composition')
    _require(decode(selected.sources['client.config.json'])['profile']
             == decode(main.sources['client.config.json'])['profile'],
             'A branch cannot select another ontology composition')
    for name in main.layers:
        relative = 'profiles/' + name + '.json'
        if name not in editable_layers:
            _require(selected.sources[relative] == main.sources[relative], 'A protected source layer changed on the branch')
    result = source.inspect_branch(selected)
    context = {'operation': 'ontology.branch.view', 'wellId': well_id, 'branchRef': view['branch'],
               'mainBasis': deepcopy(main.basis), 'branchBasis': deepcopy(selected.basis),
               'policy': deepcopy(authorization['policy'])}
    _guard(authorize, context)
    source.authorize_sources(policy, main.basis, actor=actor, now=now)
    _require(_tip(root, MAIN) == main.basis['commit'] and _tip(root, view['branch']) == view['commit'],
             'Ontology branch sources changed; inspect them again')
    return {'format': 'ontology-workspace-source-view/v1', 'branch': view,
            'mainBasis': deepcopy(main.basis), 'sources': result, 'authorization': authorization}
