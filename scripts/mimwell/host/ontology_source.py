"""Native source drafts and feature-branch publication, with no live adoption.

The host selects source refs, editable layers and enrolled Git identities.
Requests carry typed intent or a private signed draft ID, never authority setup.
"""
from contextlib import contextmanager
from copy import deepcopy
import hashlib
import os
from pathlib import Path
import re
import secrets
import stat

from context_bundle import encode
from context_host import decode
from knowledge_policy import fingerprint, load_policy, local_path, timestamp
from knowledge_store import StoreError, encoded
from mimwell.compile.ontology_source_branch import (
    LAYER, SourceBranchError, _branch_ref, _git, authorize_branch, authorize_sources,
    inspect_branch, prepare_branch, publish_branch, read_branch,
)
from ontology_source_proposal import VALIDATION_PATHS, _identity, _stable
from ontology_proposal_review import MAX_TOKEN, TokenError, sign, verify

HOST_FORMAT = 'knowledge-operations-host/v16'
REQUEST_FORMAT = 'knowledge-operation-request/v18'
RESPONSE_FORMAT = 'knowledge-operation/v18'
DRAFT_FORMAT = 'ontology-source-draft/v1'
ARGUMENTS = {'ontology.source.inspect': ('base',), 'ontology.source.prepare': ('base', 'layer', 'intentWire', 'nextRevision'),
             'ontology.source.publish': ('draft', 'expectedDraftSha256', 'branch')}
SHA = re.compile(r'[0-9a-f]{64}')
DRAFT = re.compile(r'[0-9a-f]{32}')
ENGINE = Path(__file__).resolve().parents[3]
IMPLEMENTATION = ('scripts/mimwell/host/ontology_source.py', 'scripts/mimwell/host/__init__.py',
                  'scripts/ontology_git.py',
                  'scripts/mimwell/compile/ontology_source_branch.py', 'scripts/mimwell/compile/__init__.py',
                  'scripts/knowledge_operations.py', 'scripts/ontology_source_proposal.py',
                  'scripts/ontology_proposal_review.py', 'scripts/knowledge_policy.py',
                  'scripts/context_host.py', 'scripts/context_bundle.py',
                  'schemas/knowledge-operations-host-v16.schema.json',
                  'schemas/knowledge-operation-request-v18.schema.json', 'schemas/knowledge-operation-v18.schema.json')


def _require(ok, message):
    if not ok:
        raise StoreError(message)


def validate_registration(bindings, authorities):
    _require(isinstance(bindings, dict) and len(bindings) <= 64, 'Invalid ontology source registration')
    for authority, value in bindings.items():
        _require(authority in authorities and isinstance(value, dict) and set(value) == {
            'sourceRefs', 'branchPrefix', 'layers', 'gitIdentities'}, 'Invalid ontology source selection')
        refs, prefix, layers, identities = (value[key] for key in ('sourceRefs', 'branchPrefix', 'layers', 'gitIdentities'))
        _require(isinstance(refs, list) and 1 <= len(refs) <= 32 and len(set(refs)) == len(refs),
                 'Invalid ontology source refs')
        for ref in refs:
            _require(_branch_ref(ref) == ref, 'Source refs must be fully qualified')
        _require(isinstance(prefix, str) and prefix.startswith('refs/heads/') and prefix.endswith('/')
                 and _branch_ref(prefix + 'draft') == prefix + 'draft' and len(prefix) <= 160
                 and not any(ref.startswith(prefix) for ref in refs), 'Invalid ontology feature branch prefix')
        _require(isinstance(layers, list) and 0 <= len(layers) <= 32 and len(set(layers)) == len(layers)
                 and all(isinstance(layer, str) and LAYER.fullmatch(layer) for layer in layers),
                 'Invalid editable ontology layers')
        _require(isinstance(identities, dict) and 0 <= len(identities) <= 128, 'Invalid enrolled Git identity map')
        for actor, identity in identities.items():
            _require(actor in authorities[authority]['grants'] and isinstance(identity, dict)
                     and set(identity) == {'name', 'email'}, 'Git identity requires an explicitly granted principal')
            name, email = identity['name'], identity['email']
            _require(isinstance(name, str) and name.strip() and len(name) <= 200
                     and not any(ord(c) < 32 or c in '<>\x7f' for c in name)
                     and isinstance(email, str) and len(email) <= 254 and re.fullmatch(r'[^\s<>@]+@[^\s<>@]+', email)
                     and not any(ord(c) < 32 or ord(c) == 127 for c in email), 'Invalid enrolled Git identity')


def validate_arguments(operation, args):
    _require(operation in ARGUMENTS and isinstance(args, dict) and set(args) == set(ARGUMENTS[operation]),
             'Invalid ontology source arguments')
    if operation == 'ontology.source.inspect':
        if args['base'] is not None:
            _branch_ref(args['base'])
        return
    if operation == 'ontology.source.prepare':
        _branch_ref(args['base'])
        _require(isinstance(args['layer'], str) and LAYER.fullmatch(args['layer'])
                 and isinstance(args['intentWire'], str) and 1 <= len(args['intentWire'].encode('utf-8')) <= 128 * 1024
                 and isinstance(args['nextRevision'], str) and len(args['nextRevision']) <= 64,
                 'Invalid ontology source intent')
        _require(isinstance(decode(args['intentWire'].encode('utf-8')), dict), 'A typed source intent is required')
    else:
        _require(isinstance(args['draft'], str) and DRAFT.fullmatch(args['draft'])
                 and isinstance(args['expectedDraftSha256'], str) and SHA.fullmatch(args['expectedDraftSha256']),
                 'Invalid ontology source draft')
        _branch_ref(args['branch'])


def _implementation():
    return {relative: _stable(ENGINE / relative, trusted=True)[1]
            for relative in sorted(set(IMPLEMENTATION) | set(VALIDATION_PATHS))}


def _policy(root):
    # Stable nofollow reads validate each pin before canonical Policy construction.
    raw, _ = _stable(root / 'client.config.json')
    governance = decode(raw).get('authoring', {}).get('governance')
    _require(isinstance(governance, dict), 'An existing pinned governance policy is required')
    relative = local_path(governance['path'])
    policy_raw, _ = _stable(root / relative)
    ontology_raw, _ = _stable(root / 'brain-schema.json')
    _require(hashlib.sha256(policy_raw).hexdigest() == governance['sha256']
             and hashlib.sha256(ontology_raw).hexdigest() == governance['ontologySha256'], 'Governance pins changed')
    for scope in decode(policy_raw)['scopes']:
        practice = scope['practice']
        practice_raw, _ = _stable(root / local_path(practice['path']))
        _require(hashlib.sha256(practice_raw).hexdigest() == practice['sha256'], 'Practice pin changed')
    policy = load_policy(root, governance)
    # Bind construction to the exact documents read above, rather than a second source selection.
    _require(policy.document == decode(policy_raw) and policy.binding['ontologySha256'] ==
             fingerprint(decode(ontology_raw)), 'Governance changed while loading')
    return policy


@contextmanager
def _directory(root, expected_root, *, create=True):
    root = Path(root).absolute()
    _require(root.resolve(strict=True) == root and root.is_dir(), 'Source root must be real and normalized')
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        opened = os.fstat(fd)
        _require((opened.st_dev, opened.st_ino) == expected_root, 'Source root changed before draft storage')
        for name in ('_internal', 'ontology-source-drafts'):
            if create:
                try:
                    os.mkdir(name, mode=0o700, dir_fd=fd)
                except FileExistsError:
                    pass
            child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            info = os.fstat(child)
            if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
                os.close(child)
                raise StoreError('Source drafts require private operator-owned directories')
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def _write_draft(root, draft_id, token, expected_root):
    raw = token.encode('ascii')
    _require(len(raw) <= MAX_TOKEN, 'Source draft exceeds its private storage limit')
    with _directory(root, expected_root) as directory:
        fd = os.open(draft_id + '.token', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.fsync(directory)


def _read_draft(root, draft_id, expected_root):
    # Read relative to the verified private directory descriptor. Neither a
    # replaced name nor a symlink can redirect this operation to another tree.
    with _directory(root, expected_root, create=False) as directory:
        name = draft_id + '.token'
        before = os.stat(name, dir_fd=directory, follow_symlinks=False)
        _require(stat.S_ISREG(before.st_mode) and stat.S_IMODE(before.st_mode) == 0o600
                 and before.st_uid == os.geteuid() and before.st_nlink == 1
                 and 0 < before.st_size <= MAX_TOKEN, 'Source draft requires private permissions and a regular single-link file')
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        try:
            _require(_identity(os.fstat(fd)) == _identity(before), 'Source draft changed before open')
            chunks, remaining = [], before.st_size + 1
            while remaining:
                chunk = os.read(fd, min(remaining, 65536))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            raw = b''.join(chunks)
            _require(len(raw) == before.st_size and _identity(os.fstat(fd)) == _identity(before)
                     and _identity(os.stat(name, dir_fd=directory, follow_symlinks=False)) == _identity(before),
                     'Source draft changed during read')
        finally:
            os.close(fd)
    return raw.decode('ascii')


def run_source_operation(root, host_config, host, selected, request, *, actor, clock, authorize,
                         max_response_bytes, load_host):
    from knowledge_operations import MAX_RESPONSE_BYTES
    _require(type(max_response_bytes) is int and 1 <= max_response_bytes <= MAX_RESPONSE_BYTES,
             'Invalid operations response bound')
    root = Path(root).absolute()
    operation, args, authority = request['operation'], request['arguments'], request['authority']
    binding = host.get('ontologySources', {}).get(authority)
    _require(binding is not None, 'No registered ontology source selection')
    _require(host['format'] in (HOST_FORMAT, 'knowledge-operations-host/v17'), 'Invalid ontology source host')
    _require(host['format'] == HOST_FORMAT or operation == 'ontology.source.inspect',
             'Workspace source writers require the current workspace contract')
    if operation != 'ontology.source.inspect':
        _require(actor in binding['gitIdentities'], 'No enrolled ontology source identity')
    _require(operation in selected['grants'].get(actor, []), 'Ontology source operation unavailable')
    _require(host['principalsByUid'].get(str(os.geteuid())) == actor, 'Source principal is not enrolled for the native UID')
    evaluated_at = clock()
    initial = timestamp(evaluated_at)
    root_info = root.stat()
    workspace_main = None
    if host['format'] == 'knowledge-operations-host/v17':
        from mimwell.host import ontology_workspace as workspace_host
        workspace_main = read_branch(root, 'refs/heads/main')

    def policy_loader():
        return workspace_host._main_policy(root, workspace_main) if workspace_main is not None else _policy(root)

    def implementation_loader():
        return workspace_host._implementation() if workspace_main is not None else _implementation()

    policy = policy_loader()
    implementation = implementation_loader()
    secret = os.environ.get('KNOWLEDGE_POLICY_SECRET')
    if operation != 'ontology.source.inspect':
        _require(isinstance(secret, str) and len(secret) >= 32, 'An existing native signing key is required')
    root_binding = {'path': str(root), 'device': root_info.st_dev, 'inode': root_info.st_ino}
    prepared = None
    sources = None
    response_bytes = None
    last_at = initial

    def observed_time():
        nonlocal last_at
        value = clock()
        current = timestamp(value)
        _require(current >= last_at, 'Operation clock moved backwards')
        last_at = current
        return value

    def guard(context=None):
        current = root.stat()
        _require((current.st_dev, current.st_ino) == (root_info.st_dev, root_info.st_ino)
                 and not root.is_symlink(), 'Source root changed')
        _require(authorize is not None and authorize() == actor, 'Authenticated source identity changed')
        _require(load_host(root, host_config) == host, 'Ontology source host selection changed')
        _require(os.environ.get('KNOWLEDGE_POLICY_SECRET') == secret, 'Source signing key changed')
        at = observed_time()
        if workspace_main is not None:
            actual = _git(root, 'rev-parse', '--verify', '--end-of-options',
                          workspace_main.basis['ref'] + '^{commit}', max_bytes=128).strip().decode('ascii')
            _require(actual == workspace_main.basis['commit'], 'Main changed; inspect it again')
        current_policy = policy_loader()
        _require(current_policy.binding == policy.binding, 'Ontology source policy changed')
        _require(implementation_loader() == implementation, 'Ontology source implementation changed')
        if sources is not None:
            authorize_sources(current_policy, sources.basis, actor=actor, now=at)
            actual = _git(root, 'rev-parse', '--verify', '--end-of-options', sources.basis['ref'] + '^{commit}', max_bytes=128).strip().decode('ascii')
            _require(actual == sources.basis['commit'], 'Source branch moved; inspect again')
        if prepared is not None:
            authorize_branch(current_policy, prepared, actor=actor, now=at)
        return True

    def response(native):
        final_at = observed_time()
        raw = encode({'format': RESPONSE_FORMAT, 'authority': authority, 'operation': operation,
                      'contract': policy.binding['sha256'], 'requestWire': encoded(request),
                      'requestSha256': fingerprint(request),
                      'authorization': {'principal': actor, 'evaluatedAt': evaluated_at, 'revalidatedAt': final_at},
                      'state': 'completed', 'native': native, 'nativeWire': encoded(native),
                      'nativeSha256': fingerprint(native)})
        _require(len(raw) <= max_response_bytes, 'Operation response exceeds its limit')
        return raw

    def preflight(native):
        nonlocal response_bytes
        response_bytes = response(native)

    try:
        guard()
        if operation == 'ontology.source.inspect':
            base = _branch_ref(args['base'] if args['base'] is not None else binding['sourceRefs'][0])
            _require(base in binding['sourceRefs'], 'Source selection is not registered')
            sources = read_branch(root, base)
            guard()
            native = {'format': 'ontology-source-inspection/v1', **inspect_branch(sources),
                      'sourceRefs': list(binding['sourceRefs']), 'branchPrefix': binding['branchPrefix'],
                      'gitIdentity': deepcopy(binding['gitIdentities'].get(actor))}
            at = observed_time()
            available = set()
            for layer in native['layers']:
                allowed = False
                # A permission probe is not stored as proposal evidence or approval.
                if (host['format'] == HOST_FORMAT and isinstance(secret, str) and len(secret) >= 32
                        and layer['id'] in binding['layers'] and actor in binding['gitIdentities']):
                    try:
                        authorize_sources(policy, sources.basis, actor=actor, now=at, selected=layer['path'],
                                          reason='Inspect source proposal capability', evidence=['native:capability-observation'])
                        allowed = True
                    except SourceBranchError:
                        pass
                layer['canPrepare'] = (allowed and host['format'] == HOST_FORMAT
                                       and 'ontology.source.prepare' in selected['grants'].get(actor, []))
                # Workspace hosts require their newer source-writing contract.
                layer['canPublish'] = (allowed and host['format'] == HOST_FORMAT
                                       and 'ontology.source.publish' in selected['grants'].get(actor, []))
                for verb, key in (('ontology.source.prepare', 'canPrepare'), ('ontology.source.publish', 'canPublish')):
                    if layer[key]:
                        available.add(verb)
            native['operations'] = ['ontology.source.inspect', *sorted(available)]
            preflight(native)
            guard()
            return response_bytes
        if operation == 'ontology.source.prepare':
            base = _branch_ref(args['base'])
            _require(base in binding['sourceRefs'] and args['layer'] in binding['layers'], 'Source selection is not registered')
            prepared = prepare_branch(root, base, args['layer'], args['intentWire'], args['nextRevision'])
            guard()
            payload = {'format': DRAFT_FORMAT, 'authority': authority, 'proposer': actor,
                       'hostSha256': fingerprint(host), 'policy': policy.binding, 'implementation': implementation, 'root': root_binding,
                       'basis': prepared.basis, 'report': prepared.report, 'intentWire': args['intentWire']}
            token = sign(payload, secret)
            draft_id = secrets.token_hex(16)
            digest = hashlib.sha256(token.encode('ascii')).hexdigest()
            native = {'format': 'ontology-source-draft-view/v1', 'draft': draft_id, 'draftSha256': digest,
                      'basis': prepared.basis, 'report': prepared.report,
                      'candidateWire': prepared.candidate.decode('utf-8'), 'patchWire': prepared.patch.decode('utf-8')}
            preflight(native)
            guard()
            _write_draft(root, draft_id, token, (root_info.st_dev, root_info.st_ino))
            return response_bytes
        token = _read_draft(root, args['draft'], (root_info.st_dev, root_info.st_ino))
        _require(hashlib.sha256(token.encode('ascii')).hexdigest() == args['expectedDraftSha256'], 'Source draft changed')
        payload = verify(token, secret)
        _require(isinstance(payload, dict) and payload.get('format') == DRAFT_FORMAT
                 and payload.get('authority') == authority and payload.get('proposer') == actor
                 and payload.get('hostSha256') == fingerprint(host) and payload.get('policy') == policy.binding
                 and payload.get('implementation') == implementation and payload.get('root') == root_binding,
                 'Source draft authority, proposer or registration changed')
        report, basis = payload['report'], payload['basis']
        _require(basis['ref'] in binding['sourceRefs'] and report['sourceLayer'] in binding['layers'],
                 'Source draft selection is not registered')
        target = _branch_ref(args['branch'])
        _require(target.startswith(binding['branchPrefix']), 'Select the registered feature branch prefix')
        prepared = prepare_branch(root, basis['ref'], report['sourceLayer'],
                                  payload['intentWire'], report['nextSourceRevision'])
        _require(prepared.basis == basis and prepared.report == report, 'Source draft basis changed; prepare again')
        guard()
        publish_branch(root, prepared, target, identity=deepcopy(binding['gitIdentities'][actor]),
                       now=observed_time(), authorize=guard, before_publish=preflight)
        return response_bytes
    except (SourceBranchError, TokenError) as exc:
        raise StoreError(str(exc)) from None
