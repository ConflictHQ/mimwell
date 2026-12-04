"""Prepare committed ontology sources and publish governed feature branches.

Preparation reads only selected composition blobs. Publication creates a new
ref with an isolated index; neither path checks out or executes branch code or
writes the working copy. The native host supplies fresh authenticated authority.
"""
from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
from datetime import timezone
import difflib
import hashlib
import json
import json_numbers as numeric_json
from pathlib import Path
import re
import subprocess
import tempfile

from context_host import decode
from knowledge_policy import timestamp
from ontology import Registry
from ontology_git import run as git_run
from ontology_source_proposal import MAX_FILE, MAX_TOTAL, SourceProposalError, _composer, kind_editing_options, prepare

SHA1 = re.compile(r'[a-f0-9]{40}')
LAYER = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}')
REF = re.compile(r'refs/heads/[A-Za-z0-9][A-Za-z0-9._/-]{0,199}')


class SourceBranchError(ValueError):
    pass


@dataclass(frozen=True)
class PreparedBranch:
    basis: dict
    report: dict
    candidate: bytes
    patch: bytes
    generated: dict[str, bytes]
    intent_wire: str | None = None


@dataclass(frozen=True)
class SourceBranch:
    basis: dict
    sources: dict[str, bytes]
    layers: tuple[str, ...]


def _git(root, *args, max_bytes=MAX_TOTAL, input_bytes=None, env_extra=None):
    try:
        result = git_run(root, *args, input=input_bytes, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                         env_extra=env_extra, timeout=5, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise SourceBranchError('Local ontology source Git operation is unavailable') from exc
    if result.returncode or len(result.stdout) > max_bytes:
        raise SourceBranchError('Local ontology source Git operation was refused')
    return result.stdout


def _branch_ref(ref):
    if not isinstance(ref, str):
        raise SourceBranchError('Select an existing ontology source branch')
    ref = ref if ref.startswith('refs/heads/') else 'refs/heads/' + ref
    if not REF.fullmatch(ref) or '..' in ref or '//' in ref:
        raise SourceBranchError('Invalid ontology source branch')
    return ref


def _file(root, commit, relative):
    entries = _git(root, 'ls-tree', '-z', commit, '--', ':(literal)' + relative, max_bytes=4096).split(b'\0')
    rows = [row for row in entries if row]
    if len(rows) != 1 or b'\t' not in rows[0]:
        raise SourceBranchError('The branch does not contain a selected ontology source')
    metadata, name = rows[0].split(b'\t', 1)
    parts = metadata.split()
    if (len(parts) != 3 or parts[0] not in (b'100644', b'100755') or parts[1] != b'blob'
            or name != relative.encode('utf-8') or not SHA1.fullmatch(parts[2].decode('ascii'))):
        raise SourceBranchError('Ontology sources must be regular Git blobs, not symbolic links')
    oid = parts[2].decode('ascii')
    size = _git(root, 'cat-file', '-s', oid, max_bytes=128).strip()
    if not size.isdigit() or not 0 < int(size) <= MAX_FILE:
        raise SourceBranchError('Ontology source blob exceeds its limit')
    raw = _git(root, 'cat-file', 'blob', oid, max_bytes=MAX_FILE)
    if len(raw) != int(size):
        raise SourceBranchError('Ontology source blob changed while reading')
    return raw, {'oid': oid, 'mode': parts[0].decode('ascii'),
                 'sha256': hashlib.sha256(raw).hexdigest()}


def _layers(raw):
    config = decode(raw)
    profile = config.get('profile') if isinstance(config, dict) else None
    if not isinstance(profile, dict):
        raise SourceBranchError('The selected branch has no composed ontology source')
    base, overlays = profile.get('base', 'core'), profile.get('overlays', [])
    if not isinstance(overlays, list) or not 1 <= len(overlays) <= 31:
        raise SourceBranchError('Select actual ontology composition layers first')
    names = [base, *overlays]
    if (any(not isinstance(name, str) or not LAYER.fullmatch(name) for name in names)
            or len(set(names)) != len(names)):
        raise SourceBranchError('Invalid ontology source composition')
    return names


def read_branch(root, ref):
    """Read only committed composition blobs; the native host gates any disclosure."""
    root = Path(root).absolute()
    if root.resolve(strict=True) != root or not root.is_dir():
        raise SourceBranchError('Ontology source root must be normalized and nonsymbolic')
    ref = _branch_ref(ref)
    _git(root, 'check-ref-format', ref)
    commit = _git(root, 'rev-parse', '--verify', '--end-of-options', ref + '^{commit}', max_bytes=128).strip().decode('ascii')
    if not SHA1.fullmatch(commit):
        raise SourceBranchError('Unsupported ontology source commit identity')
    prefix = _git(root, 'rev-parse', '--show-prefix', max_bytes=4096).removesuffix(b'\n').decode('utf-8')
    if prefix.startswith('/') or any(part in ('.', '..') for part in prefix.split('/')):
        raise SourceBranchError('Invalid ontology source repository prefix')
    # Read tree entries at the repository root using the captured well prefix.
    repository = _git(root, 'rev-parse', '--show-toplevel', max_bytes=4096).removesuffix(b'\n').decode('utf-8')
    git_root = Path(repository)
    config, config_pin = _file(git_root, commit, prefix + 'client.config.json')
    names = _layers(config)
    source = {'client.config.json': config}
    pins = {'client.config.json': config_pin}
    total = len(config)
    for name in names:
        relative = 'profiles/' + name + '.json'
        raw, pin = _file(git_root, commit, prefix + relative)
        total += len(raw)
        if total > MAX_TOTAL:
            raise SourceBranchError('Ontology source closure exceeds its limit')
        source[relative], pins[relative] = raw, pin
    return SourceBranch({'ref': ref, 'commit': commit, 'prefix': prefix, 'sourceBlobs': pins}, source, tuple(names))


def inspect_branch(branch):
    """Compose an already read-authorized source snapshot with the installed engine."""
    config = decode(branch.sources['client.config.json'])
    selected = config['profile']
    layers = {}
    for name in branch.layers:
        raw = branch.sources['profiles/' + name + '.json']
        decode(raw)
        layers[name] = numeric_json.loads(raw)
    composer = _composer()
    try:
        declaration = composer.compose(selected.get('base', 'core'), selected['overlays'],
                                       _load_layer=lambda name: deepcopy(layers[name]))
        registry = Registry(declaration)
    except ValueError as exc:
        raise SourceBranchError(str(exc)) from None
    return {'basis': deepcopy(branch.basis), 'ontologyBinding': registry.binding(),
            'ontologyWire': numeric_json.dumps(declaration, ensure_ascii=False, allow_nan=False, indent=2),
            'classes': deepcopy(declaration['classes']),
            'idConventions': list(declaration['contract']['idConventions']),
            'kindEditing': kind_editing_options(layers,
                {name: branch.sources['profiles/' + name + '.json'] for name in branch.layers},
                branch.layers, registry, composer.PATCHABLE),
            'layers': [{'id': name, 'path': 'profiles/' + name + '.json',
                        'revision': layers[name]['revision'],
                        'sourceSha256': branch.basis['sourceBlobs']['profiles/' + name + '.json']['sha256'],
                        'sourceWire': branch.sources['profiles/' + name + '.json'].decode('utf-8')}
                       for name in branch.layers]}


def prepare_branch(root, ref, layer, intent, next_revision):
    """Build from committed sources, preserving unrelated work and source bytes."""
    branch = read_branch(root, ref)
    if layer not in branch.layers:
        raise SourceBranchError('Source layer is not in the selected branch composition')
    source = branch.sources
    with tempfile.TemporaryDirectory(prefix='ontology-source-branch-') as temporary:
        snapshot = Path(temporary).resolve()
        snapshot.chmod(0o700)
        (snapshot / 'profiles').mkdir(mode=0o700)
        for relative, raw in source.items():
            path = snapshot / relative
            path.touch(mode=0o600)
            path.write_bytes(raw)
        try:
            report, candidate, patch = prepare(snapshot, layer, intent, next_revision)
        except SourceProposalError as exc:
            raise SourceBranchError(str(exc)) from None
    # Reuse the installed composer's own serializer. Merge checks compare its
    # exact canonical bytes, not just equivalent JSON. Never run branch code.
    composer = _composer()
    selected = decode(source['client.config.json'])['profile']
    documents = {name: numeric_json.loads(source['profiles/' + name + '.json']) for name in branch.layers}
    before = composer._dump(composer.compose(selected.get('base', 'core'), selected['overlays'],
        _load_layer=lambda name: deepcopy(documents[name]))).encode('utf-8')
    documents[layer] = numeric_json.loads(candidate)
    declaration = composer.compose(selected.get('base', 'core'), selected['overlays'],
        _load_layer=lambda name: deepcopy(documents[name]))
    if Registry(declaration).binding() != report['afterOntology']:
        raise SourceBranchError('Canonical generated ontology does not match the prepared source')
    compiled = composer._dump(declaration).encode('utf-8')
    if len(compiled) > MAX_TOTAL:
        raise SourceBranchError('Generated ontology exceeds its publication limit')
    generated, mode, derived_patch = _generated_schema(root, branch.basis, before, compiled)
    patch += derived_patch
    report['generatedFiles'] = [{'path': 'brain-schema.json', 'sha256': hashlib.sha256(compiled).hexdigest(), 'mode': mode}]
    report['patchSha256'] = hashlib.sha256(patch).hexdigest()
    return PreparedBranch(basis=deepcopy(branch.basis),
                          report=report, candidate=candidate, patch=patch, generated=generated,
                          intent_wire=intent if isinstance(intent, str) else None)


def _generated_schema(root, basis, before, after):
    """Admit only an absent or canonical generated blob, without reading its body.

    The source read grant covers the selected layers. Comparing the expected Git
    object ID avoids disclosing arbitrary contents from a noncanonical artifact.
    """
    repository = _git(root, 'rev-parse', '--show-toplevel', max_bytes=4096).removesuffix(b'\n').decode('utf-8')
    relative = basis['prefix'] + 'brain-schema.json'
    rows = [row for row in _git(Path(repository), 'ls-tree', '-z', basis['commit'], '--', relative,
                                max_bytes=4096).split(b'\0') if row]
    mode = '100644'
    if rows:
        def git_blob(raw):
            return hashlib.sha1(b'blob ' + str(len(raw)).encode('ascii') + b'\0' + raw).hexdigest().encode('ascii')

        # Older compilers rounded decimal fields in otherwise canonical output.
        # Match those exact generated bytes before updating an enrolled branch.
        legacy = (json.dumps(json.loads(before), indent=1, ensure_ascii=False) + '\n').encode('utf-8')
        accepted = {git_blob(before): before, git_blob(legacy): legacy}
        if len(rows) != 1 or b'\t' not in rows[0]:
            raise SourceBranchError('Generated ontology must be a regular canonical Git blob')
        metadata, name = rows[0].split(b'\t', 1)
        fields = metadata.split()
        if (len(fields) != 3 or fields[0] not in (b'100644', b'100755') or fields[1] != b'blob'
                or name != relative.encode('utf-8') or fields[2] not in accepted):
            raise SourceBranchError('Regenerate the source branch ontology with the canonical writer before preparing')
        mode = fields[0].decode('ascii')
        before = accepted[fields[2]]
    patch = ''.join(difflib.unified_diff(before.decode('utf-8').splitlines(True) if rows else [],
                    after.decode('utf-8').splitlines(True),
                    fromfile='a/brain-schema.json' if rows else '/dev/null', tofile='b/brain-schema.json')).encode('utf-8')
    return {'brain-schema.json': after}, mode, patch


def publication_identity(identity, now):
    """Validate an enrolled Git identity and a native policy clock for publication."""
    if not isinstance(identity, dict) or set(identity) != {'name', 'email'}:
        raise SourceBranchError('An enrolled Git author identity is required')
    name, email = identity['name'], identity['email']
    if (not isinstance(name, str) or not name.strip() or len(name) > 200
            or any(ord(char) < 32 or char in '<>\x7f' for char in name)
            or not isinstance(email, str) or len(email) > 254
            or not re.fullmatch(r'[^\s<>@]+@[^\s<>@]+', email)
            or any(ord(char) < 32 or ord(char) == 127 for char in email)):
        raise SourceBranchError('Invalid enrolled Git author identity')
    try:
        # Policy clocks include milliseconds and offsets; Git records whole
        # seconds. Validate through the native clock contract, then normalize.
        moment = timestamp(now).astimezone(timezone.utc)
    except ValueError as exc:
        raise SourceBranchError('Invalid native commit time') from exc
    return name, email, moment


def publish_branch(root, prepared, target_ref, *, identity, now, authorize, before_publish=None):
    """Create a feature ref using a freshly authorized, revalidated candidate.

    Internal host primitive only: identity and the authorization callback must
    come from the enrolled native host, never a request's actor/identity fields.
    The callback must recheck grants, source-layer policy and the owning session
    for the supplied exact context, including immediately before ref publication.
    No existing ref, checkout, ordinary index or live authority is changed.
    """
    if not isinstance(prepared, PreparedBranch) or not callable(authorize):
        raise SourceBranchError('An authenticated native source publication is required')
    # Freeze caller-owned mutable structures before invoking an external guard.
    basis, report = deepcopy(prepared.basis), deepcopy(prepared.report)
    candidate, patch = prepared.candidate, prepared.patch
    generated = {path: bytes(raw) for path, raw in prepared.generated.items()}
    target = _branch_ref(target_ref)
    if target == basis.get('ref'):
        raise SourceBranchError('Publish ontology changes to a new feature branch')
    name, email, moment = publication_identity(identity, now)
    commit_time = moment.strftime('%Y-%m-%dT%H:%M:%SZ')
    context = {'operation': 'ontology.source.publish', 'basis': basis, 'targetRef': target,
               'sourceLayer': report.get('sourceLayer'), 'sourcePath': report.get('sourcePath'),
               'candidateSha256': report.get('candidateSha256'),
               'generatedFiles': deepcopy(report.get('generatedFiles')),
               'intentSha256': report.get('intentSha256'), 'identity': {'name': name, 'email': email}}

    def guard():
        if authorize(deepcopy(context)) is not True:
            raise SourceBranchError('Native source publication authorization was refused')

    guard()
    fresh = prepare_branch(root, basis['ref'], report['sourceLayer'],
                           prepared.intent_wire if prepared.intent_wire is not None else report['originalIntent'], report['nextSourceRevision'])
    if (fresh.basis != basis or fresh.report != report
            or fresh.candidate != candidate or fresh.patch != patch or fresh.generated != generated):
        raise SourceBranchError('Ontology source publication basis changed; prepare again')
    root = Path(root).absolute()
    repository = _git(root, 'rev-parse', '--show-toplevel', max_bytes=4096).removesuffix(b'\n').decode('utf-8')
    git_root = Path(repository)
    _git(git_root, 'check-ref-format', target)
    relative = report['sourcePath']
    path = basis['prefix'] + relative
    mode = basis['sourceBlobs'][relative]['mode']
    blob = _git(git_root, 'hash-object', '-w', '--stdin', input_bytes=candidate, max_bytes=128).strip().decode('ascii')
    with tempfile.TemporaryDirectory(prefix='ontology-source-index-') as temporary:
        scratch = Path(temporary).resolve()
        scratch.chmod(0o700)
        # read-tree creates this private index; it never uses the caller's index.
        env = {'GIT_INDEX_FILE': str(scratch / 'index')}
        _git(git_root, 'read-tree', basis['commit'], env_extra=env)
        _git(git_root, 'update-index', '--add', '--cacheinfo', mode + ',' + blob + ',' + path, env_extra=env)
        for output in report['generatedFiles']:
            derived_blob = _git(git_root, 'hash-object', '-w', '--stdin', input_bytes=generated[output['path']],
                                max_bytes=128).strip().decode('ascii')
            _git(git_root, 'update-index', '--add', '--cacheinfo',
                 output['mode'] + ',' + derived_blob + ',' + basis['prefix'] + output['path'], env_extra=env)
        tree = _git(git_root, 'write-tree', env_extra=env, max_bytes=128).strip().decode('ascii')
    ident_env = {'GIT_AUTHOR_NAME': name, 'GIT_AUTHOR_EMAIL': email,
                 'GIT_COMMITTER_NAME': name, 'GIT_COMMITTER_EMAIL': email,
                 'GIT_AUTHOR_DATE': commit_time, 'GIT_COMMITTER_DATE': commit_time}
    message = ('Propose ontology source change\n\n'
               + 'Mimwell-Source-Basis: ' + basis['commit'] + '\n'
               + 'Mimwell-Candidate-Sha256: ' + report['candidateSha256'] + '\n'
               + 'Mimwell-Intent-Sha256: ' + report['intentSha256'] + '\n')
    commit = _git(git_root, 'commit-tree', tree, '-p', basis['commit'],
                  input_bytes=message.encode('utf-8'), env_extra=ident_env, max_bytes=128).strip().decode('ascii')
    if not SHA1.fullmatch(commit):
        raise SourceBranchError('Unsupported ontology source publication commit')
    receipt = {'format': 'ontology-source-branch-publication/v1', 'sourceRef': basis['ref'],
               'baseCommit': basis['commit'], 'branchRef': target, 'commit': commit,
               'sourcePath': relative, 'candidateSha256': report['candidateSha256'],
               'generatedFiles': deepcopy(report['generatedFiles']),
               'intentSha256': report['intentSha256'], 'beforeOntology': report['beforeOntology'],
               'afterOntology': report['afterOntology'], 'approval': None, 'adopted': False}
    if before_publish is not None:
        before_publish(deepcopy(receipt))
    guard()
    transaction = ('start\nverify ' + basis['ref'] + ' ' + basis['commit']
                   + '\ncreate ' + target + ' ' + commit + '\nprepare\ncommit\n').encode('ascii')
    _git(git_root, 'update-ref', '--stdin', input_bytes=transaction)
    return receipt


def authorize_sources(policy, basis, *, actor, now, selected=None, reason='Inspect committed ontology sources', evidence=()):
    """Gate every source read, plus proposal authority when a layer is selected."""
    from knowledge_policy import LAYER_KIND
    decisions = {}
    for relative, pin in basis['sourceBlobs'].items():
        if relative == 'client.config.json':
            continue
        resource = policy.resources.get(relative)
        if resource is None or resource['kind'] != LAYER_KIND or resource.get('sha256') != pin['sha256']:
            raise SourceBranchError('Ontology source is outside the pinned layer policy')
        request = {'id': pin['sha256'], 'resource': relative, 'record': relative,
                   'mutation': 'correct' if relative == selected else 'read',
                   'expectedRevision': pin['sha256'], 'reason': reason,
                   'evidence': list(evidence), 'sourceResource': None}
        trusted = {'actor': actor, 'operation': 'propose' if relative == selected else 'read',
                   'currentRevision': pin['sha256'], 'now': now}
        decision = policy.evaluate(request, trusted)
        if not decision['allowed']:
            raise SourceBranchError('Ontology source layer policy refused the operation')
        decisions[relative] = decision
    if selected is not None and selected not in decisions:
        raise SourceBranchError('Ontology source layer is not in the prepared composition')
    return {'policy': deepcopy(policy.binding), 'layers': decisions, 'approval': None, 'adopted': False}


def authorize_branch(policy, prepared, *, actor, now):
    """Evaluate installed policy, never candidate-declared grants or approvals."""
    if not isinstance(prepared, PreparedBranch):
        raise SourceBranchError('A prepared ontology source proposal is required')
    return authorize_sources(policy, prepared.basis, actor=actor, now=now, selected=prepared.report['sourcePath'],
                             reason=prepared.report['reason'], evidence=prepared.report['evidenceClaims'])
