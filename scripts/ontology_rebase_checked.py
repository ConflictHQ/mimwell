"""Commit/report-bound rebase operations (request/response v19), using the native rebase kernel."""
from copy import deepcopy
import json
import re

from knowledge_policy import fingerprint
from knowledge_store import StoreError

REQUEST = 'knowledge-operation-request/v19'
SUPPORTS_MANAGED_WORKSPACES = True
STATUS = 'ontology.rebase.status'
APPLY = 'ontology.rebase.apply'
ARGUMENTS = {STATUS: {'proposal'}, APPLY: {'proposal', 'expectedProposalSha256', 'expectedReportSha256',
    'expectedPolicySha256', 'expectedTargetCommit', 'expectedBranchCommit', 'resolutions'}}


def validate_arguments(operation, arguments):
    from ontology_proposal_host import MAX_DOCUMENT, _document
    if operation not in ARGUMENTS or not isinstance(arguments, dict):
        raise StoreError('Invalid checked ontology rebase request')
    fields = set(arguments)
    exact_fields = ARGUMENTS[APPLY] - {'resolutions'} | {'resolutionsWire'}
    if ((fields != ARGUMENTS[operation] and (operation != APPLY or fields != exact_fields))
            or not isinstance(arguments['proposal'], str) or not re.fullmatch(r'[a-f0-9]{16}', arguments['proposal'])):
        raise StoreError('Invalid checked ontology rebase request')
    if operation == APPLY:
        for field in ('expectedProposalSha256', 'expectedReportSha256', 'expectedPolicySha256', 'expectedTargetCommit', 'expectedBranchCommit'):
            pattern = r'[a-f0-9]{64}' if field.endswith('Sha256') else r'(?:[a-f0-9]{40}|[a-f0-9]{64})'
            if not isinstance(arguments[field], str) or not re.fullmatch(pattern, arguments[field]):
                raise StoreError('Invalid checked ontology rebase binding')
        if 'resolutionsWire' in arguments:
            wire = arguments['resolutionsWire']
            if not isinstance(wire, str) or not 1 <= len(wire.encode('utf-8')) <= MAX_DOCUMENT:
                raise StoreError('Invalid checked ontology rebase resolution text')
        elif not _document(arguments['resolutions']):
            raise StoreError('Invalid checked ontology rebase resolutions')


def run_checked(root, operation, arguments, *, actor, policy, secret, commit, complete, workspace=None):
    import ontology_proposal_host as host
    propose, top, prefix = host._repository(root)
    rebase = host._script('ontology-rebase.py', 'ontology_rebase_checked_kernel')
    try:
        proposal = host._read_signed(root, arguments['proposal'], secret)
        proposal_sha = fingerprint(proposal)
        branch_ref = 'refs/heads/' + proposal['branch']['ref'].removeprefix('refs/heads/')
        branch = proposal['branch']['commit']
        identity_env = None
        if workspace is not None:
            from context_host import decode
            from mimwell.compile import ontology_source_branch as source, ontology_workspace
            well_id, binding, clock, authorize = workspace
            target_ref = ontology_workspace.MAIN
            snapshot = source.read_branch(root, target_ref)
            target = snapshot.basis['commit']
            if proposal['base']['ref'] not in ('main', target_ref):
                raise StoreError('A managed rebase requires a Main-based proposal')

            def inspect_workspace():
                def access(_):
                    authorize()
                    return True
                return ontology_workspace.inspect_branch(root, branch_ref, well_id=well_id,
                    branch_prefix=binding['branchPrefix'], secret=secret, authorize=access)

            inspected = inspect_workspace()
            if inspected['state'] != 'managed' or inspected['commit'] != branch:
                raise StoreError('Select the current sealed revision of a managed workspace')
            if operation == APPLY:
                if proposal['base']['commit'] == target:
                    raise StoreError('The workspace is already based on current Main')
                settings = decode(snapshot.sources['client.config.json'])
                mode = ((settings.get('authoring') or {}).get('ontology') or {}).get('commit', 'operator')
                if mode not in ('operator', 'auto'):
                    raise StoreError('Select an operator or automatic ontology commit mode')
                if mode == 'auto':
                    name, email, moment = source.publication_identity(binding['gitIdentities'].get(actor), clock())
                    commit_time = moment.strftime('%Y-%m-%dT%H:%M:%SZ')
                    identity_env = {'GIT_AUTHOR_NAME': name, 'GIT_AUTHOR_EMAIL': email,
                        'GIT_COMMITTER_NAME': name, 'GIT_COMMITTER_EMAIL': email,
                        'GIT_AUTHOR_DATE': commit_time, 'GIT_COMMITTER_DATE': commit_time}
        else:
            target_ref = propose._git(top, 'rev-parse', '--symbolic-full-name', 'HEAD').strip()
            target = propose._git(top, 'rev-parse', '--verify', 'HEAD^{commit}').strip()

        def guard(native=None, *, finalized=False):
            if host._policy(root).binding != policy.binding:
                raise StoreError('Ontology rebase policy changed; inspect the rebase again')
            live = host._read_signed(root, arguments['proposal'], secret)
            allowed = {proposal_sha}
            resealed = native.get('resealed') if native is not None else None
            if resealed is not None and resealed['proposal'] == arguments['proposal']:
                allowed = {resealed['proposalSha256']} if finalized else allowed | {resealed['proposalSha256']}
            if fingerprint(live) not in allowed:
                raise StoreError('Ontology proposal changed; inspect the rebase again')
            if finalized and resealed is not None:
                stored = host._read_signed(root, resealed['proposal'], secret)
                if fingerprint(stored) != resealed['proposalSha256']:
                    raise StoreError('The rebased proposal token changed before completion')
            if ((workspace is None and (
                    propose._git(top, 'rev-parse', '--symbolic-full-name', 'HEAD').strip() != target_ref
                    or propose._git(top, 'rev-parse', '--verify', 'HEAD^{commit}').strip() != target))
                    or propose._git(top, 'rev-parse', '--verify', target_ref + '^{commit}').strip() != target):
                raise StoreError('Ontology rebase target moved; inspect the rebase again')
            expected = native['commit']['commit'] if native is not None and 'commit' in native else branch
            if propose._git(top, 'rev-parse', '--verify', branch_ref + '^{commit}').strip() != expected:
                raise StoreError('Ontology rebase branch moved; prepare a fresh proposal')

        guard()
        observed = rebase.rebase(top, proposal['base']['commit'], target, branch, prefix=prefix, exact_numbers=workspace is not None)
        observed['main']['ref'] = target_ref
        observed = {key: value for key, value in observed.items() if key != 'layers'}
        if workspace is not None:
            observed['conflicts'] = [{**row, **{
                side + 'Wire': rebase.propose.source_json_wire(row[side], indent=2, sort_keys=True)
                for side in ('base', 'main', 'branch')}} for row in observed['conflicts']]
        basis = {'format': 'ontology-rebase-basis/v1', 'proposalSha256': proposal_sha,
                 'reportSha256': fingerprint(observed), 'policySha256': policy.binding['sha256'], 'targetRef': target_ref, 'targetCommit': target,
                 'branchRef': branch_ref, 'branchCommit': branch}
        if operation == STATUS:
            guard()
            response = complete({**observed, 'basis': basis})
            guard()
            return response
        expected = {'expectedProposalSha256': proposal_sha, 'expectedReportSha256': basis['reportSha256'],
                    'expectedPolicySha256': policy.binding['sha256'], 'expectedTargetCommit': target, 'expectedBranchCommit': branch}
        if any(arguments[key] != value for key, value in expected.items()):
            raise StoreError('Ontology rebase observation changed; inspect the rebase again')
        resolution_wire = arguments.get('resolutionsWire')
        resolution_document = arguments.get('resolutions')
        if resolution_wire is not None:
            if workspace is None:
                raise StoreError('Exact resolution text requires a managed ontology workspace')
            raw = resolution_wire.encode('utf-8')
            decode(raw)  # Reject duplicate keys, nonfinite values and invalid JSON first.
            resolution_document = json.loads(raw, parse_float=rebase.propose.SourceDecimal)
        resolutions = rebase.parse_resolutions(resolution_document) if resolution_document is not None else None
        report = rebase.rebase(top, proposal['base']['commit'], target, branch, prefix=prefix, resolutions=resolutions,
                               exact_numbers=workspace is not None)
        if report['status'] == 'conflicts':
            raise StoreError('Ontology rebase has unresolved conflicts: ' + ', '.join(row['id'] for row in report['conflicts']))
        report['main']['ref'] = target_ref
        report['basis'] = deepcopy(basis)
        if resolution_wire is not None:
            report['resolutionsWire'] = resolution_wire

        def authorize_layers():
            if workspace is None:
                return
            if list(report['layers']) != list(snapshot.layers):
                raise StoreError('A workspace rebase cannot select another ontology composition')
            for layer, candidate in report['layers'].items():
                path = 'profiles/' + layer + '.json'
                original = json.loads(snapshot.sources[path], parse_float=rebase.propose.SourceDecimal)
                if rebase.propose.json_equal(candidate, original):
                    continue
                if layer not in binding['layers']:
                    raise StoreError('A workspace rebase cannot change an unregistered source layer')
                source.authorize_sources(policy, snapshot.basis, actor=actor, now=clock(), selected=path,
                    reason='Rebase the managed ontology workspace', evidence=[arguments['expectedReportSha256']])

        def before_write(native):
            guard(native)
            authorize_layers()
            commit(native)
            guard(native)

        def finish(native):
            guard(native, finalized=True)
            authorize_layers()
            if workspace is not None and inspect_workspace()['metadata'] != inspected['metadata']:
                raise StoreError('Workspace creation metadata changed during rebase')
            response = complete(native)
            guard(native, finalized=True)
            return response

        if (mode if workspace is not None else host._commit_mode(root)) == 'auto':
            return host._rebase_apply_auto(root, top, prefix, arguments, proposal, report, actor=actor, policy=policy,
                secret=secret, commit=before_write, complete=finish, target_ref=target_ref,
                workspace_identity=identity_env, rebase_kernel=rebase)
        if workspace is not None:
            report['layersWire'] = rebase.propose.source_json_wire(report['layers'], indent=2, sort_keys=True)
        return host._rebase_apply_operator(root, top, prefix, proposal, report, secret=secret,
            commit=before_write, complete=finish, target_ref=target_ref, workspace=workspace is not None)
    except (ValueError, OSError) as error:
        raise host._refused(error) from error
