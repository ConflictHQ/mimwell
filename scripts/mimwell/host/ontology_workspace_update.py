"""Review and apply a semantic Main update without opening a proposal."""
import json

from context_host import decode
from knowledge_policy import fingerprint
from knowledge_store import StoreError
from mimwell.compile import ontology_source_branch as source
from mimwell.compile import ontology_workspace as workspace
from mimwell.compile.ontology_workspace_rebase import prepare_tree

STATUS = 'ontology.branch.rebase.status'
APPLY = 'ontology.branch.rebase.apply'
BINDINGS = {'expectedMainCommit': 'mainCommit', 'expectedBranchCommit': 'branchCommit',
            'expectedPolicySha256': 'policySha256', 'expectedReportSha256': 'reportSha256'}
ARGUMENTS = {STATUS: ('branch',), APPLY: ('branch', *BINDINGS, 'resolutionsWire')}


def validate_arguments(operation, args):
    from ontology_proposal_host import MAX_DOCUMENT, _document
    if source._branch_ref(args['branch']) != args['branch'] or args['branch'] == workspace.MAIN:
        raise StoreError('Select a managed branch')
    if operation == APPLY:
        for name in BINDINGS:
            value = args[name]
            if name.endswith('Sha256'):
                valid = isinstance(value, str) and len(value) == 64 and all(c in '0123456789abcdef' for c in value)
            else:
                valid = isinstance(value, str) and workspace.SHA.fullmatch(value)
            if not valid:
                raise StoreError('Invalid workspace rebase basis')
        wire = args['resolutionsWire']
        if wire is not None and (not isinstance(wire, str) or len(wire.encode('utf-8')) > MAX_DOCUMENT
                                 or not _document(decode(wire))):
            raise StoreError('Invalid workspace rebase resolutions')


def run(root, operation, args, *, actor, binding, identity, policy, main, clock, guard, complete, options):
    import ontology_proposal_host as host
    _, top, prefix = host._repository(root)
    kernel = host._script('ontology-rebase.py', 'ontology_workspace_update_kernel')
    reference = args['branch']
    try:
        branch = workspace.inspect_branch(root, reference, **options)
        if branch['state'] != 'managed':
            raise StoreError('Select a managed branch')
        target, tip = main.basis['commit'], branch['commit']
        ancestors = source._git(top, 'merge-base', '--all', target, tip, max_bytes=512).decode('ascii').splitlines()
        if len(ancestors) != 1:
            raise StoreError('The branch and Main do not have a unique common revision')
        base = ancestors[0]
        source._git(top, 'merge-base', '--is-ancestor', branch['metadata']['baseCommit'], base, max_bytes=128)
        registries = {commit: kernel.propose.read_registry(top, commit, prefix, exact_numbers=True)
                      for commit in dict.fromkeys((base, target, tip))}
        if any(list(snapshot['layers']) != list(main.layers) for snapshot in registries.values()):
            raise StoreError('A workspace rebase cannot select another ontology composition')
        for name in main.layers:
            if name not in binding['layers'] and not kernel.propose.json_equal(
                    registries[base]['layers'][name], registries[tip]['layers'][name]):
                raise StoreError('A protected ontology layer changed on the branch')
        metadata, _ = prepare_tree(top, prefix, target, tip, main.layers,
            canonical_schema=lambda rev: kernel.compose_schema._dump(registries[rev]['composed']).encode('utf-8'))
        if metadata is None:
            raise StoreError('The managed branch creation record is unavailable')

        def unchanged():
            guard()
            if workspace._tip(root, reference) != tip:
                raise StoreError('Workspace branch changed; check Main updates again')

        def report(resolutions=None):
            result = kernel.rebase(top, base, target, tip, prefix=prefix, resolutions=resolutions, exact_numbers=True)
            result['main']['ref'], result['branch']['ref'] = workspace.MAIN, reference
            return result

        def display(result):
            conflicts = [{**row, **{key + 'Wire': kernel.propose.source_json_wire(row[key])
                                    for key in ('base', 'main', 'branch')}} for row in result['conflicts']]
            return {**{key: value for key, value in result.items() if key != 'layers'}, 'conflicts': conflicts}

        unchanged()
        observed = display(report())
        basis = {'mainCommit': target, 'branchCommit': tip, 'policySha256': policy.binding['sha256'],
                 'reportSha256': fingerprint(observed)}
        native = {'format': 'ontology-workspace-rebase/v1', 'basis': basis, 'report': observed, 'commit': None}
        if operation == STATUS:
            response = complete(native)
            unchanged()
            return response
        if any(args[field] != basis[name] for field, name in BINDINGS.items()) or base == target:
            raise StoreError('Workspace rebase observation changed or Main is already included; check Main updates again')

        name, email, moment = source.publication_identity(identity, clock())
        date = moment.strftime('%Y-%m-%dT%H:%M:%SZ')
        identity_env = {'GIT_AUTHOR_NAME': name, 'GIT_AUTHOR_EMAIL': email, 'GIT_AUTHOR_DATE': date,
                        'GIT_COMMITTER_NAME': name, 'GIT_COMMITTER_EMAIL': email, 'GIT_COMMITTER_DATE': date}
        wire = args['resolutionsWire']
        resolutions = None if wire is None else kernel.parse_resolutions(json.loads(wire, parse_float=kernel.propose.SourceDecimal))
        result = report(resolutions)
        if result['status'] == 'conflicts':
            raise StoreError('Resolve every ontology conflict before updating the branch')
        changed = []
        for layer, candidate in result['layers'].items():
            path = 'profiles/' + layer + '.json'
            if not kernel.propose.json_equal(candidate, registries[target]['layers'][layer]):
                if layer not in binding['layers']:
                    raise StoreError('A workspace rebase cannot change an unregistered source layer')
                changed.append(path)

        def authorize_changes():
            unchanged()
            for path in changed:
                source.authorize_sources(policy, main.basis, actor=actor, now=clock(), selected=path,
                    reason='Rebase the managed ontology workspace', evidence=[basis['reportSha256']])

        response = None

        def preflight(commit):
            nonlocal response
            authorize_changes()
            response = complete({**native, 'report': display(result), 'commit': commit})
            authorize_changes()

        authorize_changes()
        kernel.commit_layers(top, reference, tip, workspace.MAIN, result, prefix=prefix,
                             identity_env=identity_env, before_publish=preflight, exact_numbers=True)
        return response
    except (ValueError, OSError) as error:
        raise host._refused(error) from error
