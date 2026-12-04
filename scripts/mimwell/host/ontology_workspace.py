"""Authenticated native branch workspaces without checkout or live adoption.

Private v21 development contract. A v17 operator host enrolls the logical well
identity; requests never choose identity, policy, key, clock or a base branch.
"""
from copy import deepcopy
import hashlib
import os
import re
from pathlib import Path

from context_bundle import encode
from context_host import decode
from knowledge_policy import fingerprint, local_path, timestamp
from knowledge_store import StoreError, encoded
from mimwell.compile import ontology_source_branch as source
from mimwell.compile import ontology_workspace as workspace
from mimwell.host import ontology_source as source_host
from mimwell.host import ontology_workspace_source as workspace_source
from mimwell.host import ontology_workspace_update as updates
from mimwell.host import ontology_workspace_records as records

HOST_FORMAT = 'knowledge-operations-host/v17'
REQUEST_FORMAT = 'knowledge-operation-request/v21'
RESPONSE_FORMAT = 'knowledge-operation/v21'
ARGUMENTS = {'ontology.branch.list': ('limit', 'cursor'),
             'ontology.branch.create': ('branch', 'expectedMainCommit', 'title', 'description'),
             'ontology.proposal.create': ('branch', 'expectedMainCommit', 'expectedBranchCommit', 'expectedPolicySha256'),
             'ontology.proposal.comment': ('proposal', 'expectedProposalSha256', 'task', 'action', 'thread', 'text'),
             'ontology.branch.inspect': ('branch',), **workspace_source.ARGUMENTS, **updates.ARGUMENTS, records.OPERATION: records.ARGUMENTS}
IMPLEMENTATION = ('scripts/mimwell/host/ontology_workspace.py',
                  'scripts/mimwell/compile/ontology_workspace.py',
                  'scripts/mimwell/compile/ontology_workspace_git.py',
                  'scripts/mimwell/compile/ontology_workspace_save.py',
                  'scripts/mimwell/compile/ontology_workspace_rebase.py',
                  'scripts/mimwell/host/ontology_workspace_source.py',
                  'scripts/mimwell/host/ontology_workspace_update.py',
                  'scripts/mimwell/host/ontology_workspace_records.py',
                  'scripts/native_collection_browser.py',
                  'scripts/native_inspection.py',
                  'scripts/operation_backend.py',
                  'scripts/knowledge_store.py',
                  'scripts/object_sets.py',
                  'scripts/access_gate.py',
                  'scripts/markings.py',
                  'scripts/mimwell/host/ontology_workspace_governance.py',
                  'scripts/mimwell/host/ontology_workspace_evidence.py',
                  'scripts/mimwell/host/ontology_workspace_merge.py',
                  'scripts/ontology_proposal_host.py',
                  'scripts/ontology-merge.py',
                  'scripts/ontology_merge_checked.py',
                  'scripts/ontology_merge_observation.py',
                  'scripts/ontology_merge_projection.py',
                  'scripts/ontology_merge_result.py',
                  'scripts/ontology_merge_rollback.py',
                  'scripts/ontology-rebase.py',
                  'scripts/ontology_rebase_checked.py',
                  'scripts/ontology_rebase_record.py',
                  'schemas/knowledge-operation-request-v19.schema.json',
                  'schemas/knowledge-operation-v19.schema.json',
                  'schemas/knowledge-operation-request-v20.schema.json',
                  'schemas/knowledge-operation-v20.schema.json',
                  'scripts/mimwell/host/ontology_workspace_journal.py',
                  'schemas/knowledge-operations-host-v17.schema.json',
                  'schemas/knowledge-operation-request-v21.schema.json',
                  'schemas/knowledge-operation-v21.schema.json',
                  'schemas/ontology-proposal.schema.json')


def _require(value, message):
    if not value:
        raise StoreError(message)


def validate_registration(well_id, sources):
    try:
        _require(bool(sources), 'A workspace host requires registered ontology sources')
        for binding in sources.values():
            workspace._selection(well_id, binding['branchPrefix'])
            _require(binding['sourceRefs'] == [workspace.MAIN], 'Workspace sources must select main only')
    except workspace.WorkspaceError as error:
        raise StoreError(str(error)) from error


def validate_arguments(operation, args):
    _require(operation in ARGUMENTS and isinstance(args, dict) and set(args) == set(ARGUMENTS[operation]),
             'Invalid ontology workspace arguments')
    if operation == 'ontology.proposal.comment':
        action, thread, body = args['action'], args['thread'], args['text']
        _require(isinstance(args['proposal'], str) and re.fullmatch(r'[a-f0-9]{16}', args['proposal'])
                 and isinstance(args['expectedProposalSha256'], str)
                 and re.fullmatch(r'[a-f0-9]{64}', args['expectedProposalSha256'])
                 and workspace._text(args['task'], 2000)
                 and action in ('start', 'reply', 'resolve', 'reopen')
                 and (thread is None if action == 'start' else isinstance(thread, str)
                      and re.fullmatch(r'[a-f0-9]{32}', thread))
                 and (workspace._text(body, 2000, multiline=True) if action in ('start', 'reply') else body is None),
                 'Invalid workspace discussion request')
        return
    if operation == records.OPERATION:
        records.validate_arguments(args)
        return
    if operation in updates.ARGUMENTS:
        updates.validate_arguments(operation, args)
        return
    if operation in workspace_source.ARGUMENTS:
        workspace_source.validate_arguments(operation, args)
        return
    if operation == 'ontology.branch.list':
        _require(type(args['limit']) is int and 1 <= args['limit'] <= 200, 'Invalid branch page size')
        if args['cursor'] is not None:
            _require(source._branch_ref(args['cursor']) == args['cursor'], 'Invalid branch page cursor')
        return
    _require(source._branch_ref(args['branch']) == args['branch'], 'Select a full ontology branch ref')
    if operation == 'ontology.proposal.create':
        _require(args['branch'] != workspace.MAIN and
                 all(isinstance(args[key], str) and workspace.SHA.fullmatch(args[key])
                     for key in ('expectedMainCommit', 'expectedBranchCommit')) and
                 isinstance(args['expectedPolicySha256'], str) and len(args['expectedPolicySha256']) == 64 and
                 all(character in '0123456789abcdef' for character in args['expectedPolicySha256']),
                 'Invalid workspace proposal basis')
    if operation == 'ontology.branch.create':
        _require(isinstance(args['expectedMainCommit'], str) and workspace.SHA.fullmatch(args['expectedMainCommit'])
                 and workspace._text(args['title'], 200)
                 and workspace._text(args['description'], 2000, empty=True, multiline=True),
                 'Invalid branch creation fields')


def _implementation():
    return {**source_host._implementation(), **{relative: source_host._stable(source_host.ENGINE / relative, trusted=True)[1]
            for relative in IMPLEMENTATION}}



def _main_policy(root, main):
    """Use the adopted policy and schema whose exact bytes main has pinned.

    The policy itself may be private and untracked. A working config cannot
    replace main's authorization by repinning a more permissive local policy.
    Compare the parsed Policy too, binding its evaluated rules to those bytes.
    """
    config = decode(main.sources['client.config.json'])
    authoring = config.get('authoring')
    governance = authoring.get('governance') if isinstance(authoring, dict) else None
    message = 'Workspace authorization must match adopted main policy and schema'
    _require(isinstance(governance, dict) and all(isinstance(governance.get(key), str)
             for key in ('path', 'sha256', 'ontologySha256')), message)
    policy = source_host._policy(root)
    raw, _ = source_host._stable(root / local_path(governance['path']))
    ontology, _ = source_host._stable(root / 'brain-schema.json')
    _require(hashlib.sha256(raw).hexdigest() == governance['sha256']
             and policy.document == decode(raw)
             and hashlib.sha256(ontology).hexdigest() == governance['ontologySha256']
             and policy.binding['ontologySha256'] == fingerprint(decode(ontology)), message)
    return policy


def run_workspace_operation(root, host_config, host, selected, request, *, actor, clock, authorize,
                            max_response_bytes, load_host):
    from knowledge_operations import MAX_RESPONSE_BYTES
    _require(type(max_response_bytes) is int and 1 <= max_response_bytes <= MAX_RESPONSE_BYTES,
             'Invalid operations response bound')
    _require(host['format'] == HOST_FORMAT, 'Native branch workspaces require a v17 registration')
    root = Path(root).absolute()
    _require(root.resolve(strict=True) == root and not root.is_symlink(), 'Select a real normalized workspace root')
    authority, operation, args = request['authority'], request['operation'], request['arguments']
    binding = host['ontologySources'].get(authority)
    _require(binding is not None and operation in selected['grants'].get(actor, []), 'Workspace operation unavailable')
    secret = os.environ.get('KNOWLEDGE_POLICY_SECRET')
    try:
        workspace._key(secret)
    except workspace.WorkspaceError as error:
        raise StoreError(str(error)) from error
    identity = binding['gitIdentities'].get(actor)
    if operation == 'ontology.branch.create':
        _require(identity is not None, 'No enrolled ontology branch Git identity')
    evaluated_at = clock()
    last_at = timestamp(evaluated_at)
    root_info = root.stat()
    main = source.read_branch(root, workspace.MAIN)
    policy, implementation = _main_policy(root, main), _implementation()
    response_bytes = None

    def observed_time():
        nonlocal last_at
        at = clock()
        value = timestamp(at)
        _require(value >= last_at, 'Operation clock moved backwards')
        last_at = value
        return at

    def guard(context=None):
        current = root.stat()
        _require(not root.is_symlink() and (current.st_dev, current.st_ino) == (root_info.st_dev, root_info.st_ino),
                 'Workspace root changed')
        _require(host['principalsByUid'].get(str(os.geteuid())) == actor,
                 'Workspace principal is not enrolled for the native UID')
        _require(callable(authorize) and authorize() == actor, 'Authenticated workspace identity changed')
        at = observed_time()
        # Metadata rows stay private until the complete list has been checked.
        # Refresh transport identity per row; full policy/key/code/registration
        # checks bracket the list and run again before the response is disclosed.
        if operation == 'ontology.branch.list' and isinstance(context, dict) and context.get('operation') == 'ontology.branch.inspect':
            return True
        _require(load_host(root, host_config) == host, 'Workspace host selection changed')
        _require(os.environ.get('KNOWLEDGE_POLICY_SECRET') == secret, 'Workspace signing key changed')
        current_policy = _main_policy(root, main)
        _require(current_policy.binding == policy.binding, 'Workspace policy changed')
        _require(_implementation() == implementation, 'Workspace implementation changed')
        # The captured source blobs belong to this immutable Git commit. A ref
        # check retains that basis without rereading every blob for each row.
        _require(workspace._tip(root, workspace.MAIN) == main.basis['commit'], 'Main changed; inspect it again')
        source.authorize_sources(current_policy, main.basis, actor=actor, now=at)
        return True

    def response(native):
        at = observed_time()
        raw = encode({'format': RESPONSE_FORMAT, 'authority': authority, 'operation': operation,
                      'contract': policy.binding['sha256'], 'requestWire': encoded(request),
                      'requestSha256': fingerprint(request),
                      'authorization': {'principal': actor, 'evaluatedAt': evaluated_at, 'revalidatedAt': at},
                      'state': 'completed', 'native': native, 'nativeWire': encoded(native),
                      'nativeSha256': fingerprint(native)})
        _require(len(raw) <= max_response_bytes, 'Operation response exceeds its limit')
        return raw

    def preflight(native):
        nonlocal response_bytes
        guard()
        response_bytes = response(native)

    options = {'well_id': host['wellId'], 'branch_prefix': binding['branchPrefix'],
               'secret': secret, 'authorize': guard}
    try:
        guard()
        def complete(native):
            preflight(native)
            return response_bytes

        if operation == 'ontology.proposal.comment':
            _require('ontology.proposal.inspect' in selected['grants'].get(actor, []),
                     'Proposal read access is required for discussion')
            from ontology_proposal_host import update_discussion

            def verify_branch(proposal):
                guard()
                base, branch = proposal['base'], proposal['branch']
                _require(base['ref'] == workspace.MAIN and base['commit'] == main.basis['commit'],
                         'The proposal needs a current Main review basis')
                inspected = workspace.inspect_branch(root, branch['ref'], **options)
                _require(inspected['state'] == 'managed' and inspected['commit'] == branch['commit'],
                         'Select a proposal for the current managed branch revision')

            return update_discussion(root, args, actor=actor, policy=policy, secret=secret, clock=observed_time,
                                     verify_branch=verify_branch, complete=complete)
        if operation == records.OPERATION:
            return records.run(root, args, actor=actor, binding=binding, selected=selected, authority=authority,
                main=main, policy=policy, clock=observed_time, guard=guard, complete=complete, options=options)
        if operation in updates.ARGUMENTS:
            return updates.run(root, operation, args, actor=actor, binding=binding, identity=identity,
                policy=policy, main=main, clock=observed_time, guard=guard, complete=complete, options=options)
        if operation in workspace_source.ARGUMENTS:
            return workspace_source.run(root, operation, args, authority=authority, actor=actor,
                host=host, binding=binding, secret=secret, identity=identity, policy=policy,
                main=main, implementation=implementation, clock=observed_time, guard=guard, complete=complete)
        if operation == 'ontology.branch.create':
            workspace.create_branch(root, args['branch'], expected_main=args['expectedMainCommit'],
                title=args['title'], description=args['description'], actor=actor,
                identity=deepcopy(identity), now=observed_time(), before_publish=preflight, **options)
            return response_bytes
        if operation == 'ontology.branch.list':
            raw = workspace.list_branches(root, limit=args['limit'], after=args['cursor'], complete=complete, **options)
            guard()
            return raw
        native = workspace.inspect_sources(root, args['branch'], policy=policy, actor=actor,
            now=observed_time(), editable_layers=binding['layers'], **options)
        branch = native['branch']
        if operation == 'ontology.proposal.create':
            from ontology_proposal_host import _create
            _require(branch['state'] == 'managed', 'Select a managed ontology branch')
            _require(policy.binding['sha256'] == args['expectedPolicySha256'], 'Workspace policy changed; inspect it again')
            _require(main.basis['commit'] == args['expectedMainCommit'] and branch['commit'] == args['expectedBranchCommit'],
                     'Workspace revisions changed; inspect them again')
            readiness = workspace.proposal_readiness(root, branch, main.basis['commit'])
            _require(readiness != 'behind-main', 'The workspace must include current Main before creating a proposal')
            _require(readiness == 'ready', 'The branch has no ontology changes to review')

            def authorize_proposal(result):
                preflight(result)
                _require(workspace._tip(root, branch['branch']) == branch['commit'],
                         'Ontology branch changed; inspect it again')
                if review_mode == 'pr':
                    require_record_access(root, main, policy, actor, observed_time())

            review_mode = (decode(main.sources['client.config.json'])['authoring'].get('ontology') or {}).get('review', 'direct')
            if review_mode == 'pr':
                from mimwell.host.ontology_workspace_evidence import require_record_access
                require_record_access(root, main, policy, actor, observed_time())
            result = _create(root, {'base': workspace.MAIN, 'branch': branch['branch']}, actor=actor,
                policy=policy, secret=secret, commit=authorize_proposal,
                workspace_commits=(main.basis['commit'], branch['commit']),
                review_mode=review_mode)
            authorize_proposal(result)
            return response_bytes
        preflight(native)
        guard()
        _require(workspace._tip(root, branch['branch']) == branch['commit'], 'Ontology branch changed; inspect it again')
        return response_bytes
    except (source.SourceBranchError, workspace.WorkspaceError) as error:
        raise StoreError(str(error)) from error
