"""Signed source drafts and publication inside an authenticated workspace host.

The caller supplies only operator-selected authority, policy and identity. Its
fresh guard and bounded completion callback remain mandatory at every boundary.
"""
from copy import deepcopy
import hashlib
import secrets

from knowledge_policy import fingerprint
from knowledge_store import StoreError
from ontology_proposal_review import TokenError, required_reviewers, sign, verify
from mimwell.compile import ontology_source_branch as source
from mimwell.compile import ontology_workspace as workspace
from mimwell.compile import ontology_workspace_save as saving
from mimwell.host import ontology_source as storage
from mimwell.host import ontology_workspace_journal as journals

INSPECT, PREPARE = 'ontology.source.inspect', 'ontology.source.prepare'
SAVE, CREATE, RECOVER = 'ontology.source.save', 'ontology.source.save-new', 'ontology.source.recover'
ARGUMENTS = {INSPECT: ('branch',), PREPARE: ('branch', 'layer', 'intentWire', 'nextRevision'),
             SAVE: ('draft', 'expectedDraftSha256'), RECOVER: ('draft', 'expectedDraftSha256'),
             CREATE: ('draft', 'expectedDraftSha256', 'branch', 'title', 'description')}
DRAFT_FORMAT = 'ontology-workspace-source-draft/v1'


def _require(value, message):
    if not value:
        raise StoreError(message)


def validate_arguments(operation, args):
    _require(operation in ARGUMENTS and isinstance(args, dict) and set(args) == set(ARGUMENTS[operation]),
             'Invalid workspace source arguments')
    if operation in (INSPECT, PREPARE):
        _require(source._branch_ref(args['branch']) == args['branch'], 'Select a full ontology branch ref')
        if operation == PREPARE:
            storage.validate_arguments(PREPARE, {'base': args['branch'], **{k: args[k]
                for k in ('layer', 'intentWire', 'nextRevision')}})
        return
    _require(isinstance(args['draft'], str) and storage.DRAFT.fullmatch(args['draft'])
             and isinstance(args['expectedDraftSha256'], str) and storage.SHA.fullmatch(args['expectedDraftSha256']),
             'Invalid workspace source draft')
    if operation == CREATE:
        _require(source._branch_ref(args['branch']) == args['branch'] and args['branch'] != workspace.MAIN
                 and workspace._text(args['title'], 200)
                 and workspace._text(args['description'], 2000, empty=True, multiline=True),
                 'Invalid workspace branch creation fields')


def _authorize_layer(policy, main, *, actor, now, layer, reason, evidence):
    # Composition loaders admit only profiles/<layer>.json; use that exact
    # policy resource for both advisory observations and real operations.
    path = 'profiles/' + layer + '.json'
    source.authorize_sources(policy, main.basis, actor=actor, now=now, selected=path,
                             reason=reason, evidence=evidence)


def _capabilities(result, *, binding, identity, grants, policy, main, actor, now):
    """Observe rights under the enclosing view's mainBasis and authorization.policy.

    Policy evaluation is read-only. Only an ordinary authorization denial is
    reduced to no capability; unavailable policy/clock errors fail the view.
    """
    state = result['branch']['state']
    layers = []
    for layer in result['sources']['layers']:
        allowed = False
        if (state in ('main', 'managed') and identity is not None and layer['id'] in binding['layers']
                and layer['path'] == 'profiles/' + layer['id'] + '.json'):
            try:
                _authorize_layer(policy, main, actor=actor, now=now, layer=layer['id'],
                    reason='Inspect workspace source proposal capability', evidence=['native:capability-observation'])
                allowed = True
            except source.SourceBranchError:
                pass
        prepare = allowed and PREPARE in grants
        publish = prepare and 'ontology.source.publish' in grants
        observed = {'id': layer['id'], 'path': layer['path'], 'canPrepare': prepare,
                    'canSave': publish and state == 'managed' and SAVE in grants,
                    'canSaveNew': publish and state == 'main' and CREATE in grants and 'ontology.branch.create' in grants}
        protection = required_reviewers(policy, layer['id'])
        if protection is not None:
            observed['protection'] = {**protection, 'policyId': policy.binding['id'],
                                      'reason': policy.layer_refusal(layer['path'])}
        layers.append(observed)
    return {'format': 'ontology-workspace-source-capabilities/v1', 'layers': layers,
            'branchPrefix': binding['branchPrefix'], 'gitIdentity': deepcopy(identity)}


def run(root, operation, args, *, authority, actor, host, binding, secret, identity,
        policy, main, implementation, clock, guard, complete):
    """Run under the workspace host's current registration and Main policy guard."""
    validate_arguments(operation, args)
    info = root.stat()
    root_identity = info.st_dev, info.st_ino
    selection = {'authority': authority, 'principal': actor, 'wellId': host['wellId'],
                 'root': {'path': str(root), 'device': info.st_dev, 'inode': info.st_ino},
                 'hostSha256': fingerprint(host), 'policy': deepcopy(policy.binding),
                 'implementation': deepcopy(implementation), 'mainBasis': deepcopy(main.basis)}
    options = {'well_id': host['wellId'], 'branch_prefix': binding['branchPrefix'], 'secret': secret,
               'policy': policy, 'actor': actor, 'editable_layers': binding['layers']}
    grants = host['authorities'][authority]['grants'].get(actor, [])
    _require(operation in grants, 'Workspace source operation unavailable')

    def view(branch):
        return workspace.inspect_sources(root, branch, now=clock(), authorize=guard, **options)

    def propose(layer, report=None):
        guard()
        _require(identity is not None and layer in binding['layers'], 'No enrolled mutable source identity')
        _authorize_layer(policy, main, actor=actor, now=clock(), layer=layer,
            reason=report['reason'] if report else 'Prepare a workspace source change',
            evidence=report['evidenceClaims'] if report else ['native:workspace-source-preparation'])

    try:
        guard()
        if operation == INSPECT:
            result = view(args['branch'])
            branch = result['branch']
            result['capabilities'] = _capabilities(result, binding=binding, identity=identity, grants=grants,
                                                   policy=policy, main=main, actor=actor, now=clock())
            if 'ontology.proposal.create' in grants and branch['state'] == 'managed':
                result['capabilities']['proposalReadiness'] = workspace.proposal_readiness(
                    root, branch, main.basis['commit'])
            response = complete(result)
            guard()
            _require(workspace._tip(root, branch['branch']) == branch['commit'], 'Ontology branch changed; inspect it again')
            return response
        if operation == PREPARE:
            propose(args['layer'])
            current = view(args['branch'])
            _require(current['branch']['state'] in ('main', 'managed'), 'Prepare changes on Main or a managed workspace')
            prepared = source.prepare_branch(root, args['branch'], args['layer'], args['intentWire'], args['nextRevision'])
            _require(prepared.basis == current['sources']['basis'], 'Workspace source changed; prepare again')
            propose(args['layer'], prepared.report)
            payload = {'format': DRAFT_FORMAT, 'selection': selection, 'basis': prepared.basis,
                       'metadata': current['branch']['metadata'], 'report': prepared.report, 'intentWire': args['intentWire']}
            token = sign(payload, secret)
            draft = secrets.token_hex(16)
            digest = hashlib.sha256(token.encode('ascii')).hexdigest()
            native = {'format': 'ontology-workspace-source-draft-view/v1', 'draft': draft, 'draftSha256': digest,
                      'basis': prepared.basis, 'mainBasis': deepcopy(main.basis), 'report': prepared.report,
                      'candidateWire': prepared.candidate.decode('utf-8'), 'patchWire': prepared.patch.decode('utf-8')}
            response = complete(native)
            propose(args['layer'], prepared.report)
            _require(workspace._tip(root, args['branch']) == prepared.basis['commit'], 'Workspace branch changed')
            storage._write_draft(root, draft, token, root_identity)
            return response
        token = storage._read_draft(root, args['draft'], root_identity)
        _require(hashlib.sha256(token.encode('ascii')).hexdigest() == args['expectedDraftSha256'], 'Workspace draft changed')
        payload = verify(token, secret)
        _require(isinstance(payload, dict) and set(payload) == {'format', 'selection', 'basis', 'metadata', 'report', 'intentWire'}
                 and payload['format'] == DRAFT_FORMAT and payload['selection'] == selection,
                 'Workspace draft principal, Main basis or native registration changed')
        report, basis = payload['report'], payload['basis']
        journal_selection = {**selection, 'draftSha256': args['expectedDraftSha256']}
        with journals.publication(root, args['draft'], root_identity, journal_selection) as journal:
            def current_guard(context=None):
                guard()
                journal.guard()
                return True

            recorded = journal.read(secret)

            def disclose_recorded(observed):
                if operation != RECOVER:
                    _require(observed['state'] == 'present',
                             'The recorded workspace save is not present; recover before preparing another save')
                if observed['state'] == 'present':
                    current = view(recorded['branch'])
                    _require(current['branch']['metadata'] == recorded['metadata'], 'Workspace creation metadata changed')
                native = recorded
                if operation == RECOVER:
                    native = {'format': 'ontology-workspace-source-recovery/v1', 'draft': args['draft'],
                              'draftSha256': args['expectedDraftSha256'], 'publication': recorded, 'presence': observed}
                current_guard()
                response = complete(native)
                _require(journal.read(secret) == recorded, 'Workspace publication intent changed')
                return response

            if operation == RECOVER:
                _require(recorded is not None, 'No workspace publication intent is recorded')
                return journals.presence(root, recorded, authorize=current_guard, complete=disclose_recorded)
            _require('ontology.source.publish' in grants, 'Workspace source publication grant is required')
            if operation == CREATE:
                _require('ontology.branch.create' in grants, 'Workspace branch creation grant is required')
            propose(report['sourceLayer'], report)
            if recorded is not None:
                correct = (operation == SAVE and recorded['format'] == 'ontology-workspace-source-saved/v1'
                           and recorded['branch'] == basis['ref']) or (operation == CREATE
                           and recorded['format'] == 'ontology-workspace-source-created/v1'
                           and recorded['branch'] == args['branch'] and recorded['metadata']['title'] == args['title']
                           and recorded['metadata']['description'] == args['description'])
                _require(correct, 'This draft already has another publication intent')
                return journals.presence(root, recorded, authorize=current_guard, complete=disclose_recorded)
            current = view(basis['ref'])
            _require(current['sources']['basis'] == basis and current['branch']['metadata'] == payload['metadata'],
                     'Workspace draft basis changed; prepare again')
            prepared = source.prepare_branch(root, basis['ref'], report['sourceLayer'],
                                             payload['intentWire'], report['nextSourceRevision'])
            _require(prepared.basis == basis and prepared.report == report, 'Workspace draft no longer matches native preparation')
            response = None

            def before_publish(native):
                nonlocal response
                current_guard()
                response = complete(native)
                journal.prepare(native, secret)

            def publish_guard(context=None):
                current_guard()
                propose(report['sourceLayer'], report)
                return True

            shared = {**options, 'expected_main': main.basis['commit'], 'identity': deepcopy(identity),
                      'now': clock(), 'authorize': publish_guard, 'before_publish': before_publish}
            if operation == SAVE:
                saving.save_existing(root, prepared, **shared)
            else:
                saving.save_new(root, prepared, args['branch'], title=args['title'], description=args['description'], **shared)
            return response
    except (TokenError, source.SourceBranchError, workspace.WorkspaceError) as error:
        raise StoreError(str(error)) from error
