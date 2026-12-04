"""Plan-bound merge readiness, transactional outcomes and authenticated inspection (#962).

The public host enforces a current explicit operation grant, caller identity and
response bounds. These operations hold the same proposal-directory lock as legacy
merge and review, so an unpublished outcome is never observable through this API.
"""
import fcntl
import os
from pathlib import Path
import re

from knowledge_policy import fingerprint
from knowledge_store import StoreError
from ontology_merge_observation import _inputs, observe, open_observation, validate_current
from ontology_merge_result import load_result, make_failure, make_result, store_result
from ontology_proposal_review import MAX_TOKEN, STORE_DIR
from private_paths import private_path

STATUS, APPLY, INSPECT = 'ontology.merge.status', 'ontology.merge', 'ontology.merge.inspect'
REQUEST = 'knowledge-operation-request/v20'
ARGUMENTS = {STATUS: {'proposal', 'expectedProposalSha256', 'migrationPlan', 'recipe'},
             APPLY: {'proposal', 'expectedProposalSha256', 'migrationPlan', 'recipe', 'observationToken'},
             INSPECT: {'resultId'}}


def validate_arguments(operation, arguments):
    import ontology_proposal_host as host
    if operation not in ARGUMENTS or not isinstance(arguments, dict) or set(arguments) != ARGUMENTS[operation]:
        raise StoreError('Invalid checked ontology merge request')
    if operation == INSPECT:
        if not isinstance(arguments['resultId'], str) or re.fullmatch(r'[a-f0-9]{64}', arguments['resultId']) is None:
            raise StoreError('Invalid native merge result identity')
        return
    if (not isinstance(arguments['proposal'], str) or host.PROPOSAL_ID.fullmatch(arguments['proposal']) is None
            or not isinstance(arguments['expectedProposalSha256'], str) or host.SHA.fullmatch(arguments['expectedProposalSha256']) is None
            or not host._document(arguments['migrationPlan']) or not host._recipe(arguments['recipe'])):
        raise StoreError('Invalid checked ontology merge arguments')
    if operation == APPLY and (not isinstance(arguments['observationToken'], str)
            or not 1 <= len(arguments['observationToken']) <= MAX_TOKEN):
        raise StoreError('Invalid native merge observation')


def run_checked(root, operation, arguments, *, actor, authority, policy, secret, guard, complete, workspace=None):
    import ontology_proposal_host as host
    validate_arguments(operation, arguments)
    lock = os.open(host._directory(root), os.O_RDONLY)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        guard()
        if operation == INSPECT:
            result = load_result(root, arguments['resultId'], secret, missing_ok=True)
            if workspace is not None:
                workspace.recover(result, policy)
            return complete({'format': 'ontology-merge-inspection/v1', 'resultId': arguments['resultId'],
                'status': 'recorded' if result is not None else 'not-recorded', 'result': result})
        if operation not in (STATUS, APPLY):
            raise StoreError('Invalid checked ontology merge operation')
        if operation == APPLY:
            original = open_observation(arguments['observationToken'], actor=actor, authority=authority, secret=secret)
            basis = original['basis']
            if (basis['proposalId'] != arguments['proposal']
                    or basis['proposalSha256'] != arguments['expectedProposalSha256']
                    or basis['migrationPlanSha256'] != (fingerprint(arguments['migrationPlan']) if arguments['migrationPlan'] is not None else None)
                    or basis['recipe'] != arguments['recipe']):
                raise StoreError('The native merge request does not match its observation')
            recorded = load_result(root, basis['resultId'], secret, missing_ok=True)
            if recorded is not None:
                if workspace is not None:
                    workspace.recover(recorded, policy)
                return complete(recorded)
        proposal = host._read_signed(root, arguments['proposal'], secret)
        if fingerprint(proposal) != arguments['expectedProposalSha256']:
            raise StoreError('Ontology proposal changed; inspect it again before merging')
        identity_env = workspace.start(proposal, policy) if workspace is not None else None
        readiness = observe(root, arguments['proposal'], policy, secret, actor=actor, authority=authority,
                            migration_plan=arguments['migrationPlan'], recipe=arguments['recipe'],
                            managed=workspace is not None)
        if operation == STATUS:
            if workspace is not None:
                workspace.before_write(policy)
            return complete(readiness)
        basis = validate_current(arguments['observationToken'], readiness, actor=actor, authority=authority, secret=secret)
        propose, top, prefix = host._repository(root)
        merger = host._script('ontology-merge.py', 'ontology_merge_checked_kernel')

        def refs_current():
            if (propose._git(top, 'rev-parse', '--symbolic-full-name', 'HEAD').strip() != basis['targetRef']
                    or propose._git(top, 'rev-parse', '--verify', 'HEAD^{commit}').strip() != basis['targetCommit']
                    or propose._git(top, 'rev-parse', '--verify', basis['branchRef'] + '^{commit}').strip() != basis['branchCommit']):
                raise StoreError('The native merge refs changed; refresh readiness')

        def precondition():
            guard()
            if workspace is not None:
                workspace.before_write(policy)
            refs_current()
            if (host._policy(root).binding != policy.binding
                    or fingerprint(host._read_signed(root, arguments['proposal'], secret)) != basis['proposalSha256']
                    or fingerprint(_inputs(root, merger)) != basis['inputSha256']):
                raise StoreError('The native merge inputs changed; refresh readiness')

        def finalize(receipt, write):
            refs_current()
            result = make_result(receipt, basis, actor, host._policy(root).binding['sha256'])
            store_result(root, result, secret, write=write)
            return result

        def finish(result):
            refs_current()
            if workspace is not None:
                workspace.before_publish(host._policy(root))
            return complete(result)

        def failed(proof, verified):
            # The merger still owns its exclusive authority and index locks.
            # A refused reply removes only this private failure outcome; the
            # actual migration has already been rolled back and verified.
            precondition()
            result = make_failure(basis, actor, host._policy(root).binding['sha256'], proof)
            transaction = merger.Transaction(Path(root))
            try:
                store_result(root, result, secret, write=transaction.write)
                response = complete(result)
                precondition()
                if verified() != proof:
                    raise StoreError('Native merge rollback evidence changed')
                return response
            except BaseException:
                transaction.rollback()
                raise

        token = private_path(Path(root), f"{STORE_DIR}/{arguments['proposal']}.json").read_text().strip()
        return merger.merge(Path(root), top, prefix, token, secret, main_ref='HEAD', plan=arguments['migrationPlan'],
                            recipe=arguments['recipe'], precondition=precondition, finalize=finalize, complete=finish,
                            migration_failed=failed, identity_env=identity_env)
    finally:
        os.close(lock)
