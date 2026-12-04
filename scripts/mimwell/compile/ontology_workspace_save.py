"""Publish a revalidated source change to an existing managed workspace.

Internal native primitive: the host supplies enrolled identity, current policy,
key and authorization callback. No checkout, live authority or ordinary index is
written. Branch creation and the prepared change can share one atomic publication.
Durable draft storage and authenticated transport remain the native host's job.
"""
from copy import deepcopy
from pathlib import Path
import tempfile

from . import ontology_source_branch as source
from . import ontology_workspace as workspace


def verify_prepared(root, prepared, branch, commit):
    """Reject modified candidates, evidence, generated output and stale bases."""
    workspace._require(isinstance(prepared, source.PreparedBranch)
        and prepared.basis.get('ref') == branch and prepared.basis.get('commit') == commit,
        'Workspace basis changed; prepare again')
    fresh = source.prepare_branch(root, branch, prepared.report['sourceLayer'],
        prepared.intent_wire if prepared.intent_wire is not None else prepared.report['originalIntent'],
        prepared.report['nextSourceRevision'])
    workspace._require(fresh == prepared, 'Workspace source change no longer matches its native preparation')


def stage_prepared(repository, prefix, private, prepared):
    """Stage an already verified native change into the caller's private index."""
    changes = [(prepared.report['sourcePath'], prepared.candidate,
                prepared.basis['sourceBlobs'][prepared.report['sourcePath']]['mode'])]
    changes += [(row['path'], prepared.generated[row['path']], row['mode'])
                for row in prepared.report['generatedFiles']]
    for path, raw, mode in changes:
        blob = source._git(repository, 'hash-object', '-w', '--stdin', input_bytes=raw,
                           max_bytes=128).strip().decode('ascii')
        source._git(repository, 'update-index', '--add', '--cacheinfo',
                    mode + ',' + blob + ',' + prefix + path, env_extra=private)


def save_new(root, prepared, branch, *, expected_main, well_id, branch_prefix, secret,
             editable_layers, policy, actor, identity, now, title, description, authorize, before_publish=None):
    """Publish creation metadata and Main-based source changes in one ref update."""
    workspace._require(isinstance(prepared, source.PreparedBranch), 'A prepared workspace source change is required')
    prepared = deepcopy(prepared)
    layer = prepared.report.get('sourceLayer')
    workspace._require(isinstance(editable_layers, (tuple, list)) and layer in editable_layers,
                       'Select a registered mutable ontology overlay')
    workspace._require(prepared.report.get('sourcePath') == 'profiles/' + layer + '.json',
                       'Invalid workspace source path')

    def guard(context):
        workspace._guard(authorize, context)
        main = source.read_branch(root, workspace.MAIN)
        workspace._require(main.basis['commit'] == expected_main, 'Main changed; prepare workspace changes again')
        workspace._require(all(name in main.layers[1:] for name in editable_layers),
                           'Select registered mutable ontology overlays')
        source.authorize_sources(policy, main.basis, actor=actor, now=now,
            selected=prepared.report['sourcePath'], reason=prepared.report['reason'],
            evidence=prepared.report['evidenceClaims'])
        return True

    def receipt(created):
        return {'format': 'ontology-workspace-source-created/v1', **{k: deepcopy(v) for k, v in created.items()
                if k != 'format'}, 'mainCommit': expected_main, 'sourcePath': prepared.report['sourcePath'],
                'candidateSha256': prepared.report['candidateSha256'],
                'generatedFiles': deepcopy(prepared.report['generatedFiles']),
                'intentSha256': prepared.report['intentSha256'],
                'beforeOntology': deepcopy(prepared.report['beforeOntology']),
                'afterOntology': deepcopy(prepared.report['afterOntology']), 'approval': None, 'adopted': False}

    def bound(created):
        if before_publish is not None:
            before_publish(receipt(created))

    result = workspace.create_branch(root, branch, expected_main=expected_main, well_id=well_id,
        branch_prefix=branch_prefix, title=title, description=description, actor=actor, identity=identity,
        now=now, secret=secret, authorize=guard, before_publish=bound, prepared=prepared)
    return receipt(result)


def save_existing(root, prepared, *, expected_main, well_id, branch_prefix, secret,
                  editable_layers, policy, actor, identity, now, authorize, before_publish=None):
    """Compare-and-swap one managed feature ref after exact native recomputation.

    Proposed layer bytes can differ from Main's pins. Permission is nevertheless
    evaluated against Main's resource revisions, never candidate-declared policy.
    The caller must refresh transport identity, host grants, policy, signing key
    and implementation at every callback, including the final publication gate.
    """
    require = workspace._require
    require(isinstance(prepared, source.PreparedBranch), 'A prepared workspace source change is required')
    prepared = deepcopy(prepared)
    require(isinstance(expected_main, str) and workspace.SHA.fullmatch(expected_main),
            'Observe Main before saving workspace changes')
    root, repository, prefix = workspace._repository(root)
    root_info = root.stat()
    branch = prepared.basis.get('ref')
    require(isinstance(branch, str) and branch != workspace.MAIN, 'Save changes to a managed feature branch')
    name, email, moment = source.publication_identity(deepcopy(identity), now)
    context = {'operation': 'ontology.workspace.save', 'wellId': well_id, 'principal': actor,
               'mainCommit': expected_main, 'branchBasis': deepcopy(prepared.basis),
               'report': deepcopy(prepared.report), 'policy': deepcopy(policy.binding),
               'gitIdentity': {'name': name, 'email': email}}

    def guard(_context=None):
        current = root.stat()
        require(not root.is_symlink() and (current.st_dev, current.st_ino) == (root_info.st_dev, root_info.st_ino),
                'Workspace root changed')
        workspace._guard(authorize, context)
        require(workspace._tip(repository, workspace.MAIN) == expected_main,
                'Main changed; prepare workspace changes again')
        return True

    guard()
    view = workspace.inspect_sources(root, branch, well_id=well_id, branch_prefix=branch_prefix,
        secret=secret, authorize=guard, policy=policy, actor=actor, now=now, editable_layers=editable_layers)
    require(view['branch']['state'] == 'managed', 'Save changes to a managed feature branch')
    require(view['mainBasis']['commit'] == expected_main
            and view['sources']['basis'] == prepared.basis, 'Workspace basis changed; prepare again')
    layer = prepared.report.get('sourceLayer')
    require(layer in editable_layers, 'Select a registered mutable ontology overlay')
    require(prepared.report.get('sourcePath') == 'profiles/' + layer + '.json', 'Invalid workspace source path')
    # Main's policy pins authorize the layer; the prepared basis separately pins
    # the candidate branch bytes. A branch cannot grant itself proposal access.
    source.authorize_sources(policy, view['mainBasis'], actor=actor, now=now,
        selected=prepared.report['sourcePath'], reason=prepared.report['reason'],
        evidence=prepared.report['evidenceClaims'])
    verify_prepared(root, prepared, branch, prepared.basis['commit'])
    context['metadata'] = deepcopy(view['branch']['metadata'])
    context['mainBasis'] = deepcopy(view['mainBasis'])
    guard()
    # Only canonical source and generated output enter the private index. All
    # unrelated committed edits, including signed creation metadata, are retained.
    with tempfile.TemporaryDirectory(prefix='ontology-workspace-save-') as temporary:
        scratch = Path(temporary).resolve()
        scratch.chmod(0o700)
        private = {'GIT_INDEX_FILE': str(scratch / 'index')}
        source._git(repository, 'read-tree', prepared.basis['commit'], env_extra=private)
        stage_prepared(repository, prefix, private, prepared)
        tree = source._git(repository, 'write-tree', env_extra=private, max_bytes=128).strip().decode('ascii')
    commit_time = moment.strftime('%Y-%m-%dT%H:%M:%SZ')
    environment = {'GIT_AUTHOR_NAME': name, 'GIT_AUTHOR_EMAIL': email,
                   'GIT_COMMITTER_NAME': name, 'GIT_COMMITTER_EMAIL': email,
                   'GIT_AUTHOR_DATE': commit_time, 'GIT_COMMITTER_DATE': commit_time}
    message = ('Save ontology workspace source change\n\nMimwell-Source-Basis: '
               + prepared.basis['commit'] + '\nMimwell-Intent-Sha256: '
               + prepared.report['intentSha256'] + '\n').encode('utf-8')
    commit = source._git(repository, 'commit-tree', tree, '-p', prepared.basis['commit'],
                         input_bytes=message, env_extra=environment, max_bytes=128).strip().decode('ascii')
    require(workspace.SHA.fullmatch(commit), 'Invalid workspace publication commit')
    result = {'format': 'ontology-workspace-source-saved/v1', 'branch': branch, 'commit': commit,
              'previousCommit': prepared.basis['commit'], 'mainCommit': expected_main,
              'metadata': deepcopy(view['branch']['metadata']), 'sourcePath': prepared.report['sourcePath'],
              'candidateSha256': prepared.report['candidateSha256'],
              'generatedFiles': deepcopy(prepared.report['generatedFiles']),
              'intentSha256': prepared.report['intentSha256'],
              'beforeOntology': deepcopy(prepared.report['beforeOntology']),
              'afterOntology': deepcopy(prepared.report['afterOntology']), 'approval': None, 'adopted': False}
    if before_publish is not None:
        before_publish(deepcopy(result))
    guard()
    # Re-evaluate even when a caller mutates its Policy object during a callback.
    source.authorize_sources(policy, view['mainBasis'], actor=actor, now=now,
        selected=prepared.report['sourcePath'], reason=prepared.report['reason'],
        evidence=prepared.report['evidenceClaims'])
    transaction = ('start\nverify ' + workspace.MAIN + ' ' + expected_main + '\nupdate '
                   + branch + ' ' + commit + ' ' + prepared.basis['commit'] + '\nprepare\ncommit\n')
    source._git(repository, 'update-ref', '--stdin', input_bytes=transaction.encode('ascii'))
    return result
