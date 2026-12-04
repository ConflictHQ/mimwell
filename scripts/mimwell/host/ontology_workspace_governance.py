"""Main read authority for non-adopting ontology governance on a v17 host.

A host verb grant does not confer ontology source READ. This additional gate
brackets proposal/review/preview/rebase operations with the same adopted Main
policy used by workspace source inspection. It does not authenticate historical
proposal snapshots or qualify the adopting merge transaction.
"""
import os
from pathlib import Path

from knowledge_policy import timestamp
from knowledge_store import StoreError
from mimwell.compile import ontology_source_branch as source
from mimwell.compile import ontology_workspace as workspace
from mimwell.host import ontology_workspace as host_workspace


def capture(root, host, authority, *, actor, clock, authorize, record_evidence=False):
    root = Path(root).absolute()
    if root.resolve(strict=True) != root or root.is_symlink() or not root.is_dir():
        raise StoreError('Select a real normalized workspace root')
    if authority not in host['ontologySources']:
        raise StoreError('Workspace source registration is unavailable')
    original_root = root.stat()
    secret = os.environ.get('KNOWLEDGE_POLICY_SECRET')
    try:
        workspace._key(secret)
    except workspace.WorkspaceError as error:
        raise StoreError(str(error)) from error
    main = source.read_branch(root, workspace.MAIN)
    policy = host_workspace._main_policy(root, main)
    implementation = host_workspace._implementation()
    last_at = timestamp(clock())

    def check(*, include_record_evidence=False):
        nonlocal last_at
        current = root.stat()
        if (root.is_symlink() or root.resolve(strict=True) != root
                or (current.st_dev, current.st_ino) != (original_root.st_dev, original_root.st_ino)):
            raise StoreError('Workspace root changed')
        if host['principalsByUid'].get(str(os.geteuid())) != actor:
            raise StoreError('Workspace principal is not enrolled for the native UID')
        if not callable(authorize) or authorize() != actor:
            raise StoreError('Authenticated workspace identity changed')
        at = clock()
        moment = timestamp(at)
        if moment < last_at:
            raise StoreError('Operation clock moved backwards')
        last_at = moment
        if os.environ.get('KNOWLEDGE_POLICY_SECRET') != secret:
            raise StoreError('Workspace signing key changed')
        if workspace._tip(root, workspace.MAIN) != main.basis['commit']:
            raise StoreError('Main changed; inspect it again')
        current_policy = host_workspace._main_policy(root, main)
        if current_policy.binding != policy.binding:
            raise StoreError('Workspace policy changed')
        if host_workspace._implementation() != implementation:
            raise StoreError('Workspace implementation changed')
        try:
            source.authorize_sources(current_policy, main.basis, actor=actor, now=at)
        except source.SourceBranchError as error:
            raise StoreError(str(error)) from error
        if record_evidence or include_record_evidence:
            from mimwell.host.ontology_workspace_evidence import require_record_access
            require_record_access(root, main, current_policy, actor, at)

    return check
