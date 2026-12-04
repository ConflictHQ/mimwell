"""Access to full-well preview and recompile diagnostics."""
from access_gate import CLEARANCE_LEVELS, Gate
from context_host import decode
from knowledge_policy import PolicyError, timestamp
from knowledge_store import StoreError
from mimwell.host import ontology_source

OPERATIONS = frozenset(('ontology.checks.status', 'ontology.preview.run',
                        'ontology.preview.status', 'ontology.preview.drop'))


class RecordEvidenceDenied(StoreError):
    pass


def require_record_access(root, main, policy, actor, now):
    """Require access to every record and marking before any full-well disclosure."""
    adopted = decode(main.sources['client.config.json']).get('access')
    current, _ = ontology_source._stable(root / 'client.config.json')
    gate = Gate(adopted)
    if (decode(current).get('access') != adopted or gate.lockdown or not gate.is_owner(actor)
            or gate.clearance_for(actor) != CLEARANCE_LEVELS[-1]):
        raise RecordEvidenceDenied('Ontology evidence requires full-well record access')
    try:
        allowed = all(actor in policy.effective(scope, timestamp(now))[0]['readers'] for scope in policy.scopes)
    except PolicyError:
        allowed = False
    if not allowed:
        raise RecordEvidenceDenied('Ontology evidence requires full-well record access')


def can_read_record_evidence(root, *, actor, now):
    """Observe readiness for the UI. The host reauthorizes every actual request."""
    from mimwell.compile import ontology_source_branch, ontology_workspace
    from mimwell.host.ontology_workspace import _main_policy

    try:
        main = ontology_source_branch.read_branch(root, ontology_workspace.MAIN)
        require_record_access(root, main, _main_policy(root, main), actor, now)
    except (ValueError, OSError, KeyError):
        return False
    return True
