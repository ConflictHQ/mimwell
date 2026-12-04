"""Managed-workspace authorization for the checked merge transaction."""
import os

from context_host import decode
from knowledge_policy import LAYER_KIND, timestamp
from knowledge_store import StoreError
from mimwell.compile import ontology_source_branch as source, ontology_workspace as workspace
from mimwell.host.ontology_workspace import _implementation, _main_policy
from mimwell.host.ontology_workspace_evidence import require_record_access


class ManagedMerge:
    def __init__(self, root, host, authority, *, actor, secret, clock, guard):
        self.root = root
        self.host = host
        self.registration = host['ontologySources'][authority]
        self.actor = actor
        self.secret = secret
        self.clock = clock
        self.authorize = guard
        self.implementation = _implementation()
        info = root.stat()
        self.root_identity = info.st_dev, info.st_ino

    def guard(self):
        self.authorize()
        info = self.root.stat()
        if (self.root.resolve(strict=True) != self.root or (info.st_dev, info.st_ino) != self.root_identity
                or self.host['principalsByUid'].get(str(os.geteuid())) != self.actor
                or _implementation() != self.implementation):
            raise StoreError('Managed ontology merge authorization changed')

    def _checkout(self):
        ref = source._git(self.root, 'rev-parse', '--symbolic-full-name', 'HEAD', max_bytes=220).strip()
        if ref != workspace.MAIN.encode():
            raise StoreError('Managed ontology merge requires the adopted Main checkout')

    def _layers(self, policy):
        now = timestamp(self.clock())
        for layer in {task['layer'] for task in self.proposal['tasks']}:
            resource = policy.resources.get(f'profiles/{layer}.json')
            if (layer not in self.registration['layers'] or resource is None
                    or resource['kind'] != LAYER_KIND or policy.tier(resource) == 'anchor'
                    or self.actor not in policy.effective(resource['scope'], now)[0]['committers']):
                raise StoreError('Managed ontology merge requires permission to commit every changed layer')

    def start(self, proposal, policy):
        self.guard()
        self._checkout()
        self.main = source.read_branch(self.root, workspace.MAIN)
        self.proposal = proposal
        if proposal['base']['ref'] not in ('main', workspace.MAIN):
            raise StoreError('Managed ontology merge requires a Main-based proposal')
        ref = 'refs/heads/' + proposal['branch']['ref'].removeprefix('refs/heads/')
        self.branch_ref = ref
        self.branch = self._inspect_branch()
        if self.branch['state'] != 'managed':
            raise StoreError('Managed ontology merge requires verified workspace metadata')
        self.before_write(policy)
        settings = decode(self.main.sources['client.config.json'])
        if ((settings.get('authoring') or {}).get('ontology') or {}).get('commit') != 'auto':
            return None
        name, email, moment = source.publication_identity(self.registration['gitIdentities'].get(self.actor), self.clock())
        when = moment.strftime('%Y-%m-%dT%H:%M:%SZ')
        return {'GIT_AUTHOR_NAME': name, 'GIT_AUTHOR_EMAIL': email, 'GIT_AUTHOR_DATE': when,
                'GIT_COMMITTER_NAME': name, 'GIT_COMMITTER_EMAIL': email, 'GIT_COMMITTER_DATE': when}

    def _inspect_branch(self):
        def authorize(_):
            self.guard()
            return True
        return workspace.inspect_branch(self.root, self.branch_ref, well_id=self.host['wellId'],
            branch_prefix=self.registration['branchPrefix'], secret=self.secret, authorize=authorize)

    def before_write(self, policy):
        self.guard()
        self._checkout()
        if (workspace._tip(self.root, workspace.MAIN) != self.main.basis['commit']
                or _main_policy(self.root, self.main).binding != policy.binding
                or self._inspect_branch() != self.branch):
            raise StoreError('Managed ontology merge inputs changed; refresh readiness')
        require_record_access(self.root, self.main, policy, self.actor, self.clock())
        self._layers(policy)

    def before_publish(self, policy):
        # The transaction has written the new policy and schema but hasn't
        # published Main. Recheck permissions against those verified bytes.
        self.guard()
        self._checkout()
        require_record_access(self.root, self.main, policy, self.actor, self.clock())
        self._layers(policy)

    def recover(self, result, policy):
        self.guard()
        if result is None:
            return
        if (result['completedBy'] != self.actor or result['basis']['targetRef'] != workspace.MAIN
                or not result['basis']['branchRef'].startswith(self.registration['branchPrefix'])):
            raise StoreError('The managed ontology merge outcome is unavailable')
        main = source.read_branch(self.root, workspace.MAIN)
        require_record_access(self.root, main, policy, self.actor, self.clock())
