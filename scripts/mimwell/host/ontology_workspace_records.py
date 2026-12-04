"""Read adopted records in a managed ontology workspace.

Main authorizes the collection, paths and markings. Candidate declarations
can add restrictions and evaluate visible records; they provide no data source.
"""
import re

import access_gate
import kind_map
import markings
import object_sets
from context_host import decode
from knowledge_policy import fingerprint
from knowledge_store import StoreError, adopted_authority, context_records, contract_binding, resolve_store_dsn
from native_collection_browser import browse, validate_arguments as validate_page
from native_inspection import inspection_budget
from ontology import OntologyError, Registry
from operation_backend import select_backend
from mimwell.compile import ontology_source_branch as source, ontology_workspace as workspace

OPERATION = 'ontology.branch.records'
ARGUMENTS = ('branch', 'expectedBranchCommit', 'expectedMainCommit', 'expectedPolicySha256',
             'collection', 'limit', 'cursor')


def validate_arguments(args):
    if (source._branch_ref(args['branch']) != args['branch']
            or any(not isinstance(args[key], str) or not workspace.SHA.fullmatch(args[key])
                   for key in ('expectedMainCommit', 'expectedBranchCommit'))
            or not isinstance(args['expectedPolicySha256'], str)
            or not re.fullmatch(r'[a-f0-9]{64}', args['expectedPolicySha256'])):
        raise StoreError('Invalid branch record basis')
    page = {k: args[k] for k in ('collection', 'limit', 'cursor')}
    if page['collection'] is None:
        if page['cursor'] is not None:
            raise StoreError('Choose a collection before paging')
        page['collection'] = 'collection-list'
    validate_page('collection.browse', page)
    if page['limit'] > 25:
        raise StoreError('Branch record pages are limited to 25 rows')


def run(root, args, *, actor, binding, selected, authority, main, policy, clock, guard, complete, options):
    from knowledge_operations import private_store_path

    reference = args['branch']
    if (args['expectedMainCommit'] != main.basis['commit']
            or args['expectedPolicySha256'] != policy.binding['sha256']):
        raise StoreError('Workspace basis changed; refresh the branch')
    inspected = workspace.inspect_sources(root, reference, actor=actor, now=clock(), policy=policy,
                                          editable_layers=binding['layers'], **options)
    branch = inspected['branch']
    if branch['state'] not in ('main', 'managed') or branch['commit'] != args['expectedBranchCommit']:
        raise StoreError('Select the current revision of a managed branch or Main')
    settings = decode(main.sources['client.config.json'])
    adoption = adopted_authority(settings)
    result = {'format': 'ontology-workspace-records/v1', 'branch': reference, 'branchCommit': branch['commit'],
              'mainCommit': main.basis['commit'], 'policySha256': policy.binding['sha256'],
              'collection': args['collection'], 'collections': [], 'rows': [], 'nextCursor': None, 'asOf': None}

    def current():
        guard()
        if workspace._tip(root, reference) != branch['commit']:
            raise StoreError('Workspace branch changed; refresh the branch')

    if adoption is None:
        current()
        raw = complete({**result, 'state': 'no-authority'})
        current()
        return raw
    if adoption['binding'] != selected['binding'] or 'connection' in selected:
        raise StoreError('The registered workspace authority does not match an adopted SQLite authority')
    dsn = resolve_store_dsn(settings, adoption['store'])
    adapter, target, _, _, backend_current = select_backend(root, selected)
    if private_store_path(root, dsn) != target:
        raise StoreError('The workspace authority path differs from Main')
    candidate = Registry(decode(inspected['sources']['ontologyWire'].encode('utf-8')))
    gate = access_gate.Gate(settings.get('access'))
    reader = object_sets.Reader(clearance=gate.clearance_for(actor), email=actor, gate=gate)
    candidate_kinds = kind_map.by_node_kind(candidate.declaration)
    first_at = clock()
    store = adapter(target, expected_binding=selected['binding'], readonly=True)
    try:
        if (store.contract.authority != adoption['store'] or store.contract.policy.binding != policy.binding
                or store.contract.registry.binding()['sha256'] != policy.binding['ontologySha256']):
            raise StoreError('The adopted record authority and Main policy differ')
        main_kinds = kind_map.by_node_kind(store.contract.registry.declaration)

        def observe(at):
            collections = [{'id': key, 'kind': row['kind'], 'title': candidate.kinds[row['kind']].get('title', row['kind'])}
                           for key, row in sorted(store.contract.collections.items())
                           if row['kind'] in candidate.kinds and store.contract.can_read(key, actor, at)]
            if args['collection'] is None:
                return {**result, 'state': 'ready', 'collections': collections}
            if args['collection'] not in {item['id'] for item in collections}:
                raise StoreError('The selected collection is unavailable on this branch')

            def visible(node):
                if markings.record_hidden(node, reader.clearance):
                    return None
                key = kind_map.fold(node['kind'])
                return object_sets.readable_record(node, reader, [*main_kinds.get(key, ()), *candidate_kinds.get(key, ())])

            def project(record, row):
                node, edges = store.contract.project(record)
                view = visible(node)
                if view is None:
                    return None
                state = 'limited' if view != node else 'valid'
                finding = None
                if state == 'valid':
                    try:
                        if record['kind'] not in candidate.semantic_kinds(view):
                            raise OntologyError('Candidate kind mapping changed')
                        candidate.validate_records([view], [])
                    except OntologyError as error:
                        state = 'invalid'
                        finding = str(error).removeprefix('node[0]/')[:500]
                related = []
                for edge in edges:
                    declaration = candidate.edges.get(edge['rel'])
                    if not declaration or declaration.get('domain') and record['kind'] not in declaration['domain']:
                        continue
                    observed = store.get(edge['target'], actor, at=at)
                    target_record = observed and observed['record']
                    if not target_record or not context_records(store.contract, [target_record], at=at):
                        continue
                    if declaration.get('range') and target_record['kind'] not in declaration['range']:
                        continue
                    target, _ = store.contract.project(target_record)
                    if visible(target) is None or not gate.filter_graph({'nodes': [node, target], 'edges': [edge]}, actor)['edges']:
                        continue
                    related.append({'type': edge['rel'], 'target': edge['target']})
                return {'record': row['record'], 'revision': row['revision'], 'title': view.get('title'),
                        'data': view.get('data', {}), 'validation': state, 'finding': finding, 'relations': related}

            page = browse(store, {k: args[k] for k in ('collection', 'limit', 'cursor')}, actor=actor,
                          at=at, as_of=first_at, project=project,
                          registration=fingerprint({'authority': authority, 'registration': selected,
                              'branch': reference, 'branchCommit': branch['commit'], 'mainCommit': main.basis['commit']}))
            return {**result, 'state': 'ready', 'rows': page['rows'], 'nextCursor': page['nextCursor'], 'asOf': page['asOf']}

        with store.request_transaction(write=False), inspection_budget(store):
            store._read_state()
            if contract_binding(decode(store._meta('bundle'))) != store.contract.binding:
                raise StoreError('The workspace authority contract changed before the read')
            current()
            native = observe(first_at)
            raw = complete(native)
            if observe(clock()) != native:
                raise StoreError('The workspace record result is no longer releasable')
            current()
            if private_store_path(root, resolve_store_dsn(settings, adoption['store'])) != target:
                raise StoreError('The adopted workspace connection changed')
            backend_current()
        return raw
    finally:
        store.close()
