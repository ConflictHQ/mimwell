"""Governed Metric reads through the existing trusted viewer/App intersection (#551)."""
from copy import deepcopy
from pathlib import Path
import stat

from app_backend import AppDenied
from context_bundle import encode
from knowledge_policy import fingerprint
from metric_executor import MAX_RESULT_BYTES, MetricExecutionError, bind_current_metric, execute_metric
from record_sources import record_slug


def _catalog(backend, identity, current, read_current):
    current()
    graph, _boundary = backend.snapshot()
    nodes = {node['id']: node for node in graph['nodes']}
    metric = nodes.get(identity)
    if not metric or metric.get('kind') != 'Metric':
        raise AppDenied('Metric unavailable')
    data = metric.get('data', {})

    def targets(source, relation):
        return [edge['target'] for edge in graph['edges']
                if edge['source'] == source and edge['rel'] == relation]

    source_ids, entities = targets(identity, 'backed_by'), targets(identity, 'measures')
    if source_ids != ['source:' + record_slug(data.get('datasource', {}).get('id', ''))] or len(entities) != 1:
        raise AppDenied('Metric source unavailable')
    source, entity = nodes.get(source_ids[0]), nodes.get(entities[0])
    if (not source or source.get('kind') != 'Source' or not entity or entity.get('kind') != 'Entity'
            or entity.get('data', {}).get('name') != data.get('entity')):
        raise AppDenied('Metric source unavailable')
    fields = {}
    for key in targets(entity['id'], 'has_field'):
        field = nodes.get(key)
        name = field.get('data', {}).get('name') if field else None
        if not field or field.get('kind') != 'Field' or not isinstance(name, str) or name in fields:
            raise AppDenied('Metric fields unavailable')
        fields[name] = field
    if not fields:
        raise AppDenied('Metric fields unavailable')
    for relation, names in (
        ('uses_measure', [data.get('measure')]),
        ('has_dimension', [value.get('field') for value in data.get('dimensions', [])]),
        ('filterable_by', [value.get('field') for value in data.get('filters', [])]),
        ('groups_by_time', [data.get('grain', {}).get('field')]),
    ):
        linked = set(targets(identity, relation))
        if any(name not in fields or fields[name]['id'] not in linked for name in names if name is not None):
            raise AppDenied('Metric fields unavailable')
    selected = [metric, source, entity, *fields.values()]
    revisions, records = {}, []
    for node in selected:
        read_current()
        observed = backend.store.get(node['id'], backend.actor, at=backend.now)
        if not observed or not observed['record'] or observed['withheldRelations']:
            raise AppDenied('Metric record unavailable')
        backend._check_record(observed['record'])
        revisions[node['id']] = observed['revision']
        records.append(observed['record'])
        projected, _ = backend.store.contract.project(observed['record'])
        if fingerprint(projected) != fingerprint(node):
            raise AppDenied('Metric selection changed')
    return metric, source, entity, fields, fingerprint({'nodes': selected, 'revisions': revisions}), records


def execute(backend, request, *, projection_root, sources, current, read_current=None):
    if (not callable(current) or not isinstance(request, dict)
            or set(request) != {'format', 'metric', 'arguments'}
            or request['format'] != 'brain-app-metric-request/v1'
            or not isinstance(request['metric'], str) or not 1 <= len(request['metric']) <= 512
            or not isinstance(request['arguments'], dict)
            or set(request['arguments']) - {'dimensions', 'filters', 'grain', 'limit'}
            or len(encode(request)) > 65536):
        raise ValueError('Exact App Metric request required')
    if backend.store.contract.policy.principals.get(backend.actor, {}).get('kind') != 'human':
        raise AppDenied('App Metrics require the authenticated running user')
    request = deepcopy(request)
    read_current = current if read_current is None else read_current
    if not callable(read_current):
        raise ValueError('Trusted App Metric read guard required')
    authority_identity = getattr(backend.store, 'authority_file_identity', None)
    if authority_identity is None:
        raise AppDenied('App Metrics require the supported native SQLite authority identity')
    authority = {'binding': backend.store.contract.binding, 'projections': 'committed'}
    metric, source, entity, fields, basis, records = _catalog(backend, request['metric'], current, read_current)
    metric = bind_current_metric(projection_root, authority, metric)
    # A receipt belongs to this native authority, never a similarly shaped source.
    if metric['data']['governance']['authority'] != backend.store.contract.document['id']:
        raise AppDenied('Metric authority unavailable')
    database = sources.get(metric['data']['datasource']['id'])
    if not isinstance(database, str):
        raise AppDenied('Metric datasource unavailable')
    path = Path(database)
    info = path.lstat()
    identity = (info.st_dev, info.st_ino)
    if (not path.is_absolute() or path.resolve(strict=True) != path or not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1 or identity == authority_identity):
        raise AppDenied('Metric datasource unavailable')

    def guard():
        read_current()
        for record in records:
            backend._check_record(record, relations=False)
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or (info.st_dev, info.st_ino) != identity:
            raise AppDenied('Metric datasource changed')

    guard()
    result = execute_metric(metric, deepcopy(request['arguments']), entity=entity['data']['name'], fields=fields,
                            source_node=source['id'], database=database, projection_root=projection_root,
                            authority=authority, read_guard=guard)
    def release():
        guard()
        latest, _source, _entity, _fields, current_basis, _records = _catalog(
            backend, request['metric'], current, read_current)
        latest = bind_current_metric(projection_root, authority, latest)
        if basis != current_basis or fingerprint(latest) != fingerprint(metric):
            raise AppDenied('Metric changed before release')
        guard()

    release()
    output = {'format': 'brain-app-metric-result/v1', 'metric': result['metric'],
              'governanceRevision': result['revision'], 'arguments': deepcopy(request['arguments']),
              'unit': result['unit'], 'displayFormat': result['format'], 'rows': result['rows']}
    if len(encode(output)) > MAX_RESULT_BYTES:
        raise MetricExecutionError('App Metric result exceeds the canonical byte limit')
    guard()
    return output, release
