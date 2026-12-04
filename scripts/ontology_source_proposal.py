"""Operator-only versioned source proposal; no native/file authority adoption.

Registry definitions are source declarations. Ordinary Term/glossary records use
those records' own canonical writers instead. This builder writes a fresh private
proposal outside the inspected root; normal source Git review/apply remains an
explicit operator action, never inferred from this artifact or caller claims.
"""
from copy import deepcopy
import difflib
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat

from context_host import decode
from ontology import Registry
from brain_upgrade import OBLIGATIONS
from stable_read import StableReadError, read_stable
from stable_read import _identity as _identity

MAX_FILE = 1024 * 1024
MAX_TOTAL = 4 * 1024 * 1024
MAX_INTENT = 128 * 1024
ROOT = Path(__file__).resolve().parents[1]
VALIDATION_PATHS = ('scripts/ontology_source_proposal.py', 'scripts/stable_read.py', 'scripts/compose-schema.py', 'scripts/ontology.py', 'scripts/json_numbers.py',
                    'scripts/context_host.py', 'scripts/brain_upgrade.py',
                    'scripts/ontology-propose.py', 'scripts/ontology_git.py', 'scripts/check-properties.py',
                    'scripts/markings.py', 'schemas/kind-properties.schema.json',
                    'schemas/brain-node.schema.json', 'schemas/brain-edge.schema.json',
                    'schemas/brain-envelope.schema.json', 'schemas/evidence.schema.json')
KIND_FIELDS = frozenset(('title', 'description', 'class', 'source', 'mutability', 'node', 'idPrefixes', 'page',
                        'artifact', 'storage', 'adapter', 'payloadSchema', 'properties', 'marking', 'markings',
                        'clock', 'outcome', 'durability'))


class SourceProposalError(ValueError):
    pass


def _require(value, message):
    if not value:
        raise SourceProposalError(message)


def _stable(path, cap=MAX_FILE, *, trusted=False):
    try:
        return read_stable(path, cap=cap, trusted=trusted)
    except StableReadError as error:
        raise SourceProposalError(str(error)) from error


def _composer():
    # Trusted installed engine code only; never import a module from inspected root.
    path = ROOT / 'scripts/compose-schema.py'
    spec = importlib.util.spec_from_file_location('_mimwell_ontology_source_composer', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _installed_script(name):
    spec = importlib.util.spec_from_file_location('_mimwell_source_' + name.replace('-', '_'), ROOT / 'scripts' / name)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _text(value, bound=2000):
    return isinstance(value, str) and bool(value.strip()) and len(value) <= bound


def _revision(value):
    _require(isinstance(value, str) and re.fullmatch(r'(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)', value),
             'An exact source semantic revision is required')
    return tuple(int(part) for part in value.split('.'))


def _spans(text):
    """Bounded syntax spans only. Source validation is the canonical JSON decoder."""
    decoder = json.JSONDecoder()
    count = 0

    def whitespace(index):
        while index < len(text) and text[index] in ' \r\n\t':
            index += 1
        return index

    def node(index, depth=0):
        nonlocal count
        index = whitespace(index)
        count += 1
        _require(depth <= 64 and count <= 32768, 'Source syntax exceeds proposal bound')
        result = {'start': index}
        if text[index] == '{':
            props = {}
            current = whitespace(index + 1)
            while text[current] != '}':
                key, after = decoder.raw_decode(text, current)
                _require(isinstance(key, str), 'Invalid source object')
                colon = whitespace(after)
                _require(text[colon] == ':', 'Invalid source object')
                child = node(colon + 1, depth + 1)
                props[key] = child
                current = whitespace(child['end'])
                if text[current] == '}':
                    break
                _require(text[current] == ',', 'Invalid source object')
                current = whitespace(current + 1)
            result.update(properties=props, end=current + 1)
        elif text[index] == '[':
            items = []
            current = whitespace(index + 1)
            while text[current] != ']':
                child = node(current, depth + 1)
                items.append(child)
                current = whitespace(child['end'])
                if text[current] == ']':
                    break
                _require(text[current] == ',', 'Invalid source array')
                current = whitespace(current + 1)
            result.update(items=items, end=current + 1)
        else:
            _, end = decoder.raw_decode(text, index)
            result['end'] = end
        return result

    root = node(0)
    _require(not text[root['end']:].strip(), 'Trailing source content')
    return root


def kind_editing_options(documents, raws, names, registry, patchable):
    """Native source lineage and exact selected field literals, without client inference."""
    texts = {name: raws[name].decode('utf-8') for name in names}
    trees = {name: _spans(texts[name]) for name in names}

    def fields(name, node):
        return {key: texts[name][value['start']:value['end']] for key, value in node.get('properties', {}).items()
                if key in KIND_FIELDS}

    owners = {}
    for name in names:
        nodes = trees[name]['properties'].get('kinds', {}).get('items', [])
        for index, kind in enumerate(documents[name].get('kinds') or []):
            owners[kind['id']] = (name, index, nodes[index])
    rows = []
    for identity, kind in registry.kinds.items():
        owner, index, node = owners[identity]
        own_fields = fields(owner, node)
        effective = dict(own_fields)
        patches = {}
        for name in names[1:]:
            patch = trees[name]['properties'].get('patches', {}).get('properties', {}).get(identity)
            if patch is not None:
                patches[name] = fields(name, patch)
                effective.update(patches[name])
        targets = []
        for name in names:
            if name == owner:
                targets.append({'layer': name, 'mode': 'declaration', 'fields': sorted(KIND_FIELDS),
                    'supportedChanges': ['patch-kind', 'deprecate-kind'], 'fieldWires': own_fields})
            elif names.index(owner) < names.index(name):
                targets.append({'layer': name, 'mode': 'overlay', 'fields': list(patchable),
                    'supportedChanges': ['patch-kind'], 'fieldWires': patches.get(name, {})})
        deprecated = node.get('properties', {}).get('deprecated')
        rows.append({'id': identity, 'title': kind.get('title') if isinstance(kind.get('title'), str) else identity,
            'ownerLayer': owner, 'ownerIndex': index, 'identityConvention': registry.id_conventions[identity],
            'fieldWires': effective, 'targets': targets,
            'deprecatedWire': texts[owner][deprecated['start']:deprecated['end']] if deprecated else None})
    return {'format': 'ontology-kind-source-editing/v1', 'kinds': rows}


def _patch_source(raw, candidate, append, revision, replacements=None, literal_values=None):
    """Change only selected syntax spans; preserve opaque unrelated JSON bytes."""
    text = raw.decode('utf-8')
    tree = _spans(text)
    rev = tree['properties']['revision']
    edits = [(rev['start'], rev['end'], json.dumps(revision))]
    insertions = {}
    ancestors = {}
    literal_values = literal_values or {}

    def encode(value, path):
        if path in literal_values:
            return literal_values[path]
        if any(key[:len(path)] == path for key in literal_values):
            if isinstance(value, dict):
                return '{' + ','.join(json.dumps(key, ensure_ascii=False) + ':' + encode(child, (*path, key))
                                      for key, child in value.items()) + '}'
            if isinstance(value, list):
                return '[' + ','.join(encode(child, (*path, index)) for index, child in enumerate(value)) + ']'
        return json.dumps(value, ensure_ascii=False, allow_nan=False)

    def locate(path):
        at, data = tree, candidate
        for step, part in enumerate(path):
            children = at.get('items') if isinstance(part, int) else at.get('properties', {})
            exists = (isinstance(children, list) and 0 <= part < len(children)
                      if isinstance(part, int) else part in children)
            if not exists:
                if 'properties' not in at and text[at['start']:at['end']] == 'null' and isinstance(data, dict):
                    ancestors[at['start'], at['end']] = encode(data, path[:step])
                    return None
                _require(not isinstance(part, int) and 'properties' in at, 'Unsupported insertion path')
                value = data[part]
                insertions.setdefault(at['end'] - 1, {'count': len(at['properties']), 'rows': []})['rows'].append((part, value, path[:step + 1]))
                return None
            at = children[part]
            data = data[part]
        return at

    for path, values in append.items():
        at = locate(path)
        if at is not None:
            _require('items' in at, 'Proposal target is not an array')
            encoded = ','.join(encode(value, (*path, len(at['items']) + index)) for index, value in enumerate(values))
            edits.append((at['end'] - 1, at['end'] - 1, (',' if at['items'] else '') + encoded))
    for path, value in (replacements or {}).items():
        at = locate(path)
        if at is not None:
            edits.append((at['start'], at['end'], encode(value, path)))
    for position, item in insertions.items():
        # Multiple missing id-convention children may share their first missing ancestor.
        unique = {key: (value, path) for key, value, path in item['rows']}
        content = ','.join(json.dumps(key) + ':' + encode(value, path)
                           for key, (value, path) in unique.items())
        edits.append((position, position, (',' if item['count'] else '') + content))
    edits.extend((start, end, value) for (start, end), value in ancestors.items())
    for start, end, replacement in sorted(edits, reverse=True):
        text = text[:start] + replacement + text[end:]
    result = text.encode('utf-8')
    _require(decode(result) == candidate and len(result) <= MAX_FILE, 'Proposed source mismatch or size limit')
    return result


def prepare(root, layer, intent, next_revision):
    """Validate typed definitions and return a source-bound proposal, not approval."""
    propose = _installed_script('ontology-propose.py')

    def exact_json(raw):
        decode(raw)
        return json.loads(raw, parse_float=propose.SourceDecimal)

    intent_wire = intent if isinstance(intent, str) else None
    if intent_wire is not None:
        _require(len(intent_wire.encode('utf-8')) <= MAX_INTENT, 'Source intent exceeds bound')
        intent = exact_json(intent_wire.encode('utf-8'))
    root = Path(root).absolute()
    _require(root.resolve(strict=True) == root, 'Inspected root must be normalized and nonsymlinked')
    _require(isinstance(intent, dict) and set(intent) == {
        'format', 'expectedOntologySha256', 'changes', 'reason', 'evidence'}, 'Unexpected source intent fields')
    _require(intent['format'] == 'ontology-source-intent/v1' and _text(intent['reason']) and
             isinstance(intent['evidence'], list) and 1 <= len(intent['evidence']) <= 32 and
             all(_text(value) for value in intent['evidence']), 'Bounded intent/reason/evidence required')
    _require(len(json.dumps(intent, ensure_ascii=False, allow_nan=False).encode()) <= MAX_INTENT,
             'Source intent exceeds bound')
    config_raw, config_pin = _stable(root / 'client.config.json')
    config = decode(config_raw)
    profile = config.get('profile')
    _require(isinstance(profile, dict), 'Use the existing explicit manual source workflow for an uncomposed registry')
    base, overlays = profile.get('base', 'core'), profile.get('overlays', [])
    _require(isinstance(overlays, list) and 1 <= len(overlays) <= 31, 'Select actual composed source layers first')
    names = [base, *overlays]
    _require(len(names) == len(set(names)) and all(isinstance(name, str) and
             re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}', name) for name in names) and layer in names,
             'Source layer is not in the actual composition')
    documents, raws, pins = {}, {}, {'client.config.json': config_pin}
    total = len(config_raw)
    for name in names:
        relative = 'profiles/' + name + '.json'
        raw, row = _stable(root / relative)
        total += len(raw)
        _require(total <= MAX_TOTAL, 'Source closure exceeds four MiB')
        document = exact_json(raw)
        _require(isinstance(document, dict) and document.get('overlay') == name, 'Invalid selected source layer')
        documents[name], raws[name], pins[relative] = document, raw, row
    validation = {}
    for name in VALIDATION_PATHS:
        _, validation[name] = _stable(ROOT / name, trusted=True)
    composer = _composer()
    try:
        before = composer.compose(base, overlays, _load_layer=lambda name: deepcopy(documents[name]))
    except composer.CompositionError as exc:
        raise SourceProposalError(str(exc)) from None
    registry = Registry(before)
    _require(intent['expectedOntologySha256'] == registry.binding()['sha256'], 'Ontology source changed')
    original = documents[layer]
    original_revision, revision = _revision(original.get('revision')), _revision(next_revision)
    _require(revision > original_revision, 'A newer source semantic revision is required')
    changes = intent['changes']
    _require(isinstance(changes, list) and 1 <= len(changes) <= 64, 'Expected bounded typed source changes')
    candidate = deepcopy(original)
    candidate['revision'] = next_revision
    append = {}
    replacements, changed_kinds, literal_values = {}, set(), {}
    change_nodes = _spans(intent_wire)['properties']['changes']['items'] if intent_wire is not None else []
    owners = {kind['id']: (name, index) for name, document in documents.items()
              for index, kind in enumerate(document.get('kinds', []))}

    def change_kind(identity, fields, *, deprecate=False, field_nodes=None):
        _require(isinstance(identity, str) and identity in registry.kinds and identity in owners,
                 'Select an existing declared kind')
        owner, index = owners[identity]
        if owner == layer:
            path = ('kinds', index)
            row = candidate['kinds'][index]
        else:
            _require(not deprecate, 'Select the source layer that actually owns this kind')
            _require(names.index(owner) < names.index(layer) and set(fields) <= set(composer.PATCHABLE),
                     'Only native patchable fields on a kind from an earlier layer may be changed here')
            path = ('patches', identity)
            if candidate.get('patches') is None:
                candidate['patches'] = {}
            row = candidate.setdefault('patches', {}).setdefault(identity, {})
        for key, value in fields.items():
            selected = (*path, key)
            _require(selected not in replacements, 'A source intent repeats a kind field')
            replacements[selected] = deepcopy(value)
            if field_nodes is not None:
                node = field_nodes[key]
                literal_values[selected] = intent_wire[node['start']:node['end']]
            row[key] = deepcopy(value)
        changed_kinds.add(identity)

    def preserve_literal(key, path):
        if intent_wire is not None:
            node = change_nodes[change_index]['properties'][key]
            literal_values[path] = intent_wire[node['start']:node['end']]

    for change_index, change in enumerate(changes):
        _require(isinstance(change, dict), 'Invalid typed source change')
        if change.get('op') == 'add-term':
            _require(set(change) == {'op', 'term'} and isinstance(change['term'], dict), 'Invalid term proposal')
            term = deepcopy(change['term'])
            _require(set(term) <= {'id', 'scheme', 'label', 'definition', 'aliases', 'broader'} and
                     all(_text(term.get(key)) for key in ('id', 'scheme', 'label', 'definition')) and
                     term['id'] not in registry.terms, 'New term requires a fresh identity and definition')
            candidate.setdefault('taxonomy', []).append(term)
            append.setdefault(('taxonomy',), []).append(term)
            preserve_literal('term', ('taxonomy', len(candidate['taxonomy']) - 1))
        elif change.get('op') == 'add-aliases':
            _require(set(change) == {'op', 'term', 'aliases'} and isinstance(change['aliases'], list) and
                     1 <= len(change['aliases']) <= 64 and all(_text(value) for value in change['aliases']),
                     'Invalid alias proposal')
            terms = original.get('taxonomy', [])
            indices = [i for i, row in enumerate(terms) if row.get('id') == change['term']]
            _require(len(indices) == 1, 'Select the source layer that actually owns this term')
            index = indices[0]
            aliases = candidate['taxonomy'][index].setdefault('aliases', [])
            _require(not set(aliases) & set(change['aliases']) and len(set(change['aliases'])) == len(change['aliases']),
                     'Alias proposal repeats existing values')
            aliases.extend(change['aliases'])
            append.setdefault(('taxonomy', index, 'aliases'), []).extend(change['aliases'])
        elif change.get('op') == 'add-kind':
            _require(set(change) == {'op', 'kind', 'idConvention'} and isinstance(change['kind'], dict),
                     'Invalid kind proposal')
            kind = deepcopy(change['kind'])
            _require(_text(kind.get('id')) and re.fullmatch(r'[a-z][a-z0-9_-]*(?:\.[a-z][a-z0-9_-]*)+', kind['id']) and
                     kind['id'] not in registry.kinds and isinstance(kind.get('payloadSchema'), (dict, bool)) and
                     change['idConvention'] in before['contract']['idConventions'],
                     'New kinds require a fresh namespaced identity, actual payload schema and declared identity convention')
            candidate.setdefault('kinds', []).append(kind)
            append.setdefault(('kinds',), []).append(kind)
            preserve_literal('kind', ('kinds', len(candidate['kinds']) - 1))
            candidate.setdefault('idConventions', {}).setdefault(change['idConvention'], []).append(kind['id'])
            append.setdefault(('idConventions', change['idConvention']), []).append(kind['id'])
        elif change.get('op') == 'add-edge':
            _require(set(change) == {'op', 'edge'} and isinstance(change['edge'], dict), 'Invalid edge proposal')
            edge = deepcopy(change['edge'])
            _require(_text(edge.get('id')) and re.fullmatch(r'[a-z][a-z0-9_-]*(?:\.[a-z][a-z0-9_-]*)+', edge['id']) and
                     edge['id'] not in registry.edges and all(isinstance(edge.get(side), list) and edge[side]
                     for side in ('domain', 'range')), 'New relations require a fresh namespaced id and explicit domain/range')
            candidate.setdefault('edges', []).append(edge)
            append.setdefault(('edges',), []).append(edge)
            preserve_literal('edge', ('edges', len(candidate['edges']) - 1))
        elif change.get('op') == 'patch-kind':
            fields = change.get('fields')
            _require(set(change) == {'op', 'kind', 'fields'} and isinstance(fields, dict) and fields
                     and set(fields) <= KIND_FIELDS, 'Invalid or unsupported kind fields')
            _require(all(_text(fields[key]) for key in ('title', 'description') if key in fields),
                     'Kind title and description must be non-empty text')
            _require('payloadSchema' not in fields or isinstance(fields['payloadSchema'], (dict, bool)),
                     'Kind payloadSchema must be an object or boolean schema')
            change_kind(change['kind'], fields, field_nodes=(
                change_nodes[change_index]['properties']['fields']['properties'] if intent_wire is not None else None))
        elif change.get('op') == 'deprecate-kind':
            _require(set(change) == {'op', 'kind', 'since', 'replacedBy'} and
                     (change['replacedBy'] is None or _text(change['replacedBy'])), 'Invalid kind deprecation')
            _revision(change['since'])
            change_kind(change['kind'], {'deprecated': {'since': change['since'], 'replacedBy': change['replacedBy']}},
                        deprecate=True)
        else:
            raise SourceProposalError('Unsupported source change; removals and identity convention migrations use the full upgrade workflow')
    updated = {**documents, layer: candidate}
    try:
        after = composer.compose(base, overlays, _load_layer=lambda name: deepcopy(updated[name]))
    except composer.CompositionError as exc:
        raise SourceProposalError(str(exc)) from None
    try:
        target = Registry(after)
        property_errors = _installed_script('check-properties.py').check(after)
        _require(not property_errors, 'Invalid typed properties: ' + '; '.join(property_errors[:5]))
    except (ValueError, TypeError, KeyError) as exc:
        raise SourceProposalError(str(exc)) from None
    for category in ('kinds', 'edges'):
        old_rows, new_rows = getattr(registry, category), getattr(target, category)
        _require(all(key in new_rows and (category == 'kinds' and key in changed_kinds or value == new_rows[key])
                     for key, value in old_rows.items()), 'Untargeted declarations must remain unchanged')
    _require(all(target.id_conventions[key] == value for key, value in registry.id_conventions.items()),
             'Existing identity conventions must remain unchanged')
    for identity, value in registry.terms.items():
        observed = target.terms[identity]
        _require({k: v for k, v in value.items() if k != 'aliases'} ==
                 {k: v for k, v in observed.items() if k != 'aliases'} and
                 set(value.get('aliases', [])) <= set(observed.get('aliases', [])),
                 'Existing term identity/meaning cannot be rewritten by this additive proposal')
    tasks = propose.diff_registries(
        {'composed': before, 'layers': documents}, {'composed': after, 'layers': updated})
    _require(tasks, 'The source intent makes no effective definition changes')
    rank = {'patch': 0, 'minor': 1, 'major': 2}
    change_class = max((task['semver']['class'] for task in tasks), key=rank.get)
    sufficient = (revision[0] > original_revision[0] if change_class == 'major' else
                  revision[:2] > original_revision[:2] if change_class == 'minor' else revision > original_revision)
    _require(sufficient, 'A native ' + change_class + ' change requires a newer ' + change_class +
             (' or major source revision' if change_class == 'minor' else ' source revision'))
    proposed_raw = _patch_source(raws[layer], candidate, append, next_revision, replacements, literal_values)
    relative = 'profiles/' + layer + '.json'
    diff = []
    for line in difflib.unified_diff(raws[layer].decode().splitlines(True), proposed_raw.decode().splitlines(True),
                                     fromfile='a/' + relative, tofile='b/' + relative):
        diff.append(line if line.endswith('\n') else line + '\n\\ No newline at end of file\n')
    report = {'format': 'ontology-source-proposal/v1', 'sourceLayer': layer, 'sourcePath': relative,
              'nextSourceRevision': next_revision,
              'sourcePins': pins, 'validationPins': validation, 'beforeOntology': registry.binding(), 'afterOntology': target.binding(),
              'candidateSha256': hashlib.sha256(proposed_raw).hexdigest(),
              'patchSha256': hashlib.sha256(''.join(diff).encode()).hexdigest(),
              'originalIntent': deepcopy(intent),
              'intentSha256': hashlib.sha256(json.dumps(intent, sort_keys=True, separators=(',', ':'),
                                                       ensure_ascii=False, allow_nan=False).encode()).hexdigest(),
              'reason': intent['reason'], 'evidenceClaims': intent['evidence'],
              'changeClass': change_class,
              'requiredReview': sorted(set(OBLIGATIONS['ontologyLayer'] + OBLIGATIONS['term'] +
                                          OBLIGATIONS['kind'] + OBLIGATIONS['edge'])),
              'compatibility': ('native ' + change_class + ' source structural validation only' if changed_kinds else
                                'additive structural validation only') +
                               '; actual records/policy/consumers require separate conformance',
              'writer': 'normal-source-Git-review-workflow', 'approval': None, 'adopted': False,
              'nativeMutations': False, 'ordinaryTermRecords': 'use their declared record/file writer; not this Registry-definition route'}
    verify_current(root, report)
    return report, proposed_raw, ''.join(diff).encode()


def verify_current(root, proposal):
    for relative, expected in proposal['sourcePins'].items():
        _require(relative == 'client.config.json' or re.fullmatch(r'profiles/[A-Za-z0-9][A-Za-z0-9._-]{0,63}\.json', relative),
                 'Invalid source pin path')
        _, actual = _stable(Path(root) / relative)
        _require(actual == expected, 'Source changed before operator handoff: ' + relative)
    for relative, expected in proposal['validationPins'].items():
        _require(relative in VALIDATION_PATHS, 'Invalid validation pin')
        _, actual = _stable(ROOT / relative, trusted=True)
        _require(actual == expected, 'Trusted validation implementation changed')


def write_proposal(root, output, report, candidate, patch):
    """New private files only; no source mutation or claimed human approval."""
    root, output = Path(root).absolute(), Path(output).absolute()
    _require(not output.is_relative_to(root), 'Proposal output must be outside inspected source root')
    _require(hashlib.sha256(candidate).hexdigest() == report['candidateSha256'] and
             hashlib.sha256(patch).hexdigest() == report['patchSha256'], 'Proposal payload changed')
    verify_current(root, report)
    # Explicit output parent is existing; no symlink parent traversal.
    _require(output.parent.resolve(strict=True) == output.parent, 'Proposal parent cannot follow symlinks')
    os.mkdir(output, 0o700)
    directory = os.open(output, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    directory_identity = (os.fstat(directory).st_dev, os.fstat(directory).st_ino)
    try:
        for name, raw in [('candidate.json', candidate), ('source.patch', patch),
                          ('proposal.json', (json.dumps(report, indent=2, ensure_ascii=False, allow_nan=False) + '\n').encode())]:
            _require(len(raw) <= MAX_TOTAL, 'Proposal artifact exceeds bound')
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory)
            with os.fdopen(fd, 'wb') as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            observed, info = _stable(output / name, cap=MAX_TOTAL)
            named = output.lstat()
            _require(observed == raw and info['mode'] == 0o600 and stat.S_ISDIR(named.st_mode) and
                     (named.st_dev, named.st_ino) == directory_identity, 'Private proposal readback/identity failed')
        os.fsync(directory)
    finally:
        os.close(directory)
    verify_current(root, report)
    named = output.lstat()
    _require(stat.S_ISDIR(named.st_mode) and stat.S_IMODE(named.st_mode) == 0o700 and
             named.st_uid == os.geteuid() and (named.st_dev, named.st_ino) == directory_identity,
             'Proposal directory identity changed before handoff')
    return {'format': 'ontology-source-handoff/v1', 'output': str(output), 'sourcePath': report['sourcePath'],
            'candidateSha256': report['candidateSha256'], 'patchSha256': report['patchSha256'],
            'sourceUnchanged': True, 'approval': None, 'adopted': False,
            'instruction': 'Inspect exact source.patch, obtain normal source-owner review, use ordinary Git apply/check in the source feature workflow, recompose/validate/compare, then explicitly adopt only through the qualified authority upgrade workflow.'}
