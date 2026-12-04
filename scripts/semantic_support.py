"""Source-bound admission for semantic discovery, independent of ranking scores.

The host must qualify its query-conditioned assessor and frozen calibration before
selecting it. This module bundles no reader/model, proves no empirical quality,
and grants no record access or production approval. Bindings identify the host's
immutable implementation/policy/evidence; a digest alone does not qualify them.
"""
from contextlib import contextmanager
from contextvars import ContextVar
from copy import deepcopy
import math
import re

import marking_release
import markings
from context_access import record_paths
from context_bundle import ContextError, encode
from semantic_chunks import MAX_CHUNKS, MAX_SOURCE_BYTES, copy_chunk, digest


TASK = 'query-conditioned-source-support/v1'
BATCH_CHUNKS = 8
MAX_BATCH_BYTES = 2 * MAX_SOURCE_BYTES + 65536
MAX_SPAN_CHARS = 4096
HEX = re.compile(r'[0-9a-f]{64}\Z')
REVISION = re.compile(r'(?:[0-9a-f]{40}|[0-9a-f]{64})\Z')


def closed(value, fields):
    if type(value) is not dict or len(value) != len(fields) or set(value) != set(fields):
        raise ContextError('Invalid source-support assessment')


def effective_marking(node, field, decls):
    """The least level that may read `field` of `node` under the engine's release policy: the
    record marking, the kind's default marking and its `markings` and property entries, as
    marking_release applies them. A field no level keeps counts as the most restrictive."""
    for level in markings.MARKINGS:
        if field in marking_release._cut(node, decls, level):
            return level
    return markings.MOST_RESTRICTIVE


class SourceSupport:
    """One trusted assessor, not selected through a discovery request.

    ``assess`` receives only copied, authorized chunks and observed revision/
    digest pins. It must assess the complete query (question or keyword fragment)
    against every supplied chunk and return a source span, not an LLM probability.
    Empirical calibration, language/task coverage and bounded model execution are
    requirements of the real host adapter; none is supplied or approved here.
    """

    def __init__(self, assessor):
        binding = getattr(assessor, 'binding', None)
        closed(binding, ('id', 'revision', 'task', 'policySha256', 'calibrationSha256'))
        if (not isinstance(binding['id'], str) or not 1 <= len(binding['id']) <= 256
                or binding['task'] != TASK or not callable(getattr(assessor, 'assess', None))
                or not isinstance(binding['revision'], str) or not REVISION.fullmatch(binding['revision'])
                or any(not isinstance(binding[key], str) or not HEX.fullmatch(binding[key])
                       for key in ('policySha256', 'calibrationSha256'))):
            raise ContextError('Source-support assessor is unavailable or unbound')
        self._assessor = assessor
        self._binding = deepcopy(binding)
        self._selection = ContextVar("source-support-prepared-selection", default=None)

    @property
    def prepares_ranking(self):
        return (getattr(self._assessor, 'preparation_protocol', None) == 'source-ranked-candidates/v1'
                and callable(getattr(self._assessor, 'prepare', None)))

    @contextmanager
    def prepared(self, nodes, ranked_chunks, query, *, revision, basis, principal, record_ranks=None,
                 marking_schema=None):
        """Offer only source-checked, authorized ranked chunks to a host preparer."""
        if not self.prepares_ranking or any(node['id'] == query for node in nodes):
            yield
            return
        if (type(ranked_chunks) is not list or len(ranked_chunks) > MAX_CHUNKS
                or encode(getattr(self._assessor, 'binding', None)) != encode(self._binding)):
            raise ContextError('Source-support preparation is unavailable')
        decls = marking_release.declarations(marking_schema)
        by_id = {node['id']: node for node in nodes}
        hashes = {identity: digest(node) for identity, node in by_id.items()}
        candidates, seen = [], set()
        for row in ranked_chunks:
            closed(row, ('recordId', 'cosine', 'chunk'))
            if (row['recordId'] not in by_id or type(row['cosine']) not in (int, float)
                    or not math.isfinite(row['cosine'])):
                raise ContextError('Source-support ranked material is invalid')
            chunk = self._chunk(by_id[row['recordId']], row['chunk'], hashes[row['recordId']])
            if chunk['id'] in seen:
                raise ContextError('Source-support ranked chunks are ambiguous')
            seen.add(chunk['id'])
            candidates.append({'chunkId': chunk['id'], 'recordId': chunk['recordId'],
                'recordSha256': chunk['recordSha256'], 'snapshot': revision,
                'locator': dict(chunk['locator']), 'text': chunk['text'], 'cosine': row['cosine'],
                'recordRank': (record_ranks or {}).get(chunk['recordId'], len(by_id) + 1),
                'recordTitle': by_id[chunk['recordId']].get('title', ''),
                'marking': effective_marking(by_id[chunk['recordId']], chunk['locator']['field'], decls)})
        if len(encode(candidates)) > MAX_BATCH_BYTES:
            raise ContextError('Source-support preparation exceeds its bound')
        with self._assessor.prepare(query=query, principal=principal, basis_sha256=digest(basis),
                                    snapshot=revision, candidates=candidates) as selected:
            if encode(getattr(self._assessor, 'binding', None)) != encode(self._binding):
                raise ContextError('Source-support assessor binding changed')
            token = None
            if selected is not None:
                if (type(selected) not in (list, tuple) or len(selected) > MAX_CHUNKS
                        or any(not isinstance(identity, str) for identity in selected)
                        or len(set(selected)) != len(selected) or not set(selected) <= seen):
                    raise ContextError('Source-support prepared selection is invalid')
                originals = {identity: [] for identity in by_id}
                for row in ranked_chunks:
                    originals[row['recordId']].append(copy_chunk(row['chunk']))
                token = self._selection.set({'query': query, 'principal': principal,
                    'basis': digest(basis), 'revision': revision, 'hashes': hashes,
                    'chunks': {key: sorted(value, key=lambda c: c['id']) for key, value in originals.items()},
                    'selected': frozenset(selected)})
            try:
                yield
                if encode(getattr(self._assessor, 'binding', None)) != encode(self._binding):
                    raise ContextError('Source-support assessor binding changed')
            finally:
                if token is not None:
                    self._selection.reset(token)

    def _chunk(self, node, chunk, node_sha256):
        closed(chunk, ('id', 'recordId', 'recordSha256', 'source', 'locator', 'text'))
        locator = chunk['locator']
        closed(locator, ('recordId', 'field', 'start', 'end', 'unit'))
        start, end, field = locator['start'], locator['end'], locator['field']
        text = node.get(field) if field in ('text', 'title') else None
        if (not isinstance(text, str) or type(start) is not int or type(end) is not int
                or not 0 <= start < end <= len(text) or locator['unit'] != 'unicode-code-point'
                or locator['recordId'] != node['id'] or chunk['recordId'] != node['id']
                or chunk['id'] != 'chunk:' + digest(locator) or chunk['recordSha256'] != node_sha256
                or chunk['text'] != text[start:end]
                or chunk['source'] != {'paths': sorted(record_paths(node))}):
            raise ContextError('Source-support chunk does not match authorized material')
        return chunk

    @staticmethod
    def _proof(node, locator, text, revision, chunk, node_sha256):
        return {'format': 'source-support-span/v1', 'recordId': node['id'],
                'recordSha256': node_sha256, 'snapshot': revision,
                'locator': deepcopy(locator), 'text': text,
                'chunk': deepcopy(chunk), 'isEvidenceConfidence': False}

    def admit(self, node, chunks, query, *, revision, basis, principal):
        if (not isinstance(chunks, list) or len(chunks) > MAX_CHUNKS
                or len(encode(node)) > MAX_SOURCE_BYTES):
            raise ContextError('Source-support material exceeds its declared bounds')
        node_sha256 = digest(node)
        if encode(getattr(self._assessor, 'binding', None)) != encode(self._binding):
            raise ContextError('Source-support assessor binding changed')
        # An exact authorized address is a lookup, not a generated factual answer.
        # This never tests whether an absent/denied address exists elsewhere.
        if query == node['id']:
            locator = {'recordId': node['id'], 'field': 'id', 'start': 0,
                       'end': len(node['id']), 'unit': 'unicode-code-point'}
            return self._proof(node, locator, node['id'], revision, None, node_sha256)
        selected = self._selection.get()
        if selected is not None:
            if (selected['query'] != query or selected['principal'] != principal
                    or selected['basis'] != digest(basis) or selected['revision'] != revision
                    or selected['hashes'].get(node['id']) != node_sha256
                    or sorted(chunks, key=lambda c: c['id']) != selected['chunks'].get(node['id'])):
                raise ContextError('Source-support prepared material changed')
            chunks = [chunk for chunk in chunks if chunk['id'] in selected['selected']]
        chunks = [deepcopy(self._chunk(node, chunk, node_sha256)) for chunk in chunks]
        if len({chunk['id'] for chunk in chunks}) != len(chunks):
            raise ContextError('Source-support chunks are ambiguous')
        for first in range(0, len(chunks), BATCH_CHUNKS):
            batch = chunks[first:first + BATCH_CHUNKS]
            material = {'format': 'source-support-input/v1', 'query': query,
                        'principal': principal, 'basisSha256': digest(basis),
                        'recordTitle': node.get('title', '') if isinstance(node.get('title'), str) else '',
                        'assessorSha256': digest(self._binding),
                        'chunks': [{'chunkId': row['id'], 'recordId': node['id'],
                                    'recordSha256': row['recordSha256'], 'snapshot': revision,
                                    'locator': deepcopy(row['locator']), 'text': row['text']}
                                   for row in batch]}
            if len(encode(material)) > MAX_BATCH_BYTES:
                raise ContextError('Source-support input exceeds its declared bound')
            try:
                result = self._assessor.assess(deepcopy(material))
            except Exception:
                raise ContextError('Source-support assessor is unavailable') from None
            if encode(getattr(self._assessor, 'binding', None)) != encode(self._binding):
                raise ContextError('Source-support assessor binding changed')
            closed(result, ('format', 'requestSha256', 'assessorSha256', 'complete', 'verdicts'))
            if (result['format'] != 'source-support-output/v1'
                    or result['requestSha256'] != digest(material)
                    or result['assessorSha256'] != digest(self._binding) or result['complete'] is not True
                    or type(result['verdicts']) is not list or len(result['verdicts']) != len(batch)):
                raise ContextError('Source-support assessment is incomplete or mismatched')
            expected = {row['id']: row for row in batch}
            accepted = []
            for verdict in result['verdicts']:
                closed(verdict, ('chunkId', 'recordId', 'recordSha256', 'snapshot', 'state', 'span'))
                identity = verdict['chunkId']
                if not isinstance(identity, str) or identity not in expected:
                    raise ContextError('Source-support assessment has an unknown or duplicate chunk')
                chunk = expected.pop(identity)
                if (verdict['recordId'] != node['id'] or verdict['recordSha256'] != node_sha256
                        or verdict['snapshot'] != revision or verdict['state'] not in ('supported', 'unsupported')):
                    raise ContextError('Source-support assessment source changed')
                if verdict['state'] == 'unsupported':
                    if verdict['span'] is not None:
                        raise ContextError('Unsupported assessment cannot carry an answer span')
                    continue
                span = verdict['span']
                closed(span, ('start', 'end', 'text'))
                start, end = span['start'], span['end']
                if (type(start) is not int or type(end) is not int or not 0 <= start < end <= len(chunk['text'])
                        or not isinstance(span['text'], str) or not 1 <= len(span['text']) <= MAX_SPAN_CHARS
                        or span['text'] != chunk['text'][start:end]):
                    raise ContextError('Source-support evidence span is invalid')
                locator = {**chunk['locator'], 'start': chunk['locator']['start'] + start,
                           'end': chunk['locator']['start'] + end}
                if node[locator['field']][locator['start']:locator['end']] != span['text']:
                    raise ContextError('Source-support span no longer matches the authorized record')
                accepted.append(self._proof(node, locator, span['text'], revision,
                    {key: chunk[key] for key in ('id', 'locator', 'recordSha256')}, node_sha256))
            if accepted:
                return min(accepted, key=lambda row: (row['locator']['start'], row['locator']['end']))
        return None
