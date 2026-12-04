"""Source-admitted hybrid discovery; ranking scores never certify factual support."""
from contextlib import nullcontext
from copy import deepcopy

from context_bundle import ContextError, _evidence_gaps, encode
from context_search import match_details, score_record, terms
from knowledge_policy import timestamp
from semantic_support import SourceSupport


def search(nodes, edges, request, authorization, projection, manifest, *, basis, graph_hops=0,
           source_support=None, uncalibrated_pilot=False, marking_schema=None):
    if type(uncalibrated_pilot) is not bool:
        raise ContextError('Semantic pilot selection must be a trusted boolean')
    if ((not uncalibrated_pilot and type(source_support) is not SourceSupport)
            or uncalibrated_pilot and source_support is not None):
        raise ContextError('Semantic source-support assessment is unavailable')
    if type(graph_hops) is not int or graph_hops not in (0, 1):
        raise ContextError('Semantic graph expansion supports zero or one hop')
    principal = authorization['principal']
    wanted = set(terms(request['query']))
    ranked_chunks = None
    if source_support is not None and source_support.prepares_ranking:
        ranked_chunks = projection.rank_chunks(nodes, basis, principal, request['query'], manifest)
        best = {}
        for row in ranked_chunks:
            best.setdefault(row['recordId'], row)
        semantic = sorted(best.values(), key=lambda row: (-row['cosine'], row['recordId']))
    else:
        semantic = projection.rank(nodes, basis, principal, request['query'], manifest)
    lexical = []
    by_id = {node['id']: node for node in nodes}
    for node in nodes:
        matched, score = score_record(node, wanted)
        if matched:
            lexical.append((-len(matched), -score, node['id']))
    lexical.sort()
    weights, modes, ranks = {}, {}, {}
    for mode, identities in [('lexical', [row[2] for row in lexical]),
                             ('semantic', [row['recordId'] for row in semantic])]:
        for rank, identity in enumerate(identities, 1):
            weights[identity] = weights.get(identity, 0) + 1 / (60 + rank)
            modes.setdefault(identity, []).append(mode)
            ranks.setdefault(identity, {})[mode] = rank
    if graph_hops:
        seeds = set(sorted(weights, key=lambda identity: (-weights[identity], identity))[:5])
        for edge in sorted(edges, key=lambda e: (e['source'], e['target'], e.get('rel', ''))):
            source, target = edge['source'], edge['target']
            if source not in by_id or target not in by_id:
                continue
            for seed, identity in ((source, target), (target, source)):
                if seed in seeds and identity not in seeds:
                    if 'graph' not in modes.setdefault(identity, []):
                        weights[identity] = weights.get(identity, 0) + 1 / 120
                        modes[identity].append('graph')
    ordered = sorted(weights, key=lambda identity: (identity != request['query'], -weights[identity], identity))
    semantic_by_id = {row['recordId']: row for row in semantic}
    if not uncalibrated_pilot and request['query'] in by_id:
        # Exact authorized addresses bypass source-assessor invocation only.
        # The existing vector/index validation above remains a dependency.
        ordered = [request['query']]
    chunks_by_record = {}
    if not uncalibrated_pilot:
        for chunk in manifest['chunks']:
            chunks_by_record.setdefault(chunk['recordId'], []).append(chunk)
    result = {'protocolVersion': '1.0',
              'method': ('authorized-hybrid-pilot/v1' if uncalibrated_pilot
                         else 'authorized-hybrid-source-supported/v1'),
              'request': deepcopy(request), 'authorization': deepcopy(authorization), 'matches': [],
              'gaps': ([{'state': 'not-assessed', 'reason': 'semantic-no-answer-calibration-not-approved'}]
                       if uncalibrated_pilot else []),
              'truncation': [], 'coverage': {'state': 'not-assessed'}}

    def fits(value):
        return len(encode({**value, 'truncation': ['maxBytes', 'maxMatches']})) <= request['budget']['maxBytes']

    if not fits(result):
        raise ContextError('maxBytes cannot hold the search response envelope')
    preparation = (source_support.prepared(nodes, ranked_chunks, request['query'],
                   revision=request['revisions']['brain'], basis=basis, principal=principal,
                   record_ranks={identity: rank for rank, identity in enumerate(ordered, 1)},
                   marking_schema=marking_schema)
                   if source_support is not None and source_support.prepares_ranking else nullcontext())
    with preparation:
        for identity in ordered:
            if len(result['matches']) >= request['budget']['maxMatches']:
                result['truncation'] = sorted(set(result['truncation']) | {'maxMatches'})
                break
            node = by_id[identity]
            support = None
            if not uncalibrated_pilot:
                support = source_support.admit(node, chunks_by_record.get(identity, []), request['query'],
                    revision=request['revisions']['brain'], basis=basis, principal=principal)
                if support is None:
                    continue
            matched, _ = score_record(node, wanted)
            match = {'record': deepcopy(node), 'matchedTerms': matched, 'score': weights[identity],
                     'gaps': _evidence_gaps(node, identity, timestamp(request['asOf']))}
            if support is not None:
                match['sourceSupport'] = support
            if request.get('includeDetails', False):
                lexical_details = match_details(node, wanted, request)
                row = semantic_by_id.get(identity)
                chunk = deepcopy(row['chunk']) if row else None
                if chunk:
                    locator = chunk['locator']
                    end = min(locator['end'], locator['start'] + 320)
                    excerpt = {'text': node[locator['field']][locator['start']:end],
                               'locator': {**locator, 'end': end},
                               'truncated': locator['start'] > 0 or end < len(node[locator['field']])}
                else:
                    excerpt = lexical_details['excerpt']
                match['details'] = {'format': 'hybrid-search-details/v1', 'recordId': identity,
                    'matchedModes': modes[identity], 'source': lexical_details['source'],
                    'excerpt': excerpt, 'revision': lexical_details['revision'],
                    'chunk': {key: chunk[key] for key in ('id', 'locator', 'recordSha256')} if chunk else None,
                    'ranking': {'kind': 'reciprocal-rank-fusion', 'rankConstant': 60,
                                'ranks': ranks.get(identity, {}), 'graphContribution': 1 / 120 if 'graph' in modes[identity] else 0,
                                'cosine': row['cosine'] if row else None, 'isEvidenceConfidence': False}}
                if support is not None:
                    locator = support['locator']
                    match['details']['format'] = 'hybrid-source-supported-details/v1'
                    match['details']['excerpt'] = {'text': support['text'], 'locator': deepcopy(locator),
                        'truncated': locator['start'] > 0 or locator['end'] < len(node[locator['field']])}
                    match['details']['chunk'] = deepcopy(support['chunk'])
                    match['details']['ranking']['retrievalChunkId'] = chunk['id'] if chunk else None
            candidate = deepcopy(result)
            candidate['matches'].append(match)
            if fits(candidate):
                result = candidate
            else:
                result['truncation'] = sorted(set(result['truncation']) | {'maxBytes'})
    if not uncalibrated_pilot and not result['matches'] and not result['truncation']:
        result['gaps'].append({'state': 'unknown', 'reason': 'no-authorized-source-support'})
    if len(encode(result)) > request['budget']['maxBytes']:
        raise ContextError('maxBytes cannot hold the source-support response envelope')
    return result
