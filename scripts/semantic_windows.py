"""Optional bounded sentence windows over the existing source-linked chunks.

These are retrieval candidates, not sentence facts or evidence confidence. Every
base window remains represented. A provider must check its real prefixed input
limit; no window is silently truncated to fit a model.
"""
from bisect import bisect_left
from copy import deepcopy
import re

from context_bundle import ContextError
from semantic_chunks import CHUNKER, MAX_CHUNKS, MAX_TOKENS, OVERLAP, chunks as base_chunks, digest

MAX_UNITS = 12
MAX_CHARS = 4096
MAX_RANGE_WORK = 160000
BINDING = {'id': 'source-sentence-windows/v1', 'base': {'id': CHUNKER, 'tokens': MAX_TOKENS,
           'overlap': OVERLAP}, 'maxUnits': MAX_UNITS, 'maxChars': MAX_CHARS,
           'providerInput': 'checked-with-prefix-no-truncation'}


def ranges(text, contexts):
    """Return only contiguous original source ranges within supplied contexts."""
    if not isinstance(text, str):
        raise ContextError('Sentence window source is unavailable')
    units, position = [], 0
    for match in re.finditer(r'(?<=[.!?。！？;:])\s+|\n+', text):
        start, end = position, match.start()
        while start < end and text[start].isspace():
            start += 1
        while end > start and text[end - 1].isspace():
            end -= 1
        if start < end:
            units.append((start, end))
        position = match.end()
    end = len(text)
    while position < end and text[position].isspace():
        position += 1
    while end > position and text[end - 1].isspace():
        end -= 1
    if position < end:
        units.append((position, end))
    starts = [start for start, _ in units]
    result, work = set(), 0
    for left, right in contexts:
        if type(left) is not int or type(right) is not int or not 0 <= left < right <= len(text):
            raise ContextError('Sentence window context is invalid')
        if right - left <= MAX_CHARS:
            result.add((left, right))
        first = bisect_left(starts, left)
        while first < len(units) and units[first][0] < right:
            start = units[first][0]
            for _, end in units[first:first + MAX_UNITS]:
                work += 1
                if work > MAX_RANGE_WORK:
                    raise ContextError('Sentence window work exceeds its bound')
                if end > right or end - start > MAX_CHARS:
                    break
                result.add((start, end))
                if len(result) > MAX_CHUNKS:
                    raise ContextError('Sentence window count exceeds its bound')
            first += 1
    return sorted(result)


def chunks(nodes, provider):
    """Retain base coverage, add bounded windows and check actual model fit."""
    fits = getattr(provider, 'document_fits', None)
    if not callable(fits):
        raise ContextError('Sentence windows require a checked provider input limit')
    original = base_chunks(nodes, provider)
    by_record = {}
    for chunk in original:
        if len(chunk['text']) > MAX_CHARS or fits(chunk['text']) is not True:
            raise ContextError('Base source window exceeds the provider input limit')
        by_record.setdefault(chunk['recordId'], []).append(chunk)
    result = {chunk['id']: chunk for chunk in original}
    for node in nodes:
        source = sorted(by_record.get(node['id'], []), key=lambda c: c['locator']['start'])
        if not source:
            continue
        field = source[0]['locator']['field']
        contexts = [(row['locator']['start'], row['locator']['end']) for row in source]
        for left, right in zip(source, source[1:]):
            a, b = left['locator'], right['locator']
            if a['field'] == b['field'] and b['start'] <= a['end']:
                contexts.append((a['start'], max(a['end'], b['end'])))
        for start, end in ranges(node[field], contexts):
            text = node[field][start:end]
            if fits(text) is not True:
                continue
            locator = {'recordId': node['id'], 'field': field, 'start': start, 'end': end,
                       'unit': 'unicode-code-point'}
            identity = 'chunk:' + digest(locator)
            result[identity] = {'id': identity, 'recordId': node['id'], 'recordSha256': digest(node),
                                'source': deepcopy(source[0]['source']), 'locator': locator, 'text': text}
            if len(result) > MAX_CHUNKS:
                raise ContextError('Sentence window count exceeds its bound')
    return sorted(result.values(), key=lambda row: row['id'])
