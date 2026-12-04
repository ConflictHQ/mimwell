"""Bounded reads of immutable Git metadata for native ontology workspaces.

Only regular metadata blobs are read. Object bodies use an exact-size batch;
independent local Git reads have at most four workers. No authorization callback,
checkout, ordinary index, live authority or branch-supplied code runs here.
"""
from concurrent.futures import ThreadPoolExecutor
import re

from . import ontology_source_branch as source

MAX_METADATA = 32 * 1024
SHA = re.compile(r'[a-f0-9]{40}')


def _require(value, message):
    if not value:
        raise source.SourceBranchError(message)


def metadata_blobs(repository, relative, commits):
    commits = list(dict.fromkeys(commits))
    _require(len(commits) <= 200 and all(isinstance(commit, str) and SHA.fullmatch(commit) for commit in commits),
             'Invalid workspace metadata inventory')
    if not commits:
        return {}

    def inventory(commit):
        output = source._git(repository, 'ls-tree', '-l', '-z', commit, '--', ':(literal)' + relative, max_bytes=4096)
        rows = [row for row in output.split(b'\0') if row]
        if not rows:
            return commit, None
        _require(len(rows) == 1 and b'\t' in rows[0], 'Invalid workspace metadata tree entry')
        metadata, name = rows[0].split(b'\t', 1)
        fields = metadata.split()
        _require(len(fields) == 4 and fields[0] in (b'100644', b'100755') and fields[1] == b'blob'
                 and name == relative.encode('utf-8') and SHA.fullmatch(fields[2].decode('ascii')),
                 'Branch metadata must be regular Git blobs, not symbolic links')
        _require(fields[3].isdigit() and 0 < int(fields[3]) <= MAX_METADATA,
                 'Branch metadata exceeds its limit')
        return commit, (fields[2], int(fields[3]))

    with ThreadPoolExecutor(max_workers=min(4, len(commits))) as pool:
        entries = dict(pool.map(inventory, commits))
    sizes = {}
    for entry in entries.values():
        if entry is not None:
            oid, size = entry
            _require(oid not in sizes or sizes[oid] == size, 'Workspace metadata inventory changed')
            sizes[oid] = size
    blobs = {}
    if sizes:
        output = source._git(repository, 'cat-file', '--batch', input_bytes=b'\n'.join(sizes) + b'\n',
                             max_bytes=sum(sizes.values()) + len(sizes) * 100)
        cursor = 0
        for oid, size in sizes.items():
            header = oid + b' blob ' + str(size).encode('ascii') + b'\n'
            _require(output[cursor:cursor + len(header)] == header, 'Workspace metadata batch inventory changed')
            cursor += len(header)
            stop = cursor + size
            _require(output[stop:stop + 1] == b'\n', 'Workspace metadata batch was truncated')
            blobs[oid] = output[cursor:stop]
            cursor = stop + 1
        _require(cursor == len(output), 'Workspace metadata batch has unexpected output')
    return {commit: None if entry is None else blobs[entry[0]] for commit, entry in entries.items()}


def verify_creation(repository, creation, base, commit):
    parents = source._git(repository, 'rev-list', '--parents', '-n', '1', creation, max_bytes=512).split()
    _require(parents == [creation.encode('ascii'), base.encode('ascii')], 'Branch creation ancestry changed')
    trees = source._git(repository, 'rev-parse', creation + '^{tree}', base + '^{tree}', max_bytes=256).split()
    _require(len(trees) == 2 and all(SHA.fullmatch(value.decode('ascii')) for value in trees)
             and trees[0] == trees[1], 'Branch creation tree changed')
    source._git(repository, 'merge-base', '--is-ancestor', creation, commit, max_bytes=128)
