"""Workspace-only preservation checks for the native semantic rebase kernel.

The caller authorizes the source snapshots and authenticates workspace metadata.
This helper preserves its exact Git entry; it never creates or signs an identity.
Unknown branch edits and noncanonical generated artifacts refuse before writes.
"""
from pathlib import Path

from . import ontology_source_branch as source
from .ontology_workspace import MAX_METADATA, METADATA_PATH


def _entry(root, commit, relative, maximum):
    output = source._git(root, 'ls-tree', '-l', '-z', commit, '--', ':(literal)' + relative, max_bytes=4096)
    if not output:
        return None
    rows = output.split(b'\0')
    if len(rows) != 2 or rows[-1] or b'\t' not in rows[0]:
        raise source.SourceBranchError('Invalid workspace metadata or generated artifact tree entry')
    fields, name = rows[0].split(b'\t', 1)
    fields = fields.split()
    if (len(fields) != 4 or fields[0] not in (b'100644', b'100755') or fields[1] != b'blob'
            or name != relative.encode('utf-8') or not fields[3].isdigit() or not 0 < int(fields[3]) <= maximum):
        raise source.SourceBranchError('Workspace metadata and generated artifacts must remain bounded regular Git blobs')
    return fields[0].decode(), fields[2].decode()


def prepare_tree(root, prefix, main, tip, profile_names, *, canonical_schema):
    """Return the unchanged metadata index entry and whether to generate schema.

    Git commit IDs and the installed composer's output are supplied by the
    trusted kernel. Artifact verification compares object IDs without reading
    an unrecognized artifact's contents. Nothing here changes a ref or index.
    """
    relative = prefix + METADATA_PATH
    metadata = _entry(root, tip, relative, MAX_METADATA)
    if metadata is None:
        return None, False
    if source._git(root, 'ls-tree', '-z', main, '--', ':(literal)' + relative, max_bytes=4096):
        raise source.SourceBranchError('The rebase target contains reserved workspace metadata')
    ancestor = source._git(root, 'merge-base', main, tip, max_bytes=128).strip().decode()
    schema_path = prefix + 'brain-schema.json'
    allowed = {prefix + 'profiles/' + name + '.json' for name in profile_names} | {relative, schema_path}
    changed = source._git(root, 'diff', '--name-only', '-z', ancestor, tip, '--', max_bytes=source.MAX_TOTAL)
    if any(path and path.decode('utf-8') not in allowed for path in changed.split(b'\0')):
        raise source.SourceBranchError('Managed workspace has other Git changes that this semantic rebase cannot preserve')
    generate = False
    for commit in (main, tip):
        if _entry(root, commit, schema_path, source.MAX_TOTAL) is not None:
            canonical = canonical_schema(commit)
            source._generated_schema(Path(root) / prefix, {'prefix': prefix, 'commit': commit}, canonical, canonical)
            generate = True
    return ','.join((*metadata, relative)), generate
