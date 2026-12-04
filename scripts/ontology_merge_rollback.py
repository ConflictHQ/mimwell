"""Verify the merger's restored write set while its native locks remain held."""
from pathlib import Path

from knowledge_policy import fingerprint
from knowledge_store import StoreError
from stable_read import read_stable as _stable

MAX_FILE = 256 * 1024 * 1024


def verify_rollback(root, transaction, git, authority, saved, lease):
    try:
        return _verify_rollback(root, transaction, git, authority, saved, lease)
    except (OSError, ValueError) as error:
        raise StoreError('Native merge rollback could not be verified') from error


def _verify_rollback(root, transaction, git, authority, saved, lease):
    """Attest only the native write set, index, target and adopted authority.

    The caller retains the proposal lock, index lock and exclusive authority
    lease until the authenticated outcome and final reply have been validated.
    Unrelated working files are neither restored nor claimed by this evidence.
    """
    def require(value):
        if not value:
            raise StoreError('Native merge rollback could not be verified')

    require(git is not None and authority is not None and saved is not None and lease is not None)
    lease.verify(authority, exclusive=True)
    git._verify_head()
    git._verify_index()
    if git.original is None:
        require(not git.index.exists() and not git.index.is_symlink())
    else:
        index, info = _stable(git.index, cap=MAX_FILE)
        require(index == git.original and info['mode'] == git.index_mode)
    files = {}
    for relative, original in transaction.originals.items():
        path = Path(root) / relative
        projection = transaction.projections.get(relative)
        if projection is not None:
            require(projection.original == original)
            projection.verify_restored()
        elif original is None:
            require(not path.exists() and not path.is_symlink())
        else:
            actual, _ = _stable(path, cap=MAX_FILE)
            require(actual == original)
        files[relative] = None if original is None else fingerprint_bytes(original)
    authorities = {}
    for suffix in ('', '-wal', '-shm'):
        current = Path(str(authority) + suffix)
        if suffix not in saved:
            require(not current.exists() and not current.is_symlink())
            authorities[suffix] = None
        else:
            _, before = _stable(saved[suffix], cap=MAX_FILE)
            _, after = _stable(current, cap=MAX_FILE)
            require(before == after)
            authorities[suffix] = before
    return {'format': 'ontology-merge-rollback/v1', 'targetRef': git.ref, 'targetCommit': git.previous,
        'indexSha256': None if git.original is None else fingerprint_bytes(git.original),
        'writtenFilesSha256': fingerprint(files), 'authorityFilesSha256': fingerprint(authorities),
        'targetUnchanged': True, 'indexUnchanged': True, 'writtenFilesRestored': True, 'authorityRestored': True}


def fingerprint_bytes(value):
    import hashlib
    return hashlib.sha256(value).hexdigest()
