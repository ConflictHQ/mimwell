"""Private, signed publication intent with exclusive recovery observation.

A receipt is written and synced before atomic ref publication. Its existence is
not evidence of success: recovery must inspect the current native ref while
holding the same nonblocking directory lock as the publishing request.
"""
from contextlib import contextmanager
from copy import deepcopy
import fcntl
import hashlib
import os
import stat

from knowledge_store import StoreError
from ontology_proposal_review import MAX_TOKEN, sign, verify
from mimwell.compile import ontology_source_branch as source
from mimwell.compile import ontology_workspace as workspace
from mimwell.host import ontology_source as storage

FORMAT = 'ontology-workspace-publication-intent/v1'


def _require(value, message):
    if not value:
        raise StoreError(message)


class Journal:
    def __init__(self, root, root_identity, directory, draft, selection):
        self.root, self.root_identity, self.directory = root, root_identity, directory
        self.directory_identity = storage._identity(os.fstat(directory))[:2]
        self.name = draft + '.publication'
        self.selection = deepcopy(selection)

    def guard(self):
        with storage._directory(self.root, self.root_identity, create=False) as current:
            _require(storage._identity(os.fstat(current))[:2] == self.directory_identity,
                     'Workspace publication directory changed')

    def read(self, secret):
        self.guard()
        try:
            before = os.stat(self.name, dir_fd=self.directory, follow_symlinks=False)
        except FileNotFoundError:
            return None
        _require(stat.S_ISREG(before.st_mode) and stat.S_IMODE(before.st_mode) == 0o600
                 and before.st_uid == os.geteuid() and before.st_nlink == 1
                 and 0 < before.st_size <= MAX_TOKEN, 'Invalid private workspace publication intent')
        fd = os.open(self.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=self.directory)
        try:
            _require(storage._identity(os.fstat(fd)) == storage._identity(before), 'Publication intent changed')
            raw = bytearray()
            while len(raw) <= before.st_size:
                part = os.read(fd, min(65536, before.st_size + 1 - len(raw)))
                if not part:
                    break
                raw.extend(part)
            _require(len(raw) == before.st_size and storage._identity(os.fstat(fd)) == storage._identity(before)
                     and storage._identity(os.stat(self.name, dir_fd=self.directory, follow_symlinks=False))
                     == storage._identity(before), 'Publication intent changed')
        finally:
            os.close(fd)
        payload = verify(bytes(raw).decode('ascii'), secret)
        _require(isinstance(payload, dict) and set(payload) == {'format', 'selection', 'native'}
                 and payload['format'] == FORMAT and payload['selection'] == self.selection,
                 'Workspace publication selection changed')
        self.guard()
        return deepcopy(payload['native'])

    def prepare(self, native, secret):
        """Persist exact native intent; callers must still authorize and publish."""
        self.guard()
        raw = sign({'format': FORMAT, 'selection': self.selection, 'native': deepcopy(native)}, secret).encode('ascii')
        _require(len(raw) <= MAX_TOKEN, 'Workspace publication intent exceeds its limit')
        fd = os.open(self.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600, dir_fd=self.directory)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.fsync(self.directory)
        self.guard()
        return hashlib.sha256(raw).hexdigest()


@contextmanager
def publication(root, draft, root_identity, selection):
    """Serialize save/recovery in the verified private draft directory."""
    _require(isinstance(draft, str) and storage.DRAFT.fullmatch(draft), 'Invalid workspace draft identity')
    with storage._directory(root, root_identity) as directory:
        try:
            fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise StoreError('A native workspace publication is in progress; recover after it finishes') from error
        try:
            journal = Journal(root, root_identity, directory, draft, selection)
            journal.guard()
            yield journal
        finally:
            fcntl.flock(directory, fcntl.LOCK_UN)


def presence(root, native, *, authorize, complete=None):
    """Observe current ancestry; an intent alone never means a completed save.

    The host holds publication(), verifies its signed selection, and rechecks
    current read authority, metadata and source policy around this observation.
    A host can encode the response via complete before the final ref check.
    A missing/reset branch is 'not-present', not a claim it was never published.
    """
    _require(isinstance(native, dict) and native.get('format') in {
        'ontology-workspace-source-created/v1', 'ontology-workspace-source-saved/v1'}, 'Invalid workspace save receipt')
    branch, commit = native.get('branch'), native.get('commit')
    _require(source._branch_ref(branch) == branch and branch != workspace.MAIN
             and isinstance(commit, str) and workspace.SHA.fullmatch(commit), 'Invalid workspace publication selection')
    context = {'operation': 'ontology.workspace.recover', 'branch': branch, 'commit': commit}
    workspace._guard(authorize, context)
    inventory = source._git(root, 'for-each-ref', '--format=%(refname)%00%(objectname)', branch, max_bytes=4096)
    rows = [row.split(b'\0') for row in inventory.splitlines()]
    selected = [oid.decode('ascii') for ref, oid in rows if ref.decode('utf-8') == branch]
    _require(len(selected) <= 1, 'Workspace ref inventory changed')
    tip = selected[0] if selected else None
    state = 'not-present'
    if tip is not None:
        _require(workspace.SHA.fullmatch(tip) and workspace._tip(root, branch) == tip, 'Workspace branch changed')
        common = source._git(root, 'merge-base', commit, tip, max_bytes=128).strip().decode('ascii')
        _require(workspace.SHA.fullmatch(common), 'Invalid workspace ancestry')
        state = 'present' if common == commit else 'not-present'
    result = {'format': 'ontology-workspace-publication-presence/v1', 'branch': branch,
              'commit': commit, 'currentCommit': tip, 'state': state, 'approval': None, 'adopted': False}
    response = complete(result) if complete is not None else result
    workspace._guard(authorize, context)
    current = source._git(root, 'for-each-ref', '--format=%(refname)%00%(objectname)', branch, max_bytes=4096)
    _require(current == inventory, 'Workspace branch changed during recovery')
    return response
