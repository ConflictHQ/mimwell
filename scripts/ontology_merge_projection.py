"""Transactional refresh of the selected local compiled SQLite projection.

The projection is derived from the already validated graph, not an authority.
The existing projection writer's quiescent-writer and atomic-publication rules
remain in force. Readers reopen after replacement, as with brain-sqlite build.
"""
import os
from pathlib import Path
import stat

from stable_read import read_stable

MAX_PROJECTION_BYTES = 256 * 1024 * 1024


class ProjectionError(ValueError):
    pass


class Projection:
    def __init__(self, root, codec, authority=None):
        self.path = Path(root).absolute() / 'app/brain.db'
        self.codec, self.authority = codec, authority
        self.parent = self._parent_identity()
        self.original, self.before = self._read()
        self.after = None
        self._authority_guard()

    def _parent_identity(self):
        info = self.path.parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid():
            raise ProjectionError('Compiled SQLite projection needs an owned directory')
        return info.st_dev, info.st_ino, info.st_mode, info.st_uid

    def _read(self):
        if self._parent_identity() != self.parent:
            raise ProjectionError('Compiled SQLite projection directory changed')
        try:
            result = read_stable(self.path, cap=MAX_PROJECTION_BYTES, allow_shared_write=True)
        except FileNotFoundError:
            result = None, None
        if self._parent_identity() != self.parent:
            raise ProjectionError('Compiled SQLite projection directory changed')
        return result

    def _authority_guard(self):
        if self.authority is not None:
            authority = Path(self.authority).absolute()
            if (self.path == authority
                    or self.path.exists() and authority.exists() and os.path.samefile(self.path, authority)):
                raise ProjectionError('Compiled SQLite projection must not alias the record authority')

    def _guard(self, expected):
        self._authority_guard()
        _, actual = self._read()
        if actual != expected:
            raise ProjectionError('Compiled SQLite projection changed outside the merge')

    def preflight(self):
        self.codec._check_destination(str(self.path), database=True)
        self._guard(self.before)

    def publish(self, graph):
        try:
            with self.codec._staged(str(self.path), database=True,
                    destination_guard=lambda: self._guard(self.before)) as temporary:
                self.codec._build_database(temporary, self.codec._sorted_graph(graph))
                _, self.after = read_stable(temporary, cap=MAX_PROJECTION_BYTES)
                if self.before is not None:
                    self.after['mode'] = self.before['mode']
            self.verify()
        except (OSError, ValueError) as error:
            raise ProjectionError('Compiled SQLite refresh refused; quiesce its writers and check its destination') from error

    def verify(self):
        if self.after is None:
            raise ProjectionError('Compiled SQLite projection has not been prepared')
        self._guard(self.after)

    def verify_restored(self):
        self.codec._check_destination(str(self.path), database=True)
        self._guard(self.before)

    def restore(self):
        """Never overwrite a projection another writer changed after publication."""
        _, current = self._read()
        if current == self.before:
            return
        if self.after is None or current != self.after:
            raise ProjectionError('Compiled SQLite rollback refused an external change')
        if self.original is None:
            self.codec._check_destination(str(self.path), database=True)
            self._guard(self.after)
            self.path.unlink()
        else:
            with self.codec._staged(str(self.path), database=True,
                    destination_guard=lambda: self._guard(self.after)) as temporary:
                Path(temporary).write_bytes(self.original)
        self._guard(self.before)
