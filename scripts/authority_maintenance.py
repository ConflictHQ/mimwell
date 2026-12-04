"""Coordinate native SQLite writers with whole-authority maintenance (#966).

The existing authority parent directory is the lock object. Shared writer leases
and exclusive maintenance leases create no mutable lock files and cannot split
when the database is restored. Acquisition is nonblocking; callers retry only
after refreshing their native request. An explicit live exclusive lease is the
only way maintenance's own SQLite sessions can borrow the fence.
"""
from contextlib import contextmanager
try:
    import fcntl
except ImportError:
    fcntl = None
import os
from pathlib import Path
import stat

from sql_dialect import StoreError


class AuthorityBusy(StoreError):
    pass


def supported():
    return (os.name == 'posix' and fcntl is not None and callable(getattr(fcntl, 'flock', None))
            and all(hasattr(os, name) for name in ('O_DIRECTORY', 'O_NOFOLLOW', 'O_CLOEXEC')))


class AuthorityLease:
    def __init__(self, path, *, exclusive=False):
        self.path = Path(path).resolve()
        self.exclusive, self.fd, self.pid = exclusive, None, os.getpid()

    def __enter__(self):
        if not supported():
            raise StoreError('Native authority maintenance requires a supported POSIX host')
        if self.fd is not None or self.pid != os.getpid():
            raise StoreError('Invalid native authority maintenance lease')
        fd = os.open(self.path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            info = os.fstat(fd)
            if not stat.S_ISDIR(info.st_mode):
                raise StoreError('Invalid native authority maintenance directory')
            fcntl.flock(fd, (fcntl.LOCK_EX if self.exclusive else fcntl.LOCK_SH) | fcntl.LOCK_NB)
            self.fd, self.identity = fd, (info.st_dev, info.st_ino)
            self.verify(self.path, exclusive=self.exclusive)
            return self
        except BlockingIOError as error:
            os.close(fd)
            self.fd = None
            raise AuthorityBusy('Native authority is busy with another session or maintenance') from error
        except BaseException:
            os.close(fd)
            self.fd = None
            raise

    def verify(self, path, *, exclusive=False):
        if (not supported() or self.fd is None or self.pid != os.getpid() or Path(path).resolve() != self.path
                or exclusive and not self.exclusive):
            raise StoreError('Invalid native authority maintenance lease')
        opened, named = os.fstat(self.fd), self.path.parent.stat()
        if (opened.st_dev, opened.st_ino) != self.identity or (named.st_dev, named.st_ino) != self.identity:
            raise StoreError('Native authority maintenance directory changed')

    def close(self):
        if self.fd is not None:
            fd, self.fd = self.fd, None
            os.close(fd)

    def __exit__(self, *_):
        self.close()


@contextmanager
def authority_gate(path, *, exclusive=False, lease=None):
    if not supported():
        if exclusive or lease is not None:
            raise StoreError('Native authority maintenance requires a supported POSIX host')
        # Plain SQLite retains its existing platform support. This host cannot
        # start whole-authority maintenance, so there is no exclusive operation
        # whose protection an ordinary session could bypass.
        yield None
        return
    if lease is not None:
        if not isinstance(lease, AuthorityLease):
            raise StoreError('Invalid native authority maintenance lease')
        lease.verify(path, exclusive=True)
        yield lease
    else:
        with AuthorityLease(path, exclusive=exclusive) as acquired:
            yield acquired
