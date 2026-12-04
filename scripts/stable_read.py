"""Bounded owned-file reads with stable, no-follow directory and file identities."""
import hashlib
import os
from pathlib import Path
import stat


class StableReadError(ValueError):
    pass


def _require(value, message):
    if not value:
        raise StableReadError(message)


def _identity(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns,
            info.st_ctime_ns, info.st_mode, info.st_uid, info.st_nlink)


def read_stable(path, cap=1024 * 1024, *, trusted=False, allow_shared_write=False):
    """Read one source by nofollow component FDs and stable opened/named identity.

    Derived projections may retain shared write modes when their caller enforces
    writer quiescence and final content guards. Source and authority inputs keep
    the protected-mode default; no mode is changed by this reader.
    """
    path = Path(path).absolute()
    descriptor = os.open('/', os.O_RDONLY | os.O_DIRECTORY)
    try:
        for component in path.parts[1:-1]:
            child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
        name = path.parts[-1]
        before = os.stat(name, dir_fd=descriptor, follow_symlinks=False)
        _require(stat.S_ISREG(before.st_mode) and before.st_uid in ((0, os.geteuid()) if trusted else (os.geteuid(),)) and
                 before.st_nlink == 1 and (allow_shared_write or not before.st_mode & 0o022)
                 and before.st_size <= cap,
                 'Source must be bounded, owned, regular, single-link and not group/other writable')
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=descriptor)
        try:
            _require(_identity(os.fstat(fd)) == _identity(before), 'Source replaced before open')
            chunks, remaining = [], before.st_size + 1
            while remaining:
                chunk = os.read(fd, min(remaining, 65536))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            raw = b''.join(chunks)
            _require(len(raw) == before.st_size and _identity(os.fstat(fd)) == _identity(before),
                     'Source changed during read')
        finally:
            os.close(fd)
        _require(_identity(os.stat(name, dir_fd=descriptor, follow_symlinks=False)) == _identity(before),
                 'Source name changed during read')
        return raw, {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
                     'mode': stat.S_IMODE(before.st_mode)}
    finally:
        os.close(descriptor)
