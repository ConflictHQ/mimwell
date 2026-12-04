"""A small local buffer of access audit entries, for a well that is offline from its host (#604).

Owner decision (2026-11-17): the host is the primary store of access audit entries and runs the
access review. Every entry is already emitted as one JSON line on stderr (the host's feed). This
buffer only keeps the most recent entries in the well itself, so an operator can read them when the
host is unreachable. It is off unless `BRAIN_AUDIT_BUFFER` names a file; the file is created
private (0600) and holds at most `limit` entries, oldest dropped first. A write failure never
affects the request: auditing to the buffer is best effort, the host feed is the record.
"""
from __future__ import annotations

import fcntl
import json
import os
import sys
from pathlib import Path

ENV = "BRAIN_AUDIT_BUFFER"
DEFAULT_LIMIT = 1000


class AuditBuffer:
    def __init__(self, path, limit=DEFAULT_LIMIT):
        self.path = Path(path)
        self.limit = max(1, int(limit))

    @classmethod
    def from_environment(cls, environ=None):
        value = (os.environ if environ is None else environ).get(ENV)
        return cls(value) if value else None

    def append(self, entry: dict) -> None:
        """Add one entry, keeping only the newest `limit`. Never raises."""
        try:
            line = json.dumps(entry, sort_keys=True, separators=(",", ":")) + "\n"
            self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            fd = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "r+", encoding="utf-8") as stream:
                fcntl.flock(stream, fcntl.LOCK_EX)
                kept = stream.read().splitlines(keepends=True)
                kept = (kept + [line])[-self.limit:]
                stream.seek(0)
                stream.writelines(kept)
                stream.truncate()
        except (OSError, TypeError, ValueError):
            return

    def read(self) -> list[dict]:
        """The buffered entries, oldest first; lines that do not parse are skipped."""
        try:
            text = self.path.read_text(encoding="utf-8")
        except OSError:
            return []
        out = []
        for line in text.splitlines():
            try:
                out.append(json.loads(line))
            except ValueError:
                continue
        return out


def main(argv=None) -> int:
    import argparse
    parser = argparse.ArgumentParser(description="Print the well's locally buffered access audit entries.")
    parser.add_argument("--path", help=f"the buffer file (default: ${ENV})")
    args = parser.parse_args(argv)
    buffer = AuditBuffer(args.path) if args.path else AuditBuffer.from_environment()
    if buffer is None:
        print(f"audit_buffer: no buffer configured; set {ENV}", file=sys.stderr)
        return 1
    for entry in buffer.read():
        print(json.dumps(entry, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
