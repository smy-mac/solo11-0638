"""Offline CTR v1 archive acceptance and batched record retrieval.

An :class:`Archive` works against a single locally addressable regular CTR v1
file.  Acceptance reuses the incremental :class:`Decoder` to validate the whole
file; only record-framing coordinates and per-record SHA-256 digests are kept
afterwards (the retained data grows linearly with the record count, never with
the body size).  Retrieval re-reads every requested record from disk and
verifies it before emitting canonical CTP v1 bytes consumable by
:class:`RawReader`.
"""
import hashlib
import os
import stat
import threading
from dataclasses import dataclass

from . import Decoder, Error, IO_SIZE, raw_parts

MAX_REQUEST = 16


@dataclass(frozen=True)
class _Entry:
    start: int
    end: int
    digest: bytes


@dataclass(frozen=True)
class _Snapshot:
    path: str
    entries: tuple
    total_bytes: int


class Archive:
    """Accepted versions of a CTR v1 file and on-demand record retrieval.

    A successful :meth:`accept` installs a new active version atomically; a
    rejected candidate leaves the previously active version untouched.  A
    retrieval binds the version active when it started and uses that version
    for its whole duration, even if another file is accepted meanwhile.
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._active = None
        # Total bytes handed back by the read seam of the last retrieve call.
        self.read_bytes = 0
        # Largest single read request issued by the last retrieve call.
        self.last_read_limit = 0

    @property
    def active(self):
        """True when an accepted version is available for retrieval."""
        return self._active is not None

    def accept(self, path):
        """Validate the whole CTR v1 file at *path* and publish it as a version.

        The complete stream, including records that may never be retrieved,
        must decode cleanly and end at a legal EOF.  On failure the existing
        active version keeps serving.  Returns a small summary dict; the only
        state retained afterwards is per-record coordinates and digests.
        """
        fd = os.open(os.fspath(path), os.O_RDONLY | os.O_NONBLOCK)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise Error('input', detail='archive must be a regular file')
            entries = []
            hasher = [hashlib.sha256()]
            # Fed bytes not yet attributed to a completed record.  A delivery
            # callback trims exactly that record's wire slice from the front.
            held = bytearray()
            held_start = 0

            def take(record):
                nonlocal held_start
                if record.start != held_start:
                    raise Error('input', record.start, 'non-contiguous records')
                length = record.end - held_start
                if length > len(held):
                    raise Error('input', record.end, 'record accounting')
                hasher[0].update(held[:length])
                del held[:length]
                held_start = record.end
                entries.append(_Entry(record.start, record.end, hasher[0].digest()))
                hasher[0] = hashlib.sha256()

            decoder = Decoder(take)
            total = 0
            while True:
                chunk = os.read(fd, IO_SIZE)
                if not chunk:
                    break
                total += len(chunk)
                held.extend(chunk)
                decoder.feed(chunk)
            decoder.finish()
        finally:
            os.close(fd)
        if held or (entries and entries[-1].end != total):
            raise Error('input', total, 'bytes outside accepted records')
        snapshot = _Snapshot(os.path.abspath(os.fspath(path)), tuple(entries), total)
        with self._lock:
            self._active = snapshot
        return dict(records=len(entries), raw_bytes=total)

    def retrieve(self, indices):
        """Return canonical CTP v1 bytes for zero-based record *indices*.

        Between zero and :data:`MAX_REQUEST` indices are accepted in request
        order; repeated indices are delivered repeatedly and an empty request
        yields an empty stream.  Every requested record is re-read from disk
        and its wire bytes are checked against the digest captured when the
        bound version was accepted.  Any out-of-range index or failed record
        check aborts the whole request and nothing is delivered.
        """
        order = self._check_indices(indices)
        with self._lock:
            snapshot = self._active
        if snapshot is None:
            raise Error('state', detail='no accepted archive version')
        count = len(snapshot.entries)
        for index in order:
            if index >= count:
                raise Error('limit', index, 'record index out of range')
        self.read_bytes = 0
        self.last_read_limit = 0
        if not order:
            return b''
        cache = {}
        pieces = []
        fd = os.open(snapshot.path, os.O_RDONLY | os.O_NONBLOCK)
        try:
            for index in order:
                if index not in cache:
                    cache[index] = self._load_record(fd, snapshot.entries[index])
                pieces.extend(raw_parts(cache[index]))
        finally:
            os.close(fd)
        return b''.join(pieces)

    @staticmethod
    def _check_indices(indices):
        try:
            order = tuple(indices)
        except TypeError as exc:
            raise TypeError('indices must be iterable') from exc
        if len(order) > MAX_REQUEST:
            raise Error('limit', detail='at most %d records per request' % MAX_REQUEST)
        for index in order:
            if isinstance(index, bool) or not isinstance(index, int):
                raise TypeError('record indices must be integers')
            if index < 0:
                raise Error('limit', detail='negative record index')
        return order

    def _load_record(self, fd, entry):
        data = self._read_range(fd, entry.start, entry.end - entry.start)
        records = []
        decoder = Decoder(records.append)
        try:
            decoder.feed(data)
            decoder.finish()
        except Error as exc:
            # Coordinates are relative to the candidate record slice; translate
            # them back to offsets measured from the original CTR file.
            raise Error(exc.category,
                        entry.start if exc.offset is None else entry.start + exc.offset,
                        exc.detail) from exc
        if len(records) != 1 or records[0].start != 0 or records[0].end != len(data):
            raise Error('input', entry.start, 'record framing changed')
        if hashlib.sha256(data).digest() != entry.digest:
            # A well-formed but modified record (e.g. a body edit with a freshly
            # recomputed, valid record digest) is still a checksum failure.
            raise Error('checksum', entry.end - 32, 'wire bytes differ from accepted version')
        return records[0]

    def _read_range(self, fd, start, length):
        """Read exactly *length* bytes at *start*; every call is <= 16 KiB."""
        chunks = []
        remaining, offset = length, start
        while remaining:
            size = min(IO_SIZE, remaining)
            part = self._read(fd, offset, size)
            if not part:
                raise Error('truncated', offset, 'archive ended before record')
            chunks.append(part)
            offset += len(part)
            remaining -= len(part)
            self.read_bytes += len(part)
            self.last_read_limit = max(self.last_read_limit, size)
        return b''.join(chunks)

    def _read(self, fd, offset, size):
        """Single read seam: positional reads, capped at :data:`IO_SIZE`."""
        if size > IO_SIZE:
            raise AssertionError('read request exceeds IO_SIZE')
        return os.pread(fd, size, offset)
