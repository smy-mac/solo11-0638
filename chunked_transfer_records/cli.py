"""File conversion and atomic publication for CTR records."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import select
import stat
import sys
import tempfile
from contextlib import nullcontext

from . import Decoder, Encoder, Error, IO_SIZE, RawReader, STREAM_MAX, raw_parts


def write_all(stream, data):
    view = memoryview(data)
    for start in range(0, len(view), IO_SIZE):
        pending = view[start:start + IO_SIZE]
        while pending:
            count = stream.write(pending)
            if not isinstance(count, int) or not 0 < count <= len(pending):
                raise OSError('write made no valid progress')
            pending = pending[count:]


class Summary:
    def __init__(self, output=None, encoder=None):
        self.output, self.encoder = output, encoder
        self.digest = hashlib.sha256()
        self.records = self.body_bytes = self.raw_bytes = 0

    def accept(self, record):
        prefix, body, suffix = raw_parts(record)
        length = len(prefix) + len(body) + len(suffix)
        if length > STREAM_MAX - self.raw_bytes:
            raise Error('limit', record.start, 'canonical CTP output bytes')
        for part in (prefix, body, suffix):
            self.digest.update(part)
            if self.output is not None:
                write_all(self.output, part)
        self.raw_bytes += length
        self.records += 1
        self.body_bytes += len(body)
        if self.encoder is not None:
            self.encoder.begin(record.headers)
            self.encoder.feed(body)
            self.encoder.end(record.trailers)

    def result(self):
        return dict(records=self.records, body_bytes=self.body_bytes, raw_bytes=self.raw_bytes,
                    ctp_sha256=self.digest.hexdigest())


def scan(stream, reader):
    read = getattr(stream, 'read1', stream.read)
    while True:
        data = read(IO_SIZE)
        if not data:
            if data is None:
                raise OSError('input made no progress')
            reader.finish()
            return
        reader.feed(data)


def inspect_stream(stream, reader_type):
    summary = Summary()
    scan(stream, reader_type(summary.accept))
    return summary.result()


def identity(info):
    return info.st_dev, info.st_ino


def check_target(target, source):
    try:
        info = target.lstat()
    except FileNotFoundError:
        return
    if not stat.S_ISREG(info.st_mode):
        raise Error('target', detail='output must be a regular file')
    if identity(info) == identity(os.fstat(source.fileno())):
        raise Error('target', detail='input and output are the same file')


def check_private(info):
    return (stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and
            info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600)


def reap_stage(lock, parent, prefix):
    lock.seek(0)
    marker = lock.read(512).split()
    if len(marker) == 3:
        name, device, inode = marker
        if name.startswith(os.fsencode(prefix)) and b'/' not in name:
            candidate = parent / os.fsdecode(name)
            try:
                info = candidate.lstat()
            except FileNotFoundError:
                pass
            else:
                if check_private(info) and (str(info.st_dev).encode(), str(info.st_ino).encode()) == (device, inode):
                    candidate.unlink()
    lock.seek(0)
    lock.truncate()
    lock.flush()


def test_barrier():
    value = os.environ.get('CTR_TEST_BARRIER')
    if value is None:
        return
    ready, release = map(int, value.split(','))
    os.write(ready, b'R')
    if not select.select([release], [], [], 30)[0] or os.read(release, 1) != b'G':
        raise Error('barrier', detail='publication barrier expired or closed')


def publish(mode, source, destination):
    target = Path(destination)
    if not target.name or target.name.startswith('.ctr-'):
        raise Error('target', detail='invalid or reserved output name')
    target = target.parent.resolve(strict=True) / target.name
    key = hashlib.sha256(os.fsencode(target.name)).hexdigest()
    lock_path = target.parent / ('.ctr-lock-' + key)
    prefix = '.ctr-stage-' + key + '-'
    flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(lock_path, flags, 0o600), 'r+b') as lock:
        if not check_private(os.fstat(lock.fileno())):
            raise Error('target', detail='unsafe lock file')
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise Error('busy', detail='output locked') from exc
        check_target(target, source)
        reap_stage(lock, target.parent, prefix)
        fd, path = tempfile.mkstemp(prefix=prefix, dir=target.parent)
        stage = Path(path)
        replaced = False
        try:
            with os.fdopen(fd, 'w+b', buffering=0) as output:
                device, inode = identity(os.fstat(output.fileno()))
                write_all(lock, os.fsencode(stage.name) + f' {device} {inode}\n'.encode())
                lock.flush()
                os.fsync(lock.fileno())
                if mode == 'encode':
                    encoder = Encoder(lambda part: write_all(output, part))
                    summary = Summary(encoder=encoder)
                    scan(source, RawReader(summary.accept))
                    encoder.finish()
                    verify_type = Decoder
                else:
                    summary = Summary(output=output)
                    scan(source, Decoder(summary.accept))
                    verify_type = RawReader
                expected = summary.result()
                output.seek(0)
                if inspect_stream(output, verify_type) != expected:
                    raise Error('verification', detail='staged output differs')
                os.fsync(output.fileno())
            directory = os.open(target.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                test_barrier()
                check_target(target, source)
                os.replace(stage, target)
                replaced = True
                try:
                    os.fsync(directory)
                except OSError as exc:
                    raise Error('publication_uncertain', detail=str(exc)) from exc
            finally:
                os.close(directory)
            return expected
        finally:
            if not replaced:
                stage.unlink(missing_ok=True)
            lock.seek(0)
            lock.truncate()


def execute(mode, input_path, output_path=None):
    if input_path == '-':
        source = nullcontext(sys.stdin.buffer)
    else:
        fd = os.open(input_path, os.O_RDONLY | os.O_NONBLOCK)
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            os.close(fd)
            raise Error('input', detail='input must be a regular file or stdin')
        source = os.fdopen(fd, 'rb')
    with source as stream:
        if mode == 'verify':
            return inspect_stream(stream, Decoder)
        return publish(mode, stream, output_path)


def main(argv=None):
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest='mode', required=True)
    for mode in ('encode', 'decode', 'verify'):
        command = commands.add_parser(mode)
        command.add_argument('input')
        if mode != 'verify':
            command.add_argument('-o', required=True)
    args = parser.parse_args(argv)
    try:
        result = execute(args.mode, args.input, getattr(args, 'o', None))
    except (Error, OSError) as exc:
        print(json.dumps(dict(category=getattr(exc, 'category', 'io'),
                              offset=getattr(exc, 'offset', None),
                              detail=getattr(exc, 'detail', str(exc)))), file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0
