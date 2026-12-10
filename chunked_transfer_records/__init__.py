"""Incremental CTR v1 and CTP v1 streams."""
from dataclasses import dataclass
import hashlib
import re
import struct

IO_SIZE = 16384
STREAM_MAX = 32 << 20
RECORD_MAX = 3 << 20
BODY_MAX = 1 << 20
FIELD_MAX = 16384
RECORDS_MAX = 4096
NAME = re.compile(rb'[a-zA-Z0-9-]{1,64}')
VALUE = re.compile(rb'[ -~]{0,1024}')
TOKEN_BYTES = frozenset(b'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-')
HEX_BYTES = frozenset(b'0123456789abcdefABCDEF')
FORBIDDEN = {b'content-length', b'transfer-encoding', b'trailer'}


class Error(Exception):
    def __init__(self, category, offset=None, detail=''):
        self.category, self.offset, self.detail = category, offset, detail
        super().__init__(category, offset, detail)


@dataclass(frozen=True)
class Record:
    headers: tuple
    body: bytes
    trailers: tuple
    start: int
    end: int


def field(name, value, offset):
    if not isinstance(name, bytes) or not NAME.fullmatch(name):
        raise Error('field', offset, 'invalid name')
    name = name.lower()
    if name in FORBIDDEN or not isinstance(value, bytes) or not VALUE.fullmatch(value):
        raise Error('field', offset, 'invalid or forbidden field')
    return name, value


def field_bytes(fields, offset):
    result = bytearray()
    for count, (name, value) in enumerate(fields, 1):
        if count > 64:
            raise Error('limit', offset, 'field count')
        name, value = field(name, value, offset)
        if len(result) + len(name) + len(value) + 5 > FIELD_MAX:
            raise Error('limit', offset, 'field section')
        result.extend(name + b':' + value + b'\r\n')
    return bytes(result) + b'\r\n'


def raw_parts(record):
    yield b'CTP\x01' + field_bytes(record.headers, record.start) + struct.pack('<I', len(record.body))
    yield record.body
    yield field_bytes(record.trailers, record.start)


class ChunkLine:
    """Incremental grammar with one-byte lookahead and a bounded call stack."""

    def __init__(self, offset):
        self.offset = offset
        self.i = -1
        self.nodes = 0
        self.error = None
        self.size = None
        self.parser = self.parse()
        next(self.parser)

    def advance(self):
        self.byte = yield
        self.i += 1

    def push(self, byte):
        if self.error is None:
            try:
                self.parser.send(byte)
            except StopIteration as end:
                self.size = end.value
            except Error as exc:
                # Keep scanning for framing errors until the whole line arrives.
                self.error = exc

    def finish(self):
        self.push(None)
        if self.error is not None:
            raise self.error
        return self.size

    def fail(self, detail, category='extension', index=None):
        raise Error(category, self.offset + (self.i if index is None else index), detail)

    def token(self, maximum):
        value = bytearray()
        while self.byte in TOKEN_BYTES:
            if len(value) == maximum:
                self.fail('invalid token')
            value.append(self.byte)
            yield from self.advance()
        if not value:
            self.fail('expected token')
        return bytes(value)

    def value(self, depth):
        self.nodes += 1
        if self.nodes > 32:
            self.fail('value count', 'limit')
        if self.byte == ord('('):
            if depth == 3:
                self.fail('list depth', 'limit')
            yield from self.advance()
            yield from self.value(depth + 1)
            while self.byte == ord(','):
                yield from self.advance()
                yield from self.value(depth + 1)
            if self.byte != ord(')'):
                self.fail('expected list close')
            yield from self.advance()
        elif self.byte == ord('"'):
            yield from self.advance()
            length = 0
            while self.byte != ord('"'):
                if self.byte == 92:
                    yield from self.advance()
                    if self.byte not in (34, 92):
                        self.fail('invalid escape')
                elif self.byte is None or not 32 <= self.byte <= 126:
                    self.fail('invalid or unterminated string')
                length += 1
                if length > 128:
                    self.fail('string length', 'limit')
                yield from self.advance()
            yield from self.advance()
        else:
            yield from self.token(64)

    def parse(self):
        yield from self.advance()
        digits = bytearray()
        while self.byte in HEX_BYTES:
            if len(digits) == 8:
                self.fail('invalid hexadecimal length', 'size', 0)
            digits.append(self.byte)
            yield from self.advance()
        if not digits or self.byte not in (None, ord(';')):
            self.fail('invalid hexadecimal length', 'size', 0)
        size = int(digits, 16)
        if size == 0 and (digits != b'0' or self.byte is not None):
            self.fail('nonliteral zero', 'size', 0)
        if size > 65536:
            self.fail('block length', 'limit', 0)
        keys = set()
        while self.byte is not None:
            if len(keys) == 8:
                self.fail('extension count', 'limit')
            if self.byte != ord(';'):
                self.fail('expected semicolon')
            yield from self.advance()
            key = (yield from self.token(32)).lower()
            if key in keys or self.byte != ord('='):
                self.fail('duplicate key or missing equals')
            keys.add(key)
            yield from self.advance()
            yield from self.value(0)
        return size


class Session:
    def __init__(self, receiver):
        self.busy = False
        self.reset(receiver)

    def reset(self, receiver):
        if self.busy:
            raise Error('state', self.offset, 'reentry')
        if not callable(receiver):
            raise TypeError('receiver must be callable')
        self.receiver = receiver
        self.offset = self.records = 0
        self.status = 'open'
        self.error = None
        self._reset()

    def _run(self, operation, *args):
        if self.busy or self.status != 'open':
            raise Error('state', self.offset, 'reentry or closed session')
        self.busy = True
        try:
            return operation(*args)
        except BaseException as exc:
            self.status = 'failed'
            self.error = Error(exc.category, exc.offset, exc.detail) if isinstance(exc, Error) else Error('input', self.offset)
            raise
        finally:
            self.busy = False

    def _send(self, value):
        try:
            self.receiver(value)
        except Error:
            raise
        except Exception as exc:
            raise Error('receiver', self.offset, str(exc)) from exc


class _Reader(Session):
    def _reset(self):
        self.start = 0
        self.state = 'magic'
        self.buffer = bytearray()
        self.body = bytearray()
        self.section = []
        self.headers = ()
        self.section_bytes = self.blocks = 0
        self.remaining = 0
        self.chunk_line = None
        self.digest = hashlib.sha256() if self.wire else None

    def feed(self, data):
        return self._run(self._feed, data)

    def finish(self):
        return self._run(self._finish)

    def _finish(self):
        if self.state != 'magic' or self.buffer:
            raise Error('truncated', self.offset, 'unexpected EOF')
        self.status = 'finished'

    def _consume(self, data):
        if self.digest is not None and self.state != 'digest':
            self.digest.update(data)
        self.offset += len(data)

    def _feed(self, data):
        data = memoryview(data).cast('B')
        i = 0
        while i < len(data):
            budget = STREAM_MAX - self.offset
            if self.wire:
                budget = min(budget, RECORD_MAX - (self.offset - self.start))
            if budget <= 0:
                raise Error('limit', self.offset, 'input bytes')
            state = self.state
            if state in ('body', 'raw_body'):
                size = min(self.remaining, len(data) - i, budget, IO_SIZE)
                part = data[i:i + size]
                self._consume(part)
                self.body.extend(part)
                i += size
                self.remaining -= size
                if not self.remaining:
                    self.state = 'body_crlf' if self.wire else 'trailers'
                continue
            if state in ('digest', 'length'):
                width = 32 if state == 'digest' else 4
                size = min(width - len(self.buffer), len(data) - i, budget)
                part = data[i:i + size]
                self._consume(part)
                self.buffer.extend(part)
                i += size
                if len(self.buffer) == width:
                    value = bytes(self.buffer)
                    self.buffer.clear()
                    if state == 'length':
                        self._body_length(int.from_bytes(value, 'little'), self.offset - 4)
                    elif value != self.digest.digest():
                        raise Error('checksum', self.offset - 32, 'SHA-256 mismatch')
                    else:
                        self._deliver()
                continue
            byte = data[i]
            pos = self.offset
            if state == 'magic':
                if self.records == RECORDS_MAX:
                    raise Error('limit', pos, 'record count')
                index = len(self.buffer)
                magic = b'CTR\x01' if self.wire else b'CTP\x01'
                if byte != magic[index]:
                    raise Error('version' if index == 3 else 'magic', pos)
            elif state == 'body_crlf':
                if byte != b'\r\n'[len(self.buffer)]:
                    raise Error('crlf', pos)
            else:
                self._line_byte(byte, pos)
                if state == 'chunk' and byte not in (10, 13):
                    self.chunk_line.push(byte)
            self._consume(data[i:i + 1])
            self.buffer.append(byte)
            i += 1
            if state == 'magic' and len(self.buffer) == 4:
                self.buffer.clear()
                self.state = 'headers'
            elif state == 'body_crlf' and len(self.buffer) == 2:
                self.buffer.clear()
                self._start_chunk()
            elif state in ('headers', 'trailers', 'chunk') and byte == 10:
                line_start = self.offset - len(self.buffer)
                line = bytes(self.buffer[:-2]) if state != 'chunk' else None
                self.buffer.clear()
                self._line_complete(state, line, line_start)

    def _start_chunk(self):
        self.state = 'chunk'
        self.chunk_line = ChunkLine(self.offset)

    def _line_byte(self, byte, pos):
        fields = self.state != 'chunk'
        line_limit = 1091 if fields else 512
        if len(self.buffer) >= line_limit or (fields and self.section_bytes == FIELD_MAX):
            raise Error('limit', pos, 'line or section bytes')
        after_cr = bool(self.buffer and self.buffer[-1] == 13)
        if after_cr != (byte == 10):
            raise Error('crlf', pos)
        if byte not in (10, 13) and not 32 <= byte <= 126:
            raise Error('field' if fields else 'size', pos, 'invalid ASCII')
        if fields:
            self.section_bytes += 1

    def _line_complete(self, state, line, pos):
        if state == 'chunk':
            length = self.chunk_line.finish()
            self.chunk_line = None
            if length:
                self._body_length(length, pos)
            else:
                self.state = 'trailers'
        elif line:
            if len(self.section) == 64:
                raise Error('limit', pos, 'field count')
            name, sep, value = line.partition(b':')
            if not sep:
                raise Error('field', pos, 'missing colon')
            self.section.append(field(name, value, pos))
        elif state == 'headers':
            self.headers = tuple(self.section)
            self.section.clear()
            self.section_bytes = 0
            if self.wire:
                self._start_chunk()
            else:
                self.state = 'length'
        elif self.wire:
            self.state = 'digest'
        else:
            self._deliver()

    def _body_length(self, length, pos):
        if length > BODY_MAX - len(self.body):
            raise Error('limit', pos, 'body length')
        if self.wire:
            if self.blocks == 2048:
                raise Error('limit', pos, 'block count')
            minimum = length + 2 + 3 + 2 + 32
            if minimum > RECORD_MAX - (self.offset - self.start):
                raise Error('limit', pos, 'record bytes')
            self.blocks += 1
        else:
            minimum = length + 2
        if minimum > STREAM_MAX - self.offset:
            raise Error('limit', pos, 'stream bytes')
        self.remaining = length
        self.state = ('body' if self.wire else 'raw_body') if length else 'trailers'

    def _deliver(self):
        self._send(Record(self.headers, bytes(self.body), tuple(self.section), self.start, self.offset))
        self.records += 1
        self._reset()
        self.start = self.offset


class Decoder(_Reader):
    wire = True


class RawReader(_Reader):
    wire = False


class Encoder(Session):
    def _reset(self):
        self.digest = None
        self.pending = bytearray()
        self.body_length = self.output_bytes = self.record_start = 0

    def begin(self, headers):
        return self._run(self._begin, headers)

    def feed(self, data):
        return self._run(self._body, data)

    def end(self, trailers):
        return self._run(self._end, trailers)

    def finish(self):
        return self._run(self._finish)

    def _finish(self):
        if self.digest is not None:
            raise Error('truncated', self.offset, 'unfinished record')
        self.status = 'finished'

    def _input_budget(self, size):
        if size > STREAM_MAX - self.offset:
            raise Error('limit', self.offset, 'canonical input bytes')

    def _budget(self, size):
        if (size > STREAM_MAX - self.output_bytes or
                size > RECORD_MAX - (self.output_bytes - self.record_start)):
            raise Error('limit', self.offset, 'wire output bytes')

    def _emit(self, data, *, hashed=True):
        self._budget(len(data))
        if hashed:
            self.digest.update(data)
        for i in range(0, len(data), IO_SIZE):
            part = data[i:i + IO_SIZE]
            self._send(part)
            self.output_bytes += len(part)

    def _begin(self, headers):
        if self.digest is not None:
            raise Error('state', self.offset, 'record already open')
        if self.records == RECORDS_MAX:
            raise Error('limit', self.offset, 'record count')
        section = field_bytes(headers, self.offset + 4)
        self.record_start = self.output_bytes
        self._budget(4 + len(section) + 37)
        self._input_budget(8 + len(section))
        self.offset += 8 + len(section)
        self.digest = hashlib.sha256()
        self.body_length = 0
        self._emit(b'CTR\x01' + section)

    def _block(self, block):
        size = format(len(block), 'x').encode('ascii')
        self._emit(size + b'\r\n' + block + b'\r\n')

    def _body(self, data):
        if self.digest is None:
            raise Error('state', self.offset, 'no open record')
        data = memoryview(data).cast('B')
        if len(data) > BODY_MAX - self.body_length:
            raise Error('limit', self.offset, 'body length')
        full, rest = divmod(len(self.pending) + len(data), 4096)
        self._budget(full * 4104 + (rest + len(format(rest, 'x')) + 4 if rest else 0) + 37)
        self._input_budget(len(data))
        i = 0
        while i < len(data):
            size = min(4096 - len(self.pending), len(data) - i)
            self.pending.extend(data[i:i + size])
            self.offset += size
            self.body_length += size
            i += size
            if len(self.pending) == 4096:
                self._block(bytes(self.pending))
                self.pending.clear()

    def _end(self, trailers):
        if self.digest is None:
            raise Error('state', self.offset, 'no open record')
        section = field_bytes(trailers, self.offset)
        tail = b'0\r\n' + section
        extra = len(self.pending) + len(format(len(self.pending), 'x')) + 4 if self.pending else 0
        self._budget(extra + len(tail) + 32)
        self._input_budget(len(section))
        self.offset += len(section)
        if self.pending:
            self._block(bytes(self.pending))
            self.pending.clear()
        self._emit(tail)
        self._emit(self.digest.digest(), hashed=False)
        self.digest = None
        self.records += 1


from .archive import MAX_REQUEST, Archive  # noqa: E402
