"""Independent cursor-based interpreter and fixture writers for finite inputs."""
import hashlib
import re
import struct


def sections(fields):
    return b''.join(n.lower() + b':' + v + b'\r\n' for n, v in fields) + b'\r\n'


def plain(head, body, tail):
    return b'CTP\x01' + sections(head) + struct.pack('<I', len(body)) + body + sections(tail)


def seal(prefix):
    return prefix + hashlib.sha256(prefix).digest()


def alternate(head, body, tail):
    extension = br';X=("a\"b",(tok,"\\"));z=""'
    cuts = [body[i:i + 7919] for i in range(0, len(body), 7919)]
    return seal(b'CTR\x01' + sections(head) + b''.join(
        f'{len(part):08X}'.encode() + extension + b'\r\n' + part + b'\r\n' for part in cuts
    ) + b'0\r\n' + sections(tail))


LEX = re.compile(rb'[A-Za-z0-9_-]+|"(?:[ !#-\[\]-~]|\\["\\])*"|[;,=()]')


def interpret(data):
    if len(data) > 32 * 1024**2:
        raise ValueError('stream')
    pos = 0

    def check(condition):
        if not condition:
            raise ValueError(f'invalid reference stream at {pos}')

    def take(count):
        nonlocal pos
        check(pos + count <= len(data))
        old = pos
        pos += count
        return data[old:pos]

    def line(limit):
        end = data.find(b'\r\n', pos, pos + limit)
        check(end >= 0)
        return take(end + 2 - pos)[:-2]

    def fields():
        start = pos
        items = []
        while row := line(1091):
            match = re.fullmatch(rb'([A-Za-z0-9-]{1,64}):([ -~]{0,1024})', row)
            check(match is not None and len(items) < 64 and pos - start <= 16382)
            name, value = match.groups()
            name = name.lower()
            check(name not in (b'transfer-encoding', b'content-length', b'trailer'))
            items.append((name, value))
        check(pos - start <= 16384)
        return tuple(items)

    def chunk_size(row):
        digits, _, _ = row.partition(b';')
        check(re.fullmatch(rb'[0-9a-fA-F]{1,8}', digits) is not None)
        size = int(digits, 16)
        check(size <= 65536 and (size != 0 or row == b'0'))
        suffix = row[len(digits):]
        tokens = LEX.findall(suffix)
        check(b''.join(tokens) == suffix)
        keys = set()
        nodes = depth = 0
        i = 0
        while i < len(tokens):
            check(i + 3 < len(tokens) and tokens[i] == b';' and tokens[i + 2] == b'=')
            key = tokens[i + 1].lower()
            check(re.fullmatch(rb'[a-z0-9_-]{1,32}', key) is not None and key not in keys and len(keys) < 8)
            keys.add(key)
            i += 3
            while True:
                check(i < len(tokens))
                value = tokens[i]
                i += 1
                nodes += 1
                check(nodes <= 32)
                if value == b'(':
                    depth += 1
                    check(depth <= 3)
                    continue
                if value.startswith(b'"'):
                    check(len(re.sub(rb'\\["\\]', b'x', value[1:-1])) <= 128)
                else:
                    check(re.fullmatch(rb'[a-zA-Z0-9_-]{1,64}', value) is not None)
                while depth and i < len(tokens) and tokens[i] == b')':
                    depth -= 1
                    i += 1
                if not depth:
                    break
                check(i < len(tokens) and tokens[i] == b',')
                i += 1
        return size

    result = []
    while pos < len(data):
        start = pos
        check(len(result) < 4096 and take(4) == b'CTR\x01')
        head = fields()
        blocks = []
        total = 0
        while size := chunk_size(line(512)):
            total += size
            check(total <= 1048576 and len(blocks) < 2048 and pos + size + 2 - start <= 3 * 1024**2)
            blocks.append(take(size))
            check(take(2) == b'\r\n')
        tail = fields()
        expected = hashlib.sha256(data[start:pos]).digest()
        check(take(32) == expected and pos - start <= 3 * 1024**2)
        result.append((head, b''.join(blocks), tail, start, pos))
    return result


GOLDEN = (b'CTR\x01x-a:one\r\nx-a:two\r\n\r\n3\r\nA\x00Z\r\n0\r\nx-end:ok\r\n\r\n'
          + bytes.fromhex('fc31940e8cbceb6fde810b2eaf87202f890b8998b63d9cf2089a1efe56b7ce10'))
HEAD = ((b'x-a', b'one'), (b'x-a', b'two'))
TAIL = ((b'x-end', b'ok'),)
BODY = b'A\x00Z'
