import hashlib
import os
from pathlib import Path
import stat
import struct
import subprocess
import sys
import time
import tempfile
import unittest
from unittest.mock import patch

import chunked_transfer_records as ctr
from chunked_transfer_records.cli import execute, write_all
PYTHON = sys.executable or os.readlink('/proc/self/exe')

from reference import BODY, GOLDEN, HEAD, TAIL, alternate, interpret, plain, seal


class Streams(unittest.TestCase):
    def failure(self, data, category, offset=None, reader_type=ctr.Decoder):
        got = []
        decoder = reader_type(got.append)
        with self.assertRaises(ctr.Error) as cm:
            decoder.feed(data)
            decoder.finish()
        self.assertEqual(category, cm.exception.category)
        if offset is not None:
            self.assertEqual(offset, cm.exception.offset)
        self.assertEqual([], got)
        self.assertEqual('failed', decoder.status)
        with self.assertRaises(ctr.Error):
            decoder.feed(b'')
        return decoder

    def test_golden_every_split_and_combined_offsets(self):
        self.assertEqual([(HEAD, BODY, TAIL, 0, 79)], interpret(GOLDEN))
        variant = seal(b'CTR\1X-A:one\r\nx-a:two\r\n\r\n01;a=("a\\\"",("\\\\",f))\r\nA\r\n'
                       b'2\r\n\x00Z\r\n0\r\nX-END:ok\r\n\r\n')
        stream = GOLDEN + variant + GOLDEN
        expected = interpret(stream)
        self.assertEqual([79, 79 + len(variant), 158 + len(variant)], [row[-1] for row in expected])
        for split in range(len(stream) + 1):
            records = []
            decoder = ctr.Decoder(records.append)
            decoder.feed(stream[:split])
            decoder.feed(stream[split:])
            decoder.finish()
            self.assertEqual(expected, [(r.headers, r.body, r.trailers, r.start, r.end) for r in records])
        for split in range(4):
            parts = []
            encoder = ctr.Encoder(parts.append)
            encoder.begin(HEAD)
            encoder.feed(BODY[:split])
            encoder.feed(BODY[split:])
            encoder.end(TAIL)
            encoder.finish()
            self.assertEqual(GOLDEN, b''.join(parts))

    def test_truncation_every_offset_and_tail(self):
        for reader, stream in ((ctr.Decoder, GOLDEN), (ctr.RawReader, plain(HEAD, BODY, TAIL))):
            for i in range(1, len(stream)):
                self.failure(stream[:i], 'truncated', i, reader)
        got = []
        decoder = ctr.Decoder(got.append)
        with self.assertRaises(ctr.Error) as cm:
            decoder.feed(GOLDEN + b'x')
        self.assertEqual(('magic', 79, 79, 1), (cm.exception.category, cm.exception.offset, decoder.offset, len(got)))
        self.failure(b'X', 'magic', 0)
        self.failure(b'CTR\2', 'version', 3)
        self.failure(GOLDEN[:-1] + bytes([GOLDEN[-1] ^ 1]), 'checksum', 47)

    def test_malformed_with_correct_digest(self):
        for row, category in ((b'00', 'size'), (b'0;k=v', 'size'), (b'123456789', 'size'),
                              (b'10001', 'limit'), (b'1;a="oops', 'extension'),
                              (br'1;a="\n"', 'extension'), (b'1;a=(x,)', 'extension'),
                              (b'1;a=((((x))))', 'limit'), (b'1;a=x;A=y', 'extension'),
                              (b'1;a=(' + b'x,' * 32 + b'x)', 'limit'),
                              (b'1;a="' + b'x' * 129 + b'"', 'limit'), (b'1' * 511, 'limit')):
            with self.subTest(row=row):
                self.failure(seal(b'CTR\1\r\n' + row + b'\r\nx\r\n0\r\n\r\n'), category)
        for row, category in ((b' x:fold', 'field'), (b'x:\x7f', 'field'), (b'Trailer:', 'field'),
                              (b'Content-Length:0', 'field'), (b'transfer-encoding:chunked', 'field'),
                              (b'x:\n', 'crlf'), (b'x:\rX', 'crlf')):
            self.failure(seal(b'CTR\1' + row + b'\r\n\r\n0\r\n\r\n'), category)
            self.failure(seal(b'CTR\1\r\n0\r\n' + row + b'\r\n\r\n'), category)
        self.failure(seal(b'CTR\1\r\n1\r\nx\n\r\n0\r\n\r\n'), 'crlf', 10)

    def test_limits(self):
        self.failure(b'CTP\1\r\n' + struct.pack('<I', 1048577), 'limit', 6, ctr.RawReader)
        self.failure(seal(b'CTR\1\r\n' + b'1\r\nx\r\n' * 2049 + b'0\r\n\r\n'), 'limit')
        self.failure(seal(b'CTR\1\r\n' + (b'10000\r\n' + b'x' * 65536 + b'\r\n') * 16 + b'1\r\nx\r\n0\r\n\r\n'), 'limit')
        self.failure(seal(b'CTR\1' + b'x:\r\n' * 65 + b'\r\n0\r\n\r\n'), 'limit')
        self.failure(seal(b'CTR\1' + (b'x:' + b'x' * 1024 + b'\r\n') * 16 + b'\r\n0\r\n\r\n'), 'limit')
        empty = alternate((), b'', ())
        decoder = ctr.Decoder(lambda _: None)
        with self.assertRaisesRegex(ctr.Error, 'record count'):
            decoder.feed(empty * 4097)
        self.assertEqual(4096, decoder.records)
        encoder = ctr.Encoder(lambda _: None)
        body = b'x' * (1 << 20)
        for _ in range(31):
            encoder.begin(())
            encoder.feed(body)
            encoder.end(())
        encoder.begin(())
        credited = encoder.output_bytes
        with self.assertRaisesRegex(ctr.Error, 'wire output bytes'):
            encoder.feed(body)
        self.assertEqual(credited, encoder.output_bytes)

    def test_empty_isolation_failure_reentry_and_reset(self):
        a, b = [], []
        left, right = ctr.Decoder(a.append), ctr.Decoder(b.append)
        left.feed(GOLDEN[:32])
        right.feed(alternate((), b'', ()))
        right.finish()
        left.feed(GOLDEN[32:])
        left.finish()
        self.assertEqual((BODY, b''), (a[0].body, b[0].body))
        left.reset(lambda _: left.reset(a.append))
        with self.assertRaises(ctr.Error):
            left.feed(GOLDEN)
        self.assertEqual(('failed', 79, 0), (left.status, left.offset, left.records))
        left.reset(a.append)
        left.feed(GOLDEN)
        left.finish()
        self.assertEqual((0, 79), (a[-1].start, a[-1].end))
        right.reset(b.append)
        right.finish()
        self.assertEqual(0, right.records)
        encoder = ctr.Encoder(lambda _: (_ for _ in ()).throw(OSError('sink')))
        with self.assertRaisesRegex(ctr.Error, 'receiver'):
            encoder.begin(())
        parts = []
        encoder.reset(parts.append)
        encoder.begin(())
        with self.assertRaisesRegex(ctr.Error, 'truncated'):
            encoder.finish()
        encoder.reset(parts.append)
        encoder.finish()

    def test_short_writes(self):
        result = bytearray()

        class Sink:
            def write(self, data):
                result.extend(data[:3])
                return min(3, len(data))

        write_all(Sink(), GOLDEN * 300)
        self.assertEqual(GOLDEN * 300, result)
        with self.assertRaises(OSError):
            write_all(type('Stalled', (), {'write': lambda self, data: 0})(), GOLDEN)


class CLI(unittest.TestCase):
    def test_stdin_short_reads_and_atomic_late_failure(self):
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp) / 'out'
            with subprocess.Popen([PYTHON, '-B', '-m', 'chunked_transfer_records', 'decode', '-', '-o', str(target)],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
                try:
                    for start in range(0, len(GOLDEN), 7):
                        os.write(proc.stdin.fileno(), GOLDEN[start:start + 7])
                        time.sleep(0.005)
                    out, err = proc.communicate(timeout=10)
                    self.assertEqual(0, proc.returncode, err)
                    self.assertIn(hashlib.sha256(plain(HEAD, BODY, TAIL)).hexdigest().encode(), out)
                finally:
                    if proc.poll() is None:
                        proc.kill()
            expected = plain(HEAD, BODY, TAIL)
            self.assertEqual(expected, target.read_bytes())
            bad = subprocess.run([PYTHON, '-B', '-m', 'chunked_transfer_records', 'decode', '-', '-o', str(target)],
                                 input=GOLDEN * 2 + GOLDEN[:-1], capture_output=True, timeout=10)
            self.assertNotEqual(0, bad.returncode)
            self.assertIn(b'truncated', bad.stderr)
            self.assertEqual(expected, target.read_bytes())

    def test_target_checks(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / 'input'
            source.write_bytes(GOLDEN)
            hard = Path(temp) / 'hard'
            hard.hardlink_to(source)
            link = Path(temp) / 'link'
            link.symlink_to(source)
            fifo = Path(temp) / 'fifo'
            os.mkfifo(fifo)
            for path in (source, hard, link, fifo, Path(temp)):
                result = subprocess.run([PYTHON, '-B', '-m', 'chunked_transfer_records', 'decode',
                                         str(source), '-o', str(path)], capture_output=True, timeout=10)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(b'"target"', result.stderr)
            self.assertEqual(GOLDEN, source.read_bytes())

    def test_directory_sync_failure_is_after_publication(self):
        with tempfile.TemporaryDirectory() as temp:
            source, target = Path(temp) / 'input', Path(temp) / 'out'
            source.write_bytes(GOLDEN)
            target.write_bytes(b'previous')
            original_fsync = os.fsync

            def reject_directory(fd):
                if stat.S_ISDIR(os.fstat(fd).st_mode):
                    raise OSError('directory fsync failed')
                original_fsync(fd)

            with patch('chunked_transfer_records.cli.os.fsync', side_effect=reject_directory):
                with self.assertRaisesRegex(ctr.Error, 'publication_uncertain'):
                    execute('decode', str(source), str(target))
            self.assertEqual(plain(HEAD, BODY, TAIL), target.read_bytes())
            self.assertFalse(list(Path(temp).glob('.ctr-stage-*')))

    def test_closed_release_pipe_aborts_publication(self):
        with tempfile.TemporaryDirectory() as temp:
            source, target = Path(temp) / 'input', Path(temp) / 'out'
            source.write_bytes(GOLDEN)
            ready_r, ready_w = os.pipe()
            release_r, release_w = os.pipe()
            try:
                os.close(release_w)
                env = dict(os.environ, CTR_TEST_BARRIER=f'{ready_w},{release_r}')
                cmd = [PYTHON, '-B', '-m', 'chunked_transfer_records', 'decode', str(source), '-o', str(target)]
                result = subprocess.run(cmd, env=env, pass_fds=(ready_w, release_r), capture_output=True, timeout=10)
                self.assertEqual(b'R', os.read(ready_r, 1))
                self.assertEqual(1, result.returncode)
                self.assertIn(b'"barrier"', result.stderr)
                self.assertFalse(target.exists())
                self.assertFalse(list(Path(temp).glob('.ctr-stage-*')))
            finally:
                for fd in (ready_r, ready_w, release_r):
                    os.close(fd)
