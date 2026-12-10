import hashlib
from pathlib import Path
import tempfile
import threading
import unittest

import chunked_transfer_records as ctr
from chunked_transfer_records import Archive, Error, RawReader

from reference import GOLDEN, HEAD, TAIL, alternate, interpret, plain, seal


def ctp_records(data):
    """Consume bytes through the existing CTP v1 entry point."""
    records = []
    reader = RawReader(records.append)
    reader.feed(data)
    reader.finish()
    return records


def write(path, data):
    path.write_bytes(data)
    return str(path)


def reseal(data, start, end):
    """Recompute the record digest after an equal-length in-place mutation."""
    data = bytearray(data)
    data[end - 32:end] = hashlib.sha256(bytes(data[start:end - 32])).digest()
    return bytes(data)


def malformed_extension(data, start, end):
    """Replace a chunk extension with an equal-length illegal one, valid digest."""
    pos = start
    line_end = data.index(b'\r\n', pos) + 2
    while b';' not in data[pos:line_end - 2]:
        pos = line_end
        line_end = data.index(b'\r\n', pos) + 2
    line = data[pos:line_end]
    cut = line.index(b';') + 1
    # Same-length key whose '@' is outside the token alphabet: extension error.
    key = bytearray(line[cut:line.index(b'=')])
    key[-1] = ord('@')
    corrupted = line[:cut] + bytes(key) + line[line.index(b'='):]
    assert len(corrupted) == len(line)
    rebuilt = data[:pos] + corrupted + data[line_end:]
    return reseal(rebuilt, start, end)


class ArchiveAcceptance(unittest.TestCase):
    def test_empty_archive_accepts_and_serves_empty_stream(self):
        with tempfile.TemporaryDirectory() as temp:
            path = write(Path(temp) / 'empty.ctr', b'')
            archive = Archive()
            self.assertEqual({'records': 0, 'raw_bytes': 0}, archive.accept(path))
            self.assertTrue(archive.active)
            self.assertEqual(b'', archive.retrieve(()))
            with self.assertRaises(Error) as cm:
                archive.retrieve([0])
            self.assertEqual(('limit', 0), (cm.exception.category, cm.exception.offset))

    def test_rejected_candidate_keeps_old_version_with_decoder_coordinates(self):
        with tempfile.TemporaryDirectory() as temp:
            good = write(Path(temp) / 'good.ctr', GOLDEN)
            archive = Archive()
            archive.accept(good)
            bad_data = GOLDEN[:-1] + bytes([GOLDEN[-1] ^ 1])
            bad = write(Path(temp) / 'bad.ctr', bad_data)
            with self.assertRaises(Error) as cm:
                archive.accept(bad)
            self.assertEqual(('checksum', 47), (cm.exception.category, cm.exception.offset))
            self.assertTrue(archive.active)
            # Previously active version still serves the original request.
            self.assertEqual(plain(HEAD, b'A\x00Z', TAIL), archive.retrieve([0]))

    def test_truncated_and_malformed_candidates_are_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            archive = Archive()
            base = Path(temp)
            with self.assertRaises(Error) as cm:
                archive.accept(write(base / 'trunc', GOLDEN[:40]))
            self.assertEqual(('truncated', 40), (cm.exception.category, cm.exception.offset))
            self.assertFalse(archive.active)
            illegal = seal(b'CTR\1\r\n1;a="oops\r\nx\r\n0\r\n\r\n')
            with self.assertRaises(Error) as cm:
                archive.accept(write(base / 'ext', illegal))
            self.assertEqual('extension', cm.exception.category)

    def test_illegal_extension_with_valid_digest_uses_origins_offset(self):
        with tempfile.TemporaryDirectory() as temp:
            head = alternate(((b'X-A', b'one'),), b'abc', ())
            rows = interpret(head)
            corrupted = malformed_extension(head, rows[0][3], rows[0][4])
            # The standalone Decoder is the existing validation entry point;
            # acceptance must report the same category and origin offset.
            with self.assertRaises(Error) as expected:
                decoder = ctr.Decoder(lambda _: None)
                decoder.feed(corrupted)
                decoder.finish()
            archive = Archive()
            with self.assertRaises(Error) as cm:
                archive.accept(write(Path(temp) / 'bad.ctr', corrupted))
            self.assertEqual((expected.exception.category, expected.exception.offset),
                             (cm.exception.category, cm.exception.offset))

    def test_retained_state_contains_only_coordinates_and_digests(self):
        with tempfile.TemporaryDirectory() as temp:
            path = write(Path(temp) / 'a.ctr', GOLDEN + GOLDEN)
            archive = Archive()
            archive.accept(path)
            entries = archive._active.entries
            self.assertEqual(2, len(entries))
            for entry in entries:
                self.assertEqual(32, len(entry.digest))
                self.assertIsInstance(entry.start, int)
                self.assertIsInstance(entry.end, int)
            names = {name for entry in entries for name in vars(entry)}
            self.assertEqual({'start', 'end', 'digest'}, names)


class ArchiveRetrieval(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.base = Path(self.temp.name)
        head, body, tail = ((b'X-A', b'one'),), b'A\x00Z body', ((b'X-End', b'ok '),)
        self.stream = alternate(head, body, tail) + GOLDEN
        self.rows = interpret(self.stream)
        self.path = write(self.base / 'archive.ctr', self.stream)
        self.archive = Archive()
        self.archive.accept(self.path)

    def tearDown(self):
        self.temp.cleanup()

    def reference_ctp(self, indices):
        return b''.join(plain(h, b, t) for h, b, t, _, _ in (self.rows[i] for i in indices))

    def test_outputs_match_independent_vector_and_consumable_by_raw_reader(self):
        request = [1, 0, 1]
        output = self.archive.retrieve(request)
        self.assertEqual(self.reference_ctp(request), output)
        records = ctp_records(output)
        self.assertEqual(3, len(records))
        self.assertEqual([r.body for r in records],
                         [self.rows[i][1] for i in request])
        self.assertEqual(self.rows[0][0], records[1].headers)
        self.assertEqual(self.rows[0][2], records[1].trailers)

    def test_empty_request_returns_empty_stream_without_reading(self):
        self.assertEqual(b'', self.archive.retrieve([]))
        self.assertEqual(0, self.archive.read_bytes)

    def test_request_limits_and_index_validation(self):
        with self.assertRaises(Error) as cm:
            self.archive.retrieve(range(17))
        self.assertEqual('limit', cm.exception.category)
        for bad in ([2], [-1]):
            with self.assertRaises(Error):
                self.archive.retrieve(bad)
        with self.assertRaises(TypeError):
            self.archive.retrieve([1.0])
        self.assertEqual(16, ctr.MAX_REQUEST)

    def test_failed_request_delivers_nothing(self):
        start, end = self.rows[1][3], self.rows[1][4]
        mutated = bytearray(self.stream)
        mutated[start + 12] ^= 1
        mutated = reseal(bytes(mutated), start, end)
        Path(self.path).write_bytes(mutated)
        with self.assertRaises(Error):
            self.archive.retrieve([0, 1])
        # Nothing observable: the method raised instead of returning a stream.
        self.assertEqual(b'', self.archive.retrieve(()))
        # The untouched record remains retrievable on the same version.
        self.assertEqual(self.reference_ctp([0]), self.archive.retrieve([0]))

    def test_resealed_equal_length_body_mutation_is_rejected(self):
        start, end = self.rows[0][3], self.rows[0][4]
        data = bytearray(self.stream)
        body_pos = data.index(b'A\x00Z', start)
        data[body_pos] = ord('B')
        mutated = reseal(bytes(data), start, end)
        Path(self.path).write_bytes(mutated)
        with self.assertRaises(Error) as cm:
            self.archive.retrieve([0])
        self.assertEqual(('checksum', end - 32), (cm.exception.category, cm.exception.offset))

    def test_malformed_record_after_acceptance_uses_origin_coordinates(self):
        start, end = self.rows[0][3], self.rows[0][4]
        corrupted = malformed_extension(self.stream, start, end)
        Path(self.path).write_bytes(corrupted)
        with self.assertRaises(Error) as expected:
            decoder = ctr.Decoder(lambda _: None)
            decoder.feed(corrupted[start:end])
            decoder.finish()
        with self.assertRaises(Error) as cm:
            self.archive.retrieve([0])
        self.assertEqual('extension', cm.exception.category)
        self.assertEqual(start + expected.exception.offset, cm.exception.offset)

    def test_unrequested_equal_length_mutation_leaves_other_records_intact(self):
        start, end = self.rows[1][3], self.rows[1][4]
        data = bytearray(self.stream)
        data[start + 30] ^= 0xFF
        mutated = reseal(bytes(data), start, end)
        Path(self.path).write_bytes(mutated)
        # Requesting only the untouched record succeeds and still matches.
        output = self.archive.retrieve([0, 0])
        self.assertEqual(self.reference_ctp([0, 0]), output)
        # The mutated requested record is rejected.
        with self.assertRaises(Error):
            self.archive.retrieve([1])
        # A later request on the same version still works.
        self.assertEqual(self.reference_ctp([0]), self.archive.retrieve([0]))

    def test_reread_happens_per_request_and_duplicates_are_served_once(self):
        self.archive.retrieve([1, 1, 0, 1])
        first = self.archive.read_bytes
        self.assertEqual((self.rows[1][4] - self.rows[1][3]) +
                         (self.rows[0][4] - self.rows[0][3]), first)
        self.assertLessEqual(self.archive.last_read_limit, ctr.IO_SIZE)
        self.archive.retrieve([1, 1, 1])
        self.assertEqual(self.rows[1][4] - self.rows[1][3], self.archive.read_bytes)

    def test_retrieve_before_any_acceptance(self):
        with self.assertRaises(Error) as cm:
            Archive().retrieve([0])
        self.assertEqual('state', cm.exception.category)


class VersionSwitching(unittest.TestCase):
    def test_requests_straddling_activation_point_keep_their_version(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            v1_stream = GOLDEN
            v2_stream = alternate(HEAD, b'changed body', TAIL)
            v1 = write(base / 'v1.ctr', v1_stream)
            v2 = write(base / 'v2.ctr', v2_stream)
            archive = Archive()
            archive.accept(v1)
            rows_v2 = interpret(v2_stream)
            entered = threading.Event()
            release = threading.Event()
            observed = {}

            def slow_read(fd, offset, size):
                if offset == 0 and not entered.is_set():
                    entered.set()
                    release.wait(5)
                return original_read(fd, offset, size)

            original_read = archive._read
            archive._read = slow_read
            errors = []

            def worker():
                try:
                    # Begins before the new version becomes active: pinned to v1.
                    observed['early'] = archive.retrieve([0])
                except BaseException as exc:  # pragma: no cover - surfaced below
                    errors.append(exc)

            thread = threading.Thread(target=worker)
            thread.start()
            self.assertTrue(entered.wait(5))
            archive.accept(v2)
            release.set()
            thread.join(5)
            self.assertFalse(thread.is_alive())
            self.assertEqual([], errors)
            self.assertEqual(plain(HEAD, b'A\x00Z', TAIL), observed['early'])
            # A request started after activation uses the new version.
            late = archive.retrieve([0])
            self.assertEqual(plain(rows_v2[0][0], rows_v2[0][1], rows_v2[0][2]), late)
            self.assertNotEqual(observed['early'], late)

    def test_rejected_new_version_does_not_disturb_in_flight_request(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            v1 = write(base / 'v1.ctr', GOLDEN)
            archive = Archive()
            archive.accept(v1)
            entered = threading.Event()
            release = threading.Event()
            original_read = archive._read

            def slow_read(fd, offset, size):
                if offset == 0 and not entered.is_set():
                    entered.set()
                    release.wait(5)
                return original_read(fd, offset, size)

            archive._read = slow_read
            result = {}

            def worker():
                result['out'] = archive.retrieve([0])

            thread = threading.Thread(target=worker)
            thread.start()
            self.assertTrue(entered.wait(5))
            bad = write(base / 'bad.ctr', GOLDEN[:-1] + bytes([GOLDEN[-1] ^ 1]))
            with self.assertRaises(Error):
                archive.accept(bad)
            release.set()
            thread.join(5)
            self.assertEqual(plain(HEAD, b'A\x00Z', TAIL), result['out'])


if __name__ == '__main__':
    unittest.main()
