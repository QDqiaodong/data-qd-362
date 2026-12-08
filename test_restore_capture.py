"""Acceptance tests for restore_capture: damaged-capture recovery and archiving."""
import gzip
import hashlib
import os
from pathlib import Path
import tempfile
import tracemalloc
import unittest
import zlib

from gzip_members import restore_capture, members, InvalidMember

MI = 1024 * 1024
READ_CAP = 16 * 1024


def gz(payload):
    return gzip.compress(payload, compresslevel=9, mtime=0)


def digest(data):
    return hashlib.sha256(data).hexdigest()


class ShortReads:
    """Blocking stream answering varied short reads; enforces the read cap."""

    def __init__(self, data, pattern=(1, 3, 7, 16, 4096, 16384)):
        self._buf = memoryview(data)
        self._pos = 0
        self._pattern = pattern
        self._i = 0
        self.max_request = 0
        self.call_count = 0

    def read(self, size=-1):
        if size is None or size < 0:
            size = len(self._buf) - self._pos
        assert size <= READ_CAP, f'read({size}) exceeds the 16 KiB cap'
        self.max_request = max(self.max_request, size)
        self.call_count += 1
        if self._pos >= len(self._buf):
            return b''
        want = min(size, self._pattern[self._i % len(self._pattern)])
        self._i += 1
        chunk = self._buf[self._pos:self._pos + want]
        self._pos += want
        return bytes(chunk)


def bad_member(embeds, padding=2000):
    """Gzip member whose FEXTRA hides embedded members; its CRC fails late."""
    extra = b''.join(embeds)
    assert len(extra) <= 65535
    header = bytes([0x1f, 0x8b, 0x08, 0x04, 0, 0, 0, 0, 0, 0xff])
    header += len(extra).to_bytes(2, 'little') + extra
    body = b'P' * padding
    co = zlib.compressobj(9, zlib.DEFLATED, -15)
    deflate = co.compress(body) + co.flush()
    crc = zlib.crc32(body) & 0xFFFFFFFF
    good = header + deflate + crc.to_bytes(4, 'little') + len(body).to_bytes(4, 'little')
    bad = bytearray(good)
    bad[-8] ^= 0x55
    return bytes(bad)


def repeating(size, period=4096):
    block = bytes((i * 7 + 3) & 0xFF for i in range(period))
    return (block * (size // period + 1))[:size]


class RestoreCaptureTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = self._tmp.name

    def tearDown(self):
        self._tmp.cleanup()

    def test_full_acceptance_scenario_offsets_statuses_files_and_heap(self):
        p1 = b'batch-01-' + b'a' * 1000                      # archived
        p2 = b'never-listed-in-catalog' * 8                  # digest absent
        p3 = repeating(14 * MI)                              # quota (14 MiB)
        p4 = b'conflict-batch-payload'                       # preexisting diff
        p5 = b'reused-batch-payload-' + b'r' * 500           # preexisting same
        p6 = b'batch-06-' + b'f' * 90                        # archived
        p7 = repeating(12 * MI)                              # archived 12 MiB
        p8 = b'batch-08-final'                               # archived
        for name, payload in [('p3', p3), ('p7', p7)]:
            self.assertLess(len(gz(payload)), MI, f'{name} must fit max_compressed')

        # 1-based batch numbers are catalog positions; p2 is intentionally absent.
        catalog = [digest(p1), digest(p3), digest(p4), digest(p5),
                   digest(p6), digest(p7), digest(p8)]

        m1, m2, m3 = gz(p1), gz(p2), gz(p3)
        bad = bad_member([m2, m3])
        stream = m1 + bad + gz(p4) + gz(p5) + gz(p6) + gz(p7) + gz(p8)
        # Exactly the intended magic triples: m1, bad, embedded m2, m3, p4..p8.
        positions, idx = [], 0
        while True:
            idx = stream.find(b'\x1f\x8b\x08', idx)
            if idx < 0:
                break
            positions.append(idx)
            idx += 1
        self.assertEqual(len(positions), 9)

        Path(self.dir, '3.raw').write_bytes(b'different-content-kept')
        Path(self.dir, '4.raw').write_bytes(p5)

        budget = len(p1) + len(p6) + 12 * MI + len(p8) + 2048
        self.assertGreater(len(p3), budget - len(p1))

        src = ShortReads(stream)
        tracemalloc.start()
        base_peak = tracemalloc.get_traced_memory()[1]
        records, stop = restore_capture(
            src, catalog, self.dir, scan_limit=16 * 1024,
            max_compressed=MI, max_output=24 * MI, archive_budget=budget)
        peak = tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()

        self.assertLess(peak - base_peak, 8 * MI)
        self.assertLessEqual(src.max_request, READ_CAP)
        self.assertGreater(src.call_count, len(stream) // READ_CAP)

        off_bad = len(m1)
        off_m2 = off_bad + 12
        off_m3 = off_m2 + len(m2)
        off4 = off_bad + len(bad)
        off5 = off4 + len(gz(p4))
        off6 = off5 + len(gz(p5))
        off7 = off6 + len(gz(p6))
        off8 = off7 + len(gz(p7))
        self.assertEqual(records, [
            (1, 0, len(m1), len(p1), 'archived'),
            (2, off_m3, len(m3), len(p3), 'quota'),
            (3, off4, len(gz(p4)), len(p4), 'conflict'),
            (4, off5, len(gz(p5)), len(p5), 'reused'),
            (5, off6, len(gz(p6)), len(p6), 'archived'),
            (6, off7, len(gz(p7)), len(p7), 'archived'),
            (7, off8, len(gz(p8)), len(p8), 'archived'),
        ])
        self.assertEqual(stop, ('eof', len(stream)))

        self.assertEqual(sorted(os.listdir(self.dir)),
                         ['1.raw', '3.raw', '4.raw', '5.raw', '6.raw', '7.raw'])
        self.assertEqual(Path(self.dir, '1.raw').read_bytes(), p1)
        self.assertEqual(Path(self.dir, '3.raw').read_bytes(),
                         b'different-content-kept')
        self.assertEqual(Path(self.dir, '4.raw').read_bytes(), p5)
        self.assertEqual(Path(self.dir, '5.raw').read_bytes(), p6)
        big = Path(self.dir, '6.raw').read_bytes()
        self.assertEqual(len(big), 12 * MI)
        self.assertEqual(big, p7)
        self.assertEqual(digest(big), catalog[5])
        self.assertEqual(Path(self.dir, '7.raw').read_bytes(), p8)
        used = len(p1) + len(p6) + len(p7) + len(p8)
        self.assertEqual(used, budget - 2048)

    def test_scan_boundary_is_inclusive_one_past_is_exclusive(self):
        p1, p2 = b'first-batch', b'second-batch'
        catalog = [digest(p1), digest(p2)]
        m1, m2 = gz(p1), gz(p2)
        scan_limit = 64
        for gap, reason in [(scan_limit, 'eof'), (scan_limit + 1, 'unrecovered')]:
            with self.subTest(gap=gap):
                with tempfile.TemporaryDirectory() as d:
                    records, stop = restore_capture(
                        ShortReads(m1 + b'\x00' * gap + m2), catalog, d,
                        scan_limit=scan_limit, max_compressed=MI,
                        max_output=MI, archive_budget=MI)
                    self.assertEqual(stop[0], reason)
                    if gap == scan_limit:
                        self.assertEqual([r[0] for r in records], [1, 2])
                        self.assertEqual(records[1][1], len(m1) + gap)
                        self.assertEqual(Path(d, '2.raw').read_bytes(), p2)
                    else:
                        self.assertEqual([r[0] for r in records], [1])
                        self.assertEqual(stop, ('unrecovered', len(m1)))
                        self.assertFalse(os.path.exists(Path(d, '2.raw')))

    def test_eighth_candidate_wins_ninth_stops_and_counter_resets(self):
        decoys = [gz(b'decoy-%d' % i) for i in range(7)]
        target = gz(b'eighth-ok')
        with tempfile.TemporaryDirectory() as d:
            records, stop = restore_capture(
                ShortReads(b''.join(decoys) + target), [digest(b'eighth-ok')],
                d, scan_limit=4096, max_compressed=MI, max_output=MI,
                archive_budget=MI)
            self.assertEqual(len(records), 1)
            self.assertEqual(records[0][1], len(b''.join(decoys)))
            self.assertEqual(stop[0], 'eof')

        eight_decoys = [gz(b'decoy-%d' % i) for i in range(8)]
        with tempfile.TemporaryDirectory() as d:
            records, stop = restore_capture(
                ShortReads(b''.join(eight_decoys) + gz(b'ninth')),
                [digest(b'ninth')], d, scan_limit=4096,
                max_compressed=MI, max_output=MI, archive_budget=MI)
            self.assertEqual(records, [])
            self.assertEqual(stop, ('trial_limit', len(b''.join(eight_decoys))))
            self.assertEqual(os.listdir(d), [])

        da = b''.join(gz(b'a-decoy-%d' % i) for i in range(7))
        db = b''.join(gz(b'b-decoy-%d' % i) for i in range(7))
        pa, pb = b'alpha-batch', b'beta-batch'
        gap = b'\x00' * 300
        with tempfile.TemporaryDirectory() as d:
            records, stop = restore_capture(
                ShortReads(da + gz(pa) + gap + db + gz(pb)),
                [digest(pa), digest(pb)], d, scan_limit=4096,
                max_compressed=MI, max_output=MI, archive_budget=MI)
            self.assertEqual([r[0] for r in records], [1, 2])
            self.assertEqual(records[1][1],
                             len(da) + len(gz(pa)) + len(gap) + len(db))
            self.assertEqual(stop[0], 'eof')

    def test_chronology_skips_entries_not_later_than_last_batch(self):
        p1, p3 = b'one', b'three'
        stream = gz(p3) + gz(p1)
        catalog = [digest(p1), digest(b'two'), digest(p3)]
        with tempfile.TemporaryDirectory() as d:
            records, stop = restore_capture(
                ShortReads(stream), catalog, d, scan_limit=4096,
                max_compressed=MI, max_output=MI, archive_budget=MI)
            self.assertEqual([r[0] for r in records], [3])
            self.assertEqual(stop, ('unrecovered', len(gz(p3))))
            self.assertEqual(sorted(os.listdir(d)), ['3.raw'])

    def test_zero_output_allows_only_the_empty_member(self):
        empty, nonempty = b'', b'x'
        with tempfile.TemporaryDirectory() as d:
            records, stop = restore_capture(
                ShortReads(gz(empty) + gz(nonempty)), [digest(empty)], d,
                scan_limit=4096, max_compressed=MI, max_output=0,
                archive_budget=10)
            self.assertEqual(records,
                             [(1, 0, len(gz(empty)), 0, 'archived')])
            self.assertEqual(stop, ('unrecovered', len(gz(empty))))
            self.assertEqual(Path(d, '1.raw').read_bytes(), b'')

    def test_quota_exact_and_one_short_with_no_spool_left(self):
        payload = b'Q' * 100
        for budget, want in [(len(payload), 'archived'),
                             (len(payload) - 1, 'quota')]:
            with self.subTest(budget=budget):
                with tempfile.TemporaryDirectory() as d:
                    records, _ = restore_capture(
                        ShortReads(gz(payload)), [digest(payload)], d,
                        scan_limit=64, max_compressed=MI, max_output=MI,
                        archive_budget=budget)
                    self.assertEqual(records[0][4], want)
                    self.assertFalse(
                        any(name.endswith('.tmp') for name in os.listdir(d)))

    def test_empty_stream_is_eof_and_trailing_garbage_is_unrecovered(self):
        with tempfile.TemporaryDirectory() as d:
            records, stop = restore_capture(
                ShortReads(b''), [], d, scan_limit=100,
                max_compressed=18, max_output=0, archive_budget=0)
            self.assertEqual(records, [])
            self.assertEqual(stop, ('eof', 0))

        only = b'only-one'
        with tempfile.TemporaryDirectory() as d:
            records, stop = restore_capture(
                ShortReads(gz(only) + b'\x99' * 50), [digest(only)], d,
                scan_limit=4096, max_compressed=MI, max_output=MI,
                archive_budget=MI)
            self.assertEqual([r[0] for r in records], [1])
            self.assertEqual(stop, ('unrecovered', len(gz(only))))

    def test_read_oserror_propagates_and_keeps_delivered_files(self):
        class Boom:
            def read(self, size):
                raise OSError('stream exploded')

        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(OSError):
                restore_capture(Boom(), [], d, scan_limit=16,
                                max_compressed=MI, max_output=MI,
                                archive_budget=MI)
            self.assertEqual(os.listdir(d), [])

    def test_archive_oserror_leaves_no_final_file(self):
        payload = b'payload-one'
        with tempfile.TemporaryDirectory() as d:
            os.chmod(d, 0o555)  # no write permission: spool creation fails
            try:
                if os.geteuid() != 0:
                    with self.assertRaises(OSError):
                        restore_capture(ShortReads(gz(payload)),
                                        [digest(payload)], d, scan_limit=4096,
                                        max_compressed=MI, max_output=MI,
                                        archive_budget=MI)
                    self.assertFalse(os.path.exists(Path(d, '1.raw')))
            finally:
                os.chmod(d, 0o755)

    def test_members_keeps_memberwise_delivery_and_fail_fast(self):
        p1, p2 = b'alpha\n', b'bravo\n'
        parsed = list(members(ShortReads(gz(p1) + gz(p2))))
        self.assertEqual([(m.number, m.offset, m.payload) for m in parsed],
                         [(1, 0, p1), (2, len(gz(p1)), p2)])
        bad = bytearray(gz(p2))
        bad[-8] ^= 1
        iterator = members(ShortReads(gz(p1) + bytes(bad)))
        self.assertEqual(next(iterator).payload, p1)
        with self.assertRaises(InvalidMember):
            next(iterator)

    def test_parameter_validation(self):
        kwargs = dict(scan_limit=10, max_compressed=18, max_output=0,
                      archive_budget=0)
        cases = [('scan_limit', -1), ('scan_limit', 65 * 1024),
                 ('max_compressed', 17), ('max_compressed', MI + 1),
                 ('max_output', -1), ('max_output', 25 * MI),
                 ('archive_budget', -1), ('archive_budget', 257 * MI)]
        with tempfile.TemporaryDirectory() as d:
            for name, bad_value in cases:
                bound = dict(kwargs)
                bound[name] = bad_value
                with self.subTest(name=name), self.assertRaises(ValueError):
                    restore_capture(ShortReads(b''), [], d, **bound)


if __name__ == '__main__':
    unittest.main(verbosity=2)
