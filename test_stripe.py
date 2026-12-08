"""Acceptance and contract tests for build_stripe / deliver_batch."""
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import tempfile
import tracemalloc
import unittest

from gzip_members import (
    InvalidMember,
    UnrecoverableBatch,
    build_stripe,
    deliver_batch,
)

MI = 1024 * 1024
READ_CAP = 16 * 1024


def gz(payload, level=9, mtime=0, filename=None):
    sink = io.BytesIO()
    kwargs = dict(mode='wb', fileobj=sink, compresslevel=level, mtime=mtime)
    if filename is not None:
        kwargs['filename'] = filename
    with gzip.GzipFile(**kwargs) as archive:
        archive.write(payload)
    return sink.getvalue()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def repeating(size, period=4096):
    block = bytes((i * 7 + 3) & 0xFF for i in range(period))
    return (block * (size // period + 1))[:size]


class ShortReads:
    """Blocking stream answering short reads and enforcing the read cap."""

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


class InstrumentedOpener:
    """open_object backed by a directory; records fetch/stream lifecycle."""

    def __init__(self, directory):
        self.directory = directory
        self.opened_names = []
        self.active = 0
        self.max_active = 0
        self.closed_names = []
        self.max_read_request = 0

    def __call__(self, name):
        self.opened_names.append(name)
        path = os.path.join(self.directory, name)
        if not os.path.exists(path):
            raise FileNotFoundError(name)
        raw = open(path, 'rb')
        self.active += 1
        self.max_active = max(self.max_active, self.active)
        opener = self

        class TrackedStream:
            def __init__(self, inner):
                self._inner = inner
                self._closed = False

            def read(self, size=-1):
                if size is not None and size >= 0:
                    assert size <= READ_CAP
                    opener.max_read_request = max(opener.max_read_request, size)
                return self._inner.read(size)

            def close(self):
                if not self._closed:
                    self._closed = True
                    opener.closed_names.append(name)
                    opener.active -= 1
                self._inner.close()

        return TrackedStream(raw)


class StripeAcceptanceTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name

    def tearDown(self):
        self._tmp.cleanup()

    def _group(self, sizes):
        payloads, raw_gz, sources = [], [], []
        for number, size in enumerate(sizes, start=1):
            if size == 0:
                payload = b''
            elif size == 18 * MI:
                payload = repeating(18 * MI)
            elif size >= MI:
                payload = repeating(size, period=4096 + number * 17)
            else:
                prefix = f'batch-{number}-reading-'.encode()
                payload = (prefix * (size // len(prefix) + 1))[:size]
            payloads.append(payload)
            raw_gz.append(gz(payload, filename=f'station-{number}.csv'))
            sources.append(ShortReads(raw_gz[-1]))
        return payloads, raw_gz, sources

    def test_full_acceptance_direct_repair_failures_and_build_atomicity(self):
        sizes = [12345, 0, 18 * MI, 2 * MI + 7]
        payloads, raw_gz, sources = self._group(sizes)
        pub = os.path.join(self.root, 'publish')

        tracemalloc.start()
        base_peak = tracemalloc.get_traced_memory()[1]
        manifest = build_stripe(sources, pub)
        build_peak = tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()
        self.assertLess(build_peak - base_peak, 8 * MI)

        # Exactly the published object set, originals byte-for-byte.
        self.assertEqual(sorted(os.listdir(pub)),
                         ['batch-1.gz', 'batch-2.gz', 'batch-3.gz',
                          'batch-4.gz', 'repair.bin'])
        for number, data in enumerate(raw_gz, start=1):
            self.assertEqual(Path(pub, f'batch-{number}.gz').read_bytes(), data)
        repair_bytes = Path(pub, 'repair.bin').read_bytes()
        self.assertEqual(len(repair_bytes), 18 * MI)
        self.assertLessEqual(len(repair_bytes), 24 * MI + 64 * 1024)

        # Manifest contract and JSON round trip.
        self.assertEqual([b['plain_size'] for b in manifest['batches']], sizes)
        self.assertEqual([b['sha256'] for b in manifest['batches']],
                         [digest(p) for p in payloads])
        self.assertEqual(manifest['repair_size'], len(repair_bytes))
        self.assertEqual(manifest['repair_sha256'], digest(repair_bytes))
        manifest_json = json.dumps(manifest)
        self.assertLessEqual(len(manifest_json.encode()), 64 * 1024)
        manifest = json.loads(manifest_json)

        # 1) Read the 18 MiB batch directly: only that target is fetched.
        long_number = 3
        direct_dest = os.path.join(self.root, 'long.plain')
        opener = InstrumentedOpener(pub)
        tracemalloc.start()
        base_peak = tracemalloc.get_traced_memory()[1]
        result = deliver_batch(manifest, long_number, opener, direct_dest)
        peak = tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()
        self.assertEqual(result, 'direct')
        self.assertEqual(opener.opened_names, ['batch-3.gz'])
        self.assertEqual(opener.closed_names, ['batch-3.gz'])
        self.assertEqual(opener.max_active, 1)
        self.assertLessEqual(opener.max_read_request, READ_CAP)
        self.assertEqual(Path(direct_dest).read_bytes(), payloads[long_number - 1])
        self.assertLess(peak - base_peak, 8 * MI)

        # 2) Another target loses its tail; the long batch is re-compressed
        #    (different level/header) and serves as a witness.
        target = 1
        target_path = Path(pub, f'batch-{target}.gz')
        target_bytes = target_path.read_bytes()
        target_path.write_bytes(target_bytes[:-37])
        recompressed_long = gz(payloads[2], level=1, mtime=999,
                               filename='relabelled.csv')
        self.assertNotEqual(recompressed_long, raw_gz[2])
        Path(pub, 'batch-3.gz').write_bytes(recompressed_long)

        repaired_dest = os.path.join(self.root, 'target1.plain')
        Path(repaired_dest).write_bytes(b'EXISTING-DESTINATION')
        opener = InstrumentedOpener(pub)
        tracemalloc.start()
        base_peak = tracemalloc.get_traced_memory()[1]
        result = deliver_batch(manifest, target, opener, repaired_dest)
        peak = tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()
        self.assertEqual(result, 'repaired')
        self.assertEqual(
            sorted(opener.opened_names),
            ['batch-1.gz', 'batch-2.gz', 'batch-3.gz', 'batch-4.gz', 'repair.bin'])
        self.assertEqual(len(opener.opened_names), len(set(opener.opened_names)))
        self.assertEqual(opener.max_active, 1)
        self.assertEqual(sorted(opener.closed_names), sorted(opener.opened_names))
        self.assertLessEqual(opener.max_read_request, READ_CAP)
        self.assertEqual(Path(repaired_dest).read_bytes(), payloads[target - 1])
        self.assertLess(peak - base_peak, 8 * MI)
        # Every call cleaned its temp/work files.
        self.assertEqual(
            [n for n in os.listdir(self.root) if n.startswith('.gzip-deliver-')], [])
        self.assertEqual(
            [n for n in os.listdir(tempfile.gettempdir())
             if n.startswith('.gzip-deliver-work-')], [])

        # Retry is independent and re-fetches each object.
        retry_dest = os.path.join(self.root, 'target1-retry.plain')
        opener2 = InstrumentedOpener(pub)
        self.assertEqual(deliver_batch(manifest, target, opener2, retry_dest),
                         'repaired')
        self.assertEqual(Path(retry_dest).read_bytes(), payloads[target - 1])
        self.assertEqual(len(opener2.opened_names), 5)

        # 3a) Truncate another witness batch -> reject, keep destination.
        case_dir = os.path.join(self.root, 'case-trunc-witness')
        shutil.copytree(pub, case_dir)
        witness = Path(case_dir, 'batch-4.gz')
        witness.write_bytes(witness.read_bytes()[:-13])
        dest = os.path.join(self.root, 'keep-trunc.bin')
        Path(dest).write_bytes(b'KEEP')
        opener = InstrumentedOpener(case_dir)
        with self.assertRaises(UnrecoverableBatch) as caught:
            deliver_batch(manifest, target, opener, dest)
        self.assertEqual(caught.exception.number, target)
        self.assertEqual(Path(dest).read_bytes(), b'KEEP')
        self.assertEqual(opener.max_active, 1)
        self.assertEqual(
            [n for n in os.listdir(self.root) if n.startswith('.gzip-deliver-')], [])

        # 3b) Corrupt the tail of repair.bin -> reject, keep destination.
        case_dir = os.path.join(self.root, 'case-corrupt-repair')
        shutil.copytree(pub, case_dir)
        repair = bytearray(Path(case_dir, 'repair.bin').read_bytes())
        repair[-1] ^= 0xFF
        Path(case_dir, 'repair.bin').write_bytes(bytes(repair))
        dest = os.path.join(self.root, 'keep-corrupt.bin')
        Path(dest).write_bytes(b'KEEP2')
        opener = InstrumentedOpener(case_dir)
        with self.assertRaises(UnrecoverableBatch):
            deliver_batch(manifest, target, opener, dest)
        self.assertEqual(Path(dest).read_bytes(), b'KEEP2')
        # Corrupt repair is detected before witnesses are opened.
        self.assertEqual(opener.opened_names, ['batch-1.gz', 'repair.bin'])

        # A failed call against a destination that never existed leaves none.
        case_dir = os.path.join(self.root, 'case-absent-dest')
        shutil.copytree(pub, case_dir)
        repair = bytearray(Path(case_dir, 'repair.bin').read_bytes())
        repair[-1] ^= 0xFF
        Path(case_dir, 'repair.bin').write_bytes(bytes(repair))
        absent_dest = os.path.join(self.root, 'never.plain')
        with self.assertRaises(UnrecoverableBatch):
            deliver_batch(manifest, target, InstrumentedOpener(case_dir), absent_dest)
        self.assertFalse(os.path.exists(absent_dest))

        # 4) A source holding two legal members rejects the whole group and
        #    the publish directory never appears.
        bad_sources = [
            ShortReads(gz(b'ok-one')),
            ShortReads(gz(b'first-legal-member') + gz(b'second-legal-member')),
            ShortReads(gz(b'ok-three')),
            ShortReads(gz(b'ok-four')),
        ]
        failed_pub = os.path.join(self.root, 'failed-publish')
        with self.assertRaises(InvalidMember) as caught:
            build_stripe(bad_sources, failed_pub)
        self.assertEqual(caught.exception.number, 2)
        self.assertFalse(os.path.exists(failed_pub))
        self.assertEqual(
            [n for n in os.listdir(self.root)
             if n.startswith('.gzip-stripe-stage-')], [])

    def test_recompressed_target_is_still_direct(self):
        payload = repeating(300 * 1024) + b'tail'
        sources = [ShortReads(gz(b'x' * 10)), ShortReads(gz(payload)),
                   ShortReads(gz(b'z' * 10))]
        pub = os.path.join(self.root, 'pub')
        manifest = build_stripe(sources, pub)
        # Replace the target with a different gzip encoding of the same bytes.
        Path(pub, 'batch-2.gz').write_bytes(
            gz(payload, level=0, mtime=123, filename='other'))
        dest = os.path.join(self.root, 'out.bin')
        opener = InstrumentedOpener(pub)
        self.assertEqual(deliver_batch(manifest, 2, opener, dest), 'direct')
        self.assertEqual(opener.opened_names, ['batch-2.gz'])
        self.assertEqual(Path(dest).read_bytes(), payload)

    def test_number_range_is_validated_before_opening(self):
        payloads, _raw, sources = self._group([10, 0, 20])
        pub = os.path.join(self.root, 'pub')
        manifest = build_stripe(sources, pub)
        opener = InstrumentedOpener(pub)
        for bad in (0, 4, 99, -3):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    deliver_batch(manifest, bad, opener,
                                  os.path.join(self.root, 'x.bin'))
        self.assertEqual(opener.opened_names, [])

    def test_manifest_json_string_is_accepted(self):
        sources = [ShortReads(gz(b'a')), ShortReads(gz(b'')),
                   ShortReads(gz(b'c' * 100))]
        pub = os.path.join(self.root, 'pub')
        manifest = build_stripe(sources, pub)
        dest = os.path.join(self.root, 'out.bin')
        opener = InstrumentedOpener(pub)
        result = deliver_batch(json.dumps(manifest), 3, opener, dest)
        self.assertEqual(result, 'direct')
        self.assertEqual(Path(dest).read_bytes(), b'c' * 100)

    def test_build_rejects_each_bad_source_class_with_batch_number(self):
        def good(p=b'ok'):
            return ShortReads(gz(p))

        crc_bad = bytearray(gz(b'p' * 400))
        crc_bad[-8] ^= 1
        cases = [
            ('truncated', [good(), ShortReads(gz(b'p' * 400)[:-9]), good()], 2),
            ('crc', [good(), ShortReads(bytes(crc_bad)), good()], 2),
            ('trailing', [good(), ShortReads(gz(b'p') + b'extra'), good()], 2),
            ('empty', [good(), ShortReads(b''), good()], 2),
        ]

        for label, streams, number in cases:
            with self.subTest(label=label):
                out = os.path.join(self.root, f'bad-{label}')
                with self.assertRaises(InvalidMember) as caught:
                    build_stripe(streams, out)
                self.assertEqual(caught.exception.number, number)
                self.assertFalse(os.path.exists(out))

    def test_source_count_and_existing_directory_contracts(self):
        with self.assertRaises(ValueError):
            build_stripe([ShortReads(gz(b'a')), ShortReads(gz(b'b'))],
                         os.path.join(self.root, 'too-few'))
        with self.assertRaises(ValueError):
            build_stripe([ShortReads(gz(b'x'))] * 7,
                         os.path.join(self.root, 'too-many'))

        pub = os.path.join(self.root, 'exists')
        os.makedirs(pub)
        Path(pub, 'marker').write_bytes(b'keep')
        with self.assertRaises(FileExistsError):
            build_stripe([ShortReads(gz(b'a')), ShortReads(gz(b'b')),
                          ShortReads(gz(b'c'))], pub)
        self.assertEqual(Path(pub, 'marker').read_bytes(), b'keep')


if __name__ == '__main__':
    unittest.main(verbosity=2)
