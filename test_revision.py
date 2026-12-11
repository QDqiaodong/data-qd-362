"""Acceptance and contract tests for make_revision / install_revision."""
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import struct
import tempfile
import threading
import time
import tracemalloc
import unittest

from gzip_members import (
    REVISION_PATCH_BUDGET,
    REVISION_RECORD_SIZE,
    InvalidMember,
    InvalidRevision,
    RevisionTooLarge,
    WrongRevisionBase,
    install_revision,
    make_revision,
)

MI = 1024 * 1024
REC = REVISION_RECORD_SIZE
HEAP_BUDGET = 2 * MI
DISK_ALLOWANCE = 1 * MI


def gz(payload, level=9, mtime=0, filename='station.csv'):
    sink = io.BytesIO()
    kwargs = dict(mode='wb', fileobj=sink, compresslevel=level, mtime=mtime)
    if filename is not None:
        kwargs['filename'] = filename
    with gzip.GzipFile(**kwargs) as archive:
        archive.write(payload)
    return sink.getvalue()


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def hard_record(number, salt=0):
    """One incompressible 64 KiB record carrying a big-endian record number."""
    seed = (number * 2654435761 + salt * 40503) & 0xFFFFFFFF
    body = bytearray()
    state = seed or 1
    while len(body) < REC:
        # xorshift32 keeps the bytes high-entropy and deterministic.
        state ^= (state << 13) & 0xFFFFFFFF
        state ^= state >> 17
        state ^= (state << 5) & 0xFFFFFFFF
        state &= 0xFFFFFFFF
        body += state.to_bytes(4, 'little')
    body[:4] = struct.pack('>I', number)
    return bytes(body[:REC])


def build_version(records):
    """Concatenate (number, bytes) records into version plaintext."""
    return b''.join(data for _number, data in records)


class ShortReads:
    """Blocking stream answering short reads (max 16 KiB requests)."""

    def __init__(self, data, pattern=(1, 3, 7, 16, 4096, 16384)):
        self._buf = memoryview(data)
        self._pos = 0
        self._pattern = pattern
        self._i = 0
        self.closed = False
        self.max_request = 0

    def read(self, size=-1):
        if size is None or size < 0:
            size = len(self._buf) - self._pos
        assert size <= 16 * 1024
        self.max_request = max(self.max_request, size)
        if self._pos >= len(self._buf):
            return b''
        want = min(size, self._pattern[self._i % len(self._pattern)])
        self._i += 1
        chunk = self._buf[self._pos:self._pos + want]
        self._pos += want
        return bytes(chunk)

    def close(self):
        self.closed = True


class DiskPoller(threading.Thread):
    """Track the peak total logical length of regular files under a dir."""

    def __init__(self, directory):
        super().__init__(daemon=True)
        self._directory = directory
        self._stop_event = threading.Event()
        self.peak = 0

    def run(self):
        while not self._stop_event.is_set():
            total = 0
            for root, _dirs, files in os.walk(self._directory):
                for name in files:
                    try:
                        total += os.path.getsize(os.path.join(root, name))
                    except OSError:
                        pass
            self.peak = max(self.peak, total)
            time.sleep(0.0005)

    def stop(self):
        self._stop_event.set()
        self.join(timeout=5)


class RevisionAcceptanceTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name

    def tearDown(self):
        self._tmp.cleanup()

    def _no_leftovers(self):
        leftovers = [
            name for name in os.listdir(self.root)
            if name.startswith(('.gzip-revision-work-', '.gzip-revision-out-'))
        ]
        self.assertEqual(leftovers, [])

    def test_full_acceptance_reorder_rewrite_recompress_failures_retry(self):
        # ~12 MiB of hard-to-compress observations: 192 records.
        count = 192
        old_records = [(n, hard_record(n)) for n in range(1, count + 1)]
        old_plain = build_version(old_records)
        self.assertEqual(len(old_plain), count * REC)
        old_gz = gz(old_plain)
        # The task caps compressed input at 17 MiB; verify the fixture fits.
        self.assertLessEqual(len(old_gz), 17 * MI)

        # Move a contiguous tail block to the front, then rewrite one record.
        cut = count - 40
        moved = old_records[cut:]
        head = old_records[:cut]
        rewritten_number = head[7][0]
        rewritten = hard_record(rewritten_number, salt=999)
        self.assertNotEqual(rewritten, dict(old_records)[rewritten_number])
        new_records = moved + [
            (n, rewritten if n == rewritten_number else data)
            for n, data in head
        ]
        new_plain = build_version(new_records)
        new_gz = gz(new_plain, mtime=1234)

        # --- make_revision under short reads, with a heap budget ----------
        old_stream = ShortReads(old_gz)
        new_stream = ShortReads(new_gz)
        tracemalloc.start()
        base_peak = tracemalloc.get_traced_memory()[1]
        patch, receipt = make_revision(old_stream, new_stream)
        make_peak = tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()
        self.assertTrue(old_stream.closed is False)  # caller owns streams
        self.assertTrue(new_stream.closed is False)
        self.assertLessEqual(make_peak - base_peak, HEAP_BUDGET)

        # Receipt contract.
        self.assertEqual(receipt, {
            'old_sha256': sha256(old_plain),
            'new_sha256': sha256(new_plain),
            'new_size': len(new_plain),
        })
        json.dumps(receipt)  # trusted JSON object
        for digest in (receipt['old_sha256'], receipt['new_sha256']):
            self.assertRegex(digest, r'\A[0-9a-f]{64}\Z')

        # Patch size: only the order vector plus one rewritten 64 KiB record.
        self.assertLessEqual(len(patch), REVISION_PATCH_BUDGET)
        expected_patch = 4 + 2 + 4 * count + 4 + REC
        self.assertEqual(len(patch), expected_patch)

        destination_dir = os.path.join(self.root, 'deliver-1')
        os.makedirs(destination_dir)
        destination = os.path.join(destination_dir, 'delivered.bin')

        # --- install from the original encoding ---------------------------
        poller = DiskPoller(destination_dir)
        poller.start()
        try:
            tracemalloc.start()
            base_peak = tracemalloc.get_traced_memory()[1]
            install_revision(ShortReads(old_gz), patch, receipt, destination)
            install_peak = tracemalloc.get_traced_memory()[1]
            tracemalloc.stop()
        finally:
            poller.stop()
        self.assertLessEqual(install_peak - base_peak, HEAP_BUDGET)
        self.assertEqual(Path(destination).read_bytes(), new_plain)
        # Disk: new files plus pending plaintext never exceed new_size + 1 MiB.
        self.assertLessEqual(poller.peak,
                             receipt['new_size'] + DISK_ALLOWANCE)
        self._no_leftovers()

        # --- same plaintext, different gzip encoding: still installs ------
        alt_dir = os.path.join(self.root, 'deliver-alt')
        os.makedirs(alt_dir)
        alt_dest = os.path.join(alt_dir, 'alt.bin')
        alt_old_gz = gz(old_plain, level=1, mtime=999, filename='relabelled')
        self.assertNotEqual(alt_old_gz, old_gz)
        install_revision(ShortReads(alt_old_gz), patch, receipt, alt_dest)
        self.assertEqual(Path(alt_dest).read_bytes(), new_plain)

        # --- legal old version differing only inside the rewritten record --
        # Only the rewritten record's old content differs; everything else is
        # byte-identical, and the gzip member itself is fully valid.
        variant_map = dict(old_records)
        variant_map[rewritten_number] = hard_record(rewritten_number, salt=7)
        variant_plain = build_version(
            [(n, variant_map[n]) for n in range(1, count + 1)])
        self.assertNotEqual(sha256(variant_plain), receipt['old_sha256'])
        variant_gz = gz(variant_plain, level=6, mtime=55)
        wrong_dir = os.path.join(self.root, 'deliver-wrong')
        os.makedirs(wrong_dir)
        wrong_dest = os.path.join(wrong_dir, 'keep-wrong-base.bin')
        Path(wrong_dest).write_bytes(b'KEEP-WRONG-BASE')
        with self.assertRaises(WrongRevisionBase):
            install_revision(ShortReads(variant_gz), patch, receipt, wrong_dest)
        self.assertEqual(Path(wrong_dest).read_bytes(), b'KEEP-WRONG-BASE')
        self._no_leftovers_in(wrong_dir)

        # --- bad-trailer old member: delivery preserved -------------------
        bad_gz = bytearray(old_gz)
        bad_gz[-8] ^= 1
        bad_dir = os.path.join(self.root, 'deliver-bad')
        os.makedirs(bad_dir)
        bad_dest = os.path.join(bad_dir, 'keep-bad-gzip.bin')
        Path(bad_dest).write_bytes(b'KEEP-BAD-GZIP')
        with self.assertRaises(InvalidMember):
            install_revision(ShortReads(bytes(bad_gz)), patch, receipt,
                             bad_dest)
        self.assertEqual(Path(bad_dest).read_bytes(), b'KEEP-BAD-GZIP')
        self._no_leftovers_in(bad_dir)

        # --- truncated patch: delivery preserved --------------------------
        trunc_dir = os.path.join(self.root, 'deliver-trunc')
        os.makedirs(trunc_dir)
        trunc_dest = os.path.join(trunc_dir, 'keep-trunc-patch.bin')
        Path(trunc_dest).write_bytes(b'KEEP-TRUNC')
        with self.assertRaises(InvalidRevision):
            install_revision(ShortReads(old_gz), patch[:-50], receipt,
                             trunc_dest)
        self.assertEqual(Path(trunc_dest).read_bytes(), b'KEEP-TRUNC')
        self._no_leftovers_in(trunc_dir)

        # All failed attempts left no temp files and no phantom destination.
        self._no_leftovers()
        self.assertFalse(os.path.exists(
            os.path.join(self.root, 'never-existed.bin')))

        # --- retry with the correct inputs: full new version, peaks held ---
        retry_dir = os.path.join(self.root, 'deliver-retry')
        os.makedirs(retry_dir)
        retry_dest = os.path.join(retry_dir, 'retry.bin')
        Path(retry_dest).write_bytes(b'PREVIOUS-DELIVERY')
        poller = DiskPoller(retry_dir)
        poller.start()
        try:
            tracemalloc.start()
            base_peak = tracemalloc.get_traced_memory()[1]
            install_revision(ShortReads(old_gz), patch, receipt, retry_dest)
            retry_peak = tracemalloc.get_traced_memory()[1]
            tracemalloc.stop()
        finally:
            poller.stop()
        self.assertEqual(Path(retry_dest).read_bytes(), new_plain)
        self.assertLessEqual(retry_peak - base_peak, HEAP_BUDGET)
        self.assertLessEqual(poller.peak,
                             receipt['new_size'] + DISK_ALLOWANCE)
        self._no_leftovers_in(retry_dir)

    def _no_leftovers_in(self, directory):
        leftovers = [
            name for name in os.listdir(directory)
            if name.startswith(('.gzip-revision-work-', '.gzip-revision-out-'))
        ]
        self.assertEqual(leftovers, [])


class RevisionPatchContractTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name

    def tearDown(self):
        self._tmp.cleanup()

    def _versions(self, old_spec, new_spec):
        old_plain = build_version([(n, hard_record(n)) for n in old_spec])
        new_plain = build_version([(n, hard_record(n, salt=3))
                                   if n == 999 else (n, hard_record(n))
                                   for n in new_spec])
        return old_plain, new_plain

    def test_reorder_and_delete_only_need_order_vector(self):
        old_plain, _ = self._versions(range(1, 9), range(1, 9))
        new_order = [8, 7, 6, 5, 4, 3, 2]  # reorder plus a deletion
        new_plain = build_version(
            [(n, hard_record(n)) for n in new_order])
        patch, receipt = make_revision(
            ShortReads(gz(old_plain)), ShortReads(gz(new_plain)))
        self.assertEqual(len(patch), 4 + 2 + 4 * len(new_order))
        dest = os.path.join(self.root, 'out.bin')
        install_revision(ShortReads(gz(old_plain)), patch, receipt, dest)
        self.assertEqual(Path(dest).read_bytes(), new_plain)

    def test_added_record_fits_budget(self):
        old_plain = build_version([(n, hard_record(n)) for n in range(1, 5)])
        new_order = [3, 1, 4, 2, 999]
        new_plain = build_version(
            [(n, hard_record(n, salt=3)) if n == 999
             else (n, hard_record(n)) for n in new_order])
        patch, receipt = make_revision(
            ShortReads(gz(old_plain)), ShortReads(gz(new_plain)))
        self.assertLessEqual(len(patch), REVISION_PATCH_BUDGET)
        dest = os.path.join(self.root, 'added.bin')
        install_revision(ShortReads(gz(old_plain)), patch, receipt, dest)
        self.assertEqual(Path(dest).read_bytes(), new_plain)

    def test_two_rewritten_records_raise_revision_too_large(self):
        old_plain = build_version([(n, hard_record(n)) for n in range(1, 6)])
        records = {n: hard_record(n) for n in range(1, 6)}
        records[2] = hard_record(2, salt=11)
        records[4] = hard_record(4, salt=22)
        new_plain = build_version([(n, records[n]) for n in range(1, 6)])
        with self.assertRaises(RevisionTooLarge):
            make_revision(ShortReads(gz(old_plain)),
                          ShortReads(gz(new_plain)))

    def test_identical_versions_build_empty_payload_patch(self):
        plain = build_version([(n, hard_record(n)) for n in range(1, 4)])
        patch, receipt = make_revision(
            ShortReads(gz(plain)), ShortReads(gz(plain, level=1, mtime=7)))
        self.assertEqual(len(patch), 4 + 2 + 4 * 3)
        dest = os.path.join(self.root, 'same.bin')
        install_revision(ShortReads(gz(plain)), patch, receipt, dest)
        self.assertEqual(Path(dest).read_bytes(), plain)

    def test_trailing_bytes_after_member_are_rejected(self):
        plain = build_version([(1, hard_record(1))])
        with self.assertRaises(InvalidMember):
            make_revision(ShortReads(gz(plain) + b'x'),
                          ShortReads(gz(plain)))
        patch, receipt = make_revision(
            ShortReads(gz(plain)), ShortReads(gz(plain)))
        dest = os.path.join(self.root, 'x.bin')
        Path(dest).write_bytes(b'KEEP')
        with self.assertRaises(InvalidMember):
            install_revision(ShortReads(gz(plain) + b'x'), patch,
                             receipt, dest)
        self.assertEqual(Path(dest).read_bytes(), b'KEEP')

    def test_invalid_records_raise_value_error(self):
        good = build_version([(1, hard_record(1))])
        # Wrong record size: plaintext length not a multiple of 64 KiB.
        bad_plain = good + b'short'
        with self.assertRaises(ValueError):
            make_revision(ShortReads(gz(bad_plain)), ShortReads(gz(good)))
        with self.assertRaises(ValueError):
            make_revision(ShortReads(gz(good)), ShortReads(gz(bad_plain)))
        # Zero record number.
        zero_rec = bytearray(hard_record(2))
        zero_rec[:4] = b'\x00\x00\x00\x00'
        zero_plain = build_version([(1, hard_record(1)), (2, bytes(zero_rec))])
        with self.assertRaises(ValueError):
            make_revision(ShortReads(gz(zero_plain)), ShortReads(gz(good)))
        # Duplicate record numbers.
        dup_plain = build_version([(1, hard_record(1)), (1, hard_record(1))])
        with self.assertRaises(ValueError):
            make_revision(ShortReads(gz(dup_plain)), ShortReads(gz(good)))

    def test_patch_corruption_classes_are_invalid_revision(self):
        plain = build_version([(n, hard_record(n)) for n in range(1, 4)])
        patch, receipt = make_revision(
            ShortReads(gz(plain)), ShortReads(gz(plain)))
        dest = os.path.join(self.root, 'out.bin')
        Path(dest).write_bytes(b'KEEP')

        # Appended bytes.
        with self.assertRaises(InvalidRevision):
            install_revision(ShortReads(gz(plain)), patch + b'\x00',
                             receipt, dest)
        # Flipped magic.
        bad = bytearray(patch)
        bad[0] ^= 0xFF
        with self.assertRaises(InvalidRevision):
            install_revision(ShortReads(gz(plain)), bytes(bad),
                             receipt, dest)
        # Over budget.
        with self.assertRaises(InvalidRevision):
            install_revision(ShortReads(gz(plain)),
                             patch + b'\x00' * (REVISION_PATCH_BUDGET + 1),
                             receipt, dest)
        # Truncated in the middle of the order vector.
        with self.assertRaises(InvalidRevision):
            install_revision(ShortReads(gz(plain)), patch[:7],
                             receipt, dest)
        self.assertEqual(Path(dest).read_bytes(), b'KEEP')

    def test_tampered_receipt_is_rejected_and_preserves_destination(self):
        plain = build_version([(n, hard_record(n)) for n in range(1, 3)])
        patch, receipt = make_revision(
            ShortReads(gz(plain)), ShortReads(gz(plain)))
        dest = os.path.join(self.root, 'out.bin')
        Path(dest).write_bytes(b'KEEP')

        import copy
        bad = copy.deepcopy(receipt)
        bad['new_sha256'] = '00' * 32
        with self.assertRaises(InvalidRevision):
            install_revision(ShortReads(gz(plain)), patch, bad, dest)
        bad = copy.deepcopy(receipt)
        bad['new_size'] += REC
        with self.assertRaises(InvalidRevision):
            install_revision(ShortReads(gz(plain)), patch, bad, dest)
        bad = copy.deepcopy(receipt)
        bad['old_sha256'] = '00' * 32
        with self.assertRaises(WrongRevisionBase):
            install_revision(ShortReads(gz(plain)), patch, bad, dest)
        self.assertEqual(Path(dest).read_bytes(), b'KEEP')

    def test_missing_destination_is_not_created_on_failure(self):
        plain = build_version([(n, hard_record(n)) for n in range(1, 3)])
        patch, receipt = make_revision(
            ShortReads(gz(plain)), ShortReads(gz(plain)))
        absent = os.path.join(self.root, 'phantom.bin')
        with self.assertRaises(InvalidRevision):
            install_revision(ShortReads(gz(plain)), patch[:-1],
                             receipt, absent)
        self.assertFalse(os.path.exists(absent))

    def test_no_temp_files_outside_destination_parent(self):
        plain = build_version([(n, hard_record(n)) for n in range(1, 3)])
        patch, receipt = make_revision(
            ShortReads(gz(plain)), ShortReads(gz(plain)))
        outside = tempfile.mkdtemp(prefix='revision-outside-', dir='/tmp')
        try:
            before = set(os.listdir(outside))
            dest = os.path.join(self.root, 'nested', 'out.bin')
            os.makedirs(os.path.dirname(dest))
            install_revision(ShortReads(gz(plain)), patch, receipt, dest)
            self.assertEqual(set(os.listdir(outside)), before)
        finally:
            shutil.rmtree(outside, ignore_errors=True)

    def test_callers_keep_ownership_of_their_streams(self):
        plain = build_version([(1, hard_record(1))])
        old_stream, new_stream = ShortReads(gz(plain)), ShortReads(gz(plain))
        patch, receipt = make_revision(old_stream, new_stream)
        self.assertFalse(old_stream.closed)
        self.assertFalse(new_stream.closed)
        install_stream = ShortReads(gz(plain))
        dest = os.path.join(self.root, 'out.bin')
        install_revision(install_stream, patch, receipt, dest)
        self.assertFalse(install_stream.closed)

    def test_size_limits_are_enforced(self):
        # Plaintext above 16 MiB: 257 records.
        oversized = build_version(
            [(n, hard_record(n)) for n in range(1, 258)])
        good = build_version([(1, hard_record(1))])
        with self.assertRaises((InvalidMember, ValueError)):
            make_revision(ShortReads(gz(oversized)), ShortReads(gz(good)))
        # Compressed input above 17 MiB: a stream that simply returns too many
        # raw bytes fails the compressed cap before any trailer can validate.
        class Overlong:
            def read(self, size=-1):
                return b'\x00' * (17 * MI + 1)
        with self.assertRaises(InvalidMember):
            make_revision(Overlong(), ShortReads(gz(good)))

    def test_bad_receipt_shapes_raise_value_error(self):
        plain = build_version([(1, hard_record(1))])
        patch, receipt = make_revision(
            ShortReads(gz(plain)), ShortReads(gz(plain)))
        dest = os.path.join(self.root, 'out.bin')
        import copy
        bad_cases = [
            {},
            {'old_sha256': 'ABC' + 'a' * 61,
             'new_sha256': receipt['new_sha256'],
             'new_size': receipt['new_size']},
            {'old_sha256': receipt['old_sha256'],
             'new_sha256': receipt['new_sha256'],
             'new_size': 0},
            {'old_sha256': receipt['old_sha256'],
             'new_sha256': receipt['new_sha256'],
             'new_size': REC + 1},
            {'old_sha256': receipt['old_sha256'],
             'new_sha256': receipt['new_sha256'],
             'new_size': True},
            'not-an-object',
        ]
        for bad in bad_cases:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    install_revision(ShortReads(gz(plain)), patch, bad, dest)

    def test_patch_order_referencing_missing_old_record_is_invalid(self):
        old_plain = build_version([(n, hard_record(n)) for n in (1, 2)])
        new_plain = build_version([(n, hard_record(n)) for n in (2, 3)])
        patch, receipt = make_revision(
            ShortReads(gz(old_plain)), ShortReads(gz(new_plain)))
        # Offer a legal old version that has record 2 but not record 3, while
        # the patch's order needs 3 without embedding it as its payload:
        # build a hand-crafted patch with the right order but no payload slot.
        count = 2
        crafted = (b'GZR1' + struct.pack('>H', count)
                   + struct.pack('>II', 2, 3))
        dest = os.path.join(self.root, 'out.bin')
        Path(dest).write_bytes(b'KEEP')
        with self.assertRaises(InvalidRevision):
            install_revision(ShortReads(gz(old_plain)), crafted, receipt, dest)
        self.assertEqual(Path(dest).read_bytes(), b'KEEP')

    def test_misordered_reconstruction_is_caught_by_digest(self):
        plain = build_version([(n, hard_record(n)) for n in (1, 2, 3)])
        patch, receipt = make_revision(
            ShortReads(gz(plain)), ShortReads(gz(plain)))
        # Flip the order inside the patch; length stays identical, digest fails.
        bad = bytearray(patch)
        bad[6:10], bad[10:14] = bytes(bad[10:14]), bytes(bad[6:10])
        dest = os.path.join(self.root, 'out.bin')
        Path(dest).write_bytes(b'KEEP')
        with self.assertRaises(InvalidRevision):
            install_revision(ShortReads(gz(plain)), bytes(bad), receipt, dest)
        self.assertEqual(Path(dest).read_bytes(), b'KEEP')

    def test_patch_accepts_bytearray_and_memoryview(self):
        plain = build_version([(1, hard_record(1)), (2, hard_record(2))])
        patch, receipt = make_revision(
            ShortReads(gz(plain)), ShortReads(gz(plain)))
        for variant in (bytearray(patch), memoryview(patch)):
            dest = os.path.join(
                self.root, f'out-{type(variant).__name__}.bin')
            install_revision(ShortReads(gz(plain)), variant, receipt, dest)
            self.assertEqual(Path(dest).read_bytes(), plain)

    def test_deletion_down_to_one_record_round_trips(self):
        old_plain = build_version(
            [(n, hard_record(n)) for n in range(1, 6)])
        new_plain = build_version([(5, hard_record(5))])
        patch, receipt = make_revision(
            ShortReads(gz(old_plain)), ShortReads(gz(new_plain)))
        dest = os.path.join(self.root, 'one.bin')
        install_revision(ShortReads(gz(old_plain)), patch, receipt, dest)
        self.assertEqual(Path(dest).read_bytes(), new_plain)
        self.assertEqual(receipt['new_size'], REC)


if __name__ == '__main__':
    unittest.main(verbosity=2)
