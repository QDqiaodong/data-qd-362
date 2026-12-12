"""Acceptance tests for CaptureHandoff: restart-safe two-route handoff."""
import gzip
import os
import struct
import tempfile
import threading
import time
import tracemalloc
import unittest
from io import BytesIO

from gzip_members import CaptureHandoff, InvalidMember

MI = 1024 * 1024
HDR = struct.Struct('>II')


def gz(payload, compresslevel=6, mtime=0):
    return gzip.compress(payload, compresslevel=compresslevel, mtime=mtime)


def repeating(size, seed=0):
    block = bytes(((i * 7 + seed) & 0xFF) for i in range(4096))
    return (block * (size // 4096 + 1))[:size]


def parse_messages(data):
    out = []
    pos = 0
    while pos + HDR.size <= len(data):
        seq, length = HDR.unpack_from(data, pos)
        pos += HDR.size
        body = data[pos:pos + length]
        if len(body) < length:
            raise AssertionError('truncated message body')
        out.append((seq, length, bytes(body)))
        pos += length
    return out


class OneByteStream:
    """Read-only stream that answers every read with at most one byte."""

    def __init__(self, data):
        self._buf = data
        self._pos = 0

    def read(self, size=-1):
        if self._pos >= len(self._buf):
            return b''
        piece = self._buf[self._pos:self._pos + 1]
        self._pos += 1
        return piece

    def close(self):
        pass


class HandoffFixture:
    """Two non-blocking pipe pairs plus paced reader/writer helpers."""

    def __init__(self):
        self.send_rd, self.send_wr = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
        self.ack_rd, self.ack_wr = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)

    def fds(self):
        return (self.send_wr, self.ack_rd)

    def drain(self, stop, buf):
        while not stop.is_set():
            try:
                chunk = os.read(self.send_rd, 65536)
            except BlockingIOError:
                time.sleep(0.005)
                continue
            if not chunk:
                return
            with buf['lock']:
                buf['data'].extend(chunk)

    def close(self):
        for fd in (self.send_rd, self.send_wr, self.ack_rd, self.ack_wr):
            try:
                os.close(fd)
            except OSError:
                pass


class HandoffTestBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name
        self._threads = []
        self._stop = threading.Event()
        self._fixtures = []

    def tearDown(self):
        self._stop.set()
        for thread in self._threads:
            thread.join(timeout=10)
        for fixture in self._fixtures:
            fixture.close()
        self._tmp.cleanup()

    def new_fixture(self):
        fixture = HandoffFixture()
        self._fixtures.append(fixture)
        return fixture

    def start_reader(self, fixture, buf):
        thread = threading.Thread(
            target=fixture.drain, args=(self._stop, buf), daemon=True)
        thread.start()
        self._threads.append(thread)
        return thread

    def start_relay(self, handoff, routes, confirmed=None, holder=None):
        if holder is None:
            holder = {}

        def runner():
            try:
                handoff.relay(routes, confirmed=confirmed)
            except BaseException as exc:  # pragma: no cover - surfaced later
                holder['error'] = exc

        thread = threading.Thread(target=runner, daemon=True)
        thread.start()
        self._threads.append(thread)
        return thread

    def wait_until(self, predicate, timeout=20, message='condition'):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                return
            time.sleep(0.02)
        raise AssertionError(f'timed out waiting for {message}')

    def wait_messages(self, buf, count, timeout=20):
        def ready():
            try:
                return len(parse_messages(bytes(buf['data']))) >= count
            except AssertionError:
                return False
        self.wait_until(ready, timeout, f'{count} complete messages')
        return parse_messages(bytes(buf['data']))

    def send_ack(self, fixture, seq):
        payload = struct.pack('>I', seq)
        view = memoryview(payload)
        while view:
            try:
                written = os.write(fixture.ack_wr, view)
                view = view[written:]
            except BlockingIOError:
                time.sleep(0.01)

    def send_split_ack(self, fixture, seq):
        payload = struct.pack('>I', seq)
        first = True
        for piece in (payload[:2], payload[2:]):
            while True:
                try:
                    os.write(fixture.ack_wr, piece)
                    break
                except BlockingIOError:
                    time.sleep(0.01)
            if first:
                time.sleep(0.05)
                first = False

    def data_of(self, buf):
        with buf['lock']:
            return bytes(buf['data'])

    def new_buf(self):
        return {'data': bytearray(), 'lock': threading.Lock()}


class PrescribedAcceptance(HandoffTestBase):
    def test_full_prescribed_scenario(self):
        small = repeating(4096, seed=1)
        big = repeating(8 * MI, seed=2)
        gsmall, gbig = gz(small), gz(big)
        capacity = len(small) + len(big)
        self.assertLessEqual(capacity, 64 * MI)

        capture = CaptureHandoff(self.root, capacity=capacity)
        self.assertEqual(capture.append(1, len(small), BytesIO(gsmall)),
                         'appended')
        self.assertEqual(capture.append(2, len(big), BytesIO(gbig)),
                         'appended')

        qc = self.new_fixture()
        archive = self.new_fixture()
        qc_buf = self.new_buf()
        ar_buf = self.new_buf()

        callbacks = []
        cb_lock = threading.Lock()

        def confirmed(route, seq):
            with cb_lock:
                callbacks.append((route, seq))

        relay = self.start_relay(
            capture, {'qc': qc.fds(), 'archive': archive.fds()},
            confirmed=confirmed)

        # Gated qc reader.  The relay fills the pipe with batch 1 followed by
        # part of batch 2 before anything is drained.  The reader opens and
        # drains only up to the first message's exact boundary, then freezes
        # itself, deterministically leaving batch 2 half-delivered.  Once the
        # test resumes the route it drains without any boundary cap.
        qc_open = threading.Event()
        resumed = threading.Event()
        first_message_len = HDR.size + len(small)

        def gated_qc_reader():
            while not self._stop.is_set():
                if not qc_open.is_set():
                    time.sleep(0.005)
                    continue
                with qc_buf['lock']:
                    already = len(qc_buf['data'])
                if not resumed.is_set() and already >= first_message_len:
                    qc_open.clear()
                    time.sleep(0.005)
                    continue
                limit = 65536 if resumed.is_set() \
                    else min(65536, first_message_len - already)
                try:
                    chunk = os.read(qc.send_rd, limit)
                except BlockingIOError:
                    time.sleep(0.005)
                    continue
                if not chunk:
                    return
                with qc_buf['lock']:
                    qc_buf['data'].extend(chunk)

        self._threads.append(
            threading.Thread(target=gated_qc_reader, daemon=True))
        self._threads[-1].start()
        self.start_reader(archive, ar_buf)

        qc_open.set()
        self.wait_messages(qc_buf, 1)
        # Exactly one complete message is present; the reader self-froze at
        # the boundary so batch 2 remains a partial message in the pipe.
        self.assertEqual(
            [m[0] for m in parse_messages(self.data_of(qc_buf))], [1])
        qc_open.clear()

        # The archive route never stalls, reads both batches and confirms.
        self.wait_messages(ar_buf, 2)
        self.send_ack(archive, 1)
        self.send_ack(archive, 2)
        self.wait_until(
            lambda: ('archive', 2) in self._snapshot(callbacks, cb_lock))

        # On the blocked qc route: an early ack for the not-fully-sent second
        # batch is ignored, then the first batch is confirmed in two writes.
        self.send_ack(qc, 2)  # premature: must have no effect
        self.send_split_ack(qc, 1)
        self.wait_until(
            lambda: ('qc', 1) in self._snapshot(callbacks, cb_lock))
        # Batch 1 is now confirmed by both routes: quota is returned and its
        # data file is gone, even though the qc send pipe remains blocked.
        self.wait_until(lambda: not os.path.exists(capture._data_path(1)))
        self.assertFalse(os.path.exists(capture._data_path(1)))
        self.assertTrue(os.path.exists(capture._data_path(2)))

        # While batch 2 still occupies quota, a same-sized new batch is full.
        third = repeating(8 * MI, seed=3)
        gthird = gz(third)
        self.assertEqual(capture.append(3, len(third), BytesIO(gthird)),
                         'full')
        # Retrying the already-admitted number is 'seen' (no stream consumed).
        self.assertEqual(capture.append(2, len(big), BytesIO(gbig)), 'seen')

        # Releasing the qc reader lets the partial second message finish.
        resumed.set()
        qc_open.set()
        self.wait_messages(qc_buf, 2)
        self.send_ack(qc, 2)
        self.wait_until(
            lambda: ('qc', 2) in self._snapshot(callbacks, cb_lock))
        self.wait_until(lambda: not os.path.exists(capture._data_path(2)))

        # Now batch 3 fits.  A fresh retry of the same sequence number works.
        self.assertEqual(capture.append(3, len(third), BytesIO(gthird)),
                         'appended')

        # End the handoff process (both confirmation pipes EOF).
        os.close(qc.ack_wr)
        os.close(archive.ack_wr)
        qc.ack_wr = -1
        archive.ack_wr = -1
        relay.join(timeout=20)
        self.assertFalse(relay.is_alive(), 'relay did not return')

        with cb_lock:
            seen = sorted(callbacks)
        # Every newly confirmed pair fires the callback exactly once.
        self.assertEqual(seen, sorted(set(seen)))
        self.assertIn(('qc', 1), seen)
        self.assertIn(('qc', 2), seen)
        self.assertIn(('archive', 1), seen)
        self.assertIn(('archive', 2), seen)

        # Reopen the center with the same directory and capacity.
        capture2 = CaptureHandoff(self.root, capacity=capacity)
        qc2 = self.new_fixture()
        archive2 = self.new_fixture()
        qc2_buf = self.new_buf()
        ar2_buf = self.new_buf()
        relay2 = self.start_relay(
            capture2, {'qc': qc2.fds(), 'archive': archive2.fds()},
            confirmed=confirmed)
        self.start_reader(qc2, qc2_buf)
        self.start_reader(archive2, ar2_buf)

        # Batch 1 and batch 2 were confirmed by both routes before the
        # restart: neither is sent again.  The newly admitted batch 3, which
        # no route has confirmed, is delivered fresh to both routes.
        qc_msgs = self.wait_messages(qc2_buf, 1)
        ar_msgs = self.wait_messages(ar2_buf, 1)
        self.assertEqual([m[0] for m in qc_msgs], [3])
        self.assertEqual(qc_msgs[0][2], third)
        self.assertEqual([m[0] for m in ar_msgs], [3])
        self.assertEqual(ar_msgs[0][2], third)

        self.send_ack(qc2, 3)
        self.send_ack(archive2, 3)
        os.close(qc2.ack_wr)
        os.close(archive2.ack_wr)
        qc2.ack_wr = -1
        archive2.ack_wr = -1
        relay2.join(timeout=20)
        self.assertFalse(relay2.is_alive())
        # Batch 2 was already released before the restart; batch 3 is released
        # once both routes of the reopened handoff confirm it.
        self.assertFalse(os.path.exists(capture2._data_path(2)))
        self.wait_until(lambda: not os.path.exists(capture2._data_path(3)))

    @staticmethod
    def _snapshot(callbacks, lock):
        with lock:
            return list(callbacks)


class AppendContractTests(HandoffTestBase):
    def _handoff(self, capacity=4 * MI):
        return CaptureHandoff(self.root, capacity=capacity)

    def test_seen_gap_and_uint32_rules_never_read_stream(self):
        handoff = self._handoff()
        blob = gz(b'data')

        class ExplodingStream:
            def read(self, size=-1):
                raise AssertionError('stream must not be read')

        exploding = ExplodingStream()
        self.assertEqual(handoff.append(1, 4, BytesIO(blob)), 'appended')
        self.assertEqual(handoff.append(1, 4, exploding), 'seen')
        with self.assertRaises(ValueError):
            handoff.append(3, 4, exploding)  # gap
        with self.assertRaises(ValueError):
            handoff.append(0, 4, exploding)
        with self.assertRaises(ValueError):
            handoff.append(2 ** 32, 4, exploding)
        with self.assertRaises(ValueError):
            handoff.append(2, 0, exploding)
        with self.assertRaises(ValueError):
            handoff.append(2, 16 * MI + 1, exploding)

    def test_full_does_not_read_stream_and_retries_after_release(self):
        handoff = self._handoff(capacity=1024)
        blob = gz(repeating(1024, seed=5))

        class ExplodingStream:
            def read(self, size=-1):
                raise AssertionError('stream must not be read')

        self.assertEqual(
            handoff.append(1, 1024, BytesIO(blob)), 'appended')
        self.assertEqual(
            handoff.append(2, 1, ExplodingStream()), 'full')

        qc = self.new_fixture()
        archive = self.new_fixture()
        qc_buf = self.new_buf()
        ar_buf = self.new_buf()
        relay = self.start_relay(
            handoff, {'qc': qc.fds(), 'archive': archive.fds()})
        self.start_reader(qc, qc_buf)
        self.start_reader(archive, ar_buf)
        self.wait_messages(qc_buf, 1)
        self.wait_messages(ar_buf, 1)
        self.send_ack(qc, 1)
        self.send_ack(archive, 1)
        self.wait_until(lambda: not os.path.exists(handoff._data_path(1)))
        os.close(qc.ack_wr)
        os.close(archive.ack_wr)
        qc.ack_wr = archive.ack_wr = -1
        relay.join(timeout=20)
        self.assertFalse(relay.is_alive())

        self.assertEqual(
            handoff.append(2, 1024, BytesIO(blob)), 'appended')

    def test_invalid_members_leave_no_trace(self):
        handoff = self._handoff(capacity=2 * MI)
        good = gz(repeating(2048, seed=7))

        bad_crc = bytearray(good)
        bad_crc[-8] ^= 0xFF
        with self.assertRaises(InvalidMember):
            handoff.append(1, 2048, BytesIO(bytes(bad_crc)))
        with self.assertRaises(InvalidMember):
            handoff.append(1, 2048, BytesIO(good + b'extra-bytes'))
        with self.assertRaises(InvalidMember):
            handoff.append(1, 2048, BytesIO(good[:len(good) // 2]))
        with self.assertRaises(InvalidMember):
            handoff.append(1, 2047, BytesIO(good))   # size mismatch
        with self.assertRaises(InvalidMember):
            handoff.append(1, 2049, BytesIO(good))   # size mismatch
        # Short reads are tolerated for a valid member.
        self.assertEqual(
            handoff.append(1, 2048, OneByteStream(good)), 'appended')
        # The failed attempts advanced nothing and left no staging behind.
        self.assertEqual(os.listdir(os.path.join(self.root, 'data')),
                         ['0000000001.raw'])
        self.assertEqual(
            [n for n in os.listdir(os.path.join(self.root, 'tmp'))], [])

    def test_sixty_four_batch_retention_ceiling(self):
        handoff = self._handoff(capacity=64 * MI)
        blob = gz(b'x')
        for seq in range(1, 65):
            self.assertEqual(handoff.append(seq, 1, BytesIO(blob)),
                             'appended')
        self.assertEqual(handoff.append(65, 1, BytesIO(blob)), 'full')

    def test_capacity_mismatch_on_reopen(self):
        first = CaptureHandoff(self.root, capacity=1024)
        first.append(1, 4, BytesIO(gz(b'data')))
        with self.assertRaises(ValueError):
            CaptureHandoff(self.root, capacity=2048)
        # Same capacity reopens fine.
        CaptureHandoff(self.root, capacity=1024)


class RelayBehaviourTests(HandoffTestBase):
    def test_route_independence_and_early_duplicate_acks(self):
        handoff = CaptureHandoff(self.root, capacity=2 * MI)
        payload = repeating(4096, seed=11)
        handoff.append(1, len(payload), BytesIO(gz(payload)))

        qc = self.new_fixture()
        archive = self.new_fixture()
        qc_buf = self.new_buf()
        ar_buf = self.new_buf()
        events = []
        relay = self.start_relay(
            handoff, {'qc': qc.fds(), 'archive': archive.fds()},
            confirmed=lambda r, s: events.append((r, s)))
        self.start_reader(qc, qc_buf)
        self.start_reader(archive, ar_buf)
        self.wait_messages(qc_buf, 1)
        self.wait_messages(ar_buf, 1)

        def confirmed_routes():
            with handoff._exclusive_lock():
                return dict(handoff._read_meta_locked()['confirmed'])

        # An ack on one route cannot confirm the other.
        self.send_ack(archive, 1)
        self.wait_until(lambda: confirmed_routes()['archive'] == [1])
        self.assertEqual(confirmed_routes()['qc'], [])
        self.assertTrue(os.path.exists(handoff._data_path(1)))
        # Duplicate and unknown acks are inert.
        self.send_ack(archive, 1)
        self.send_ack(archive, 99)
        self.send_ack(archive, 0)
        self.send_ack(qc, 1)
        self.wait_until(lambda: not os.path.exists(handoff._data_path(1)))
        self.assertEqual(sorted(events), [('archive', 1), ('qc', 1)])

        os.close(qc.ack_wr)
        os.close(archive.ack_wr)
        qc.ack_wr = archive.ack_wr = -1
        relay.join(timeout=20)
        self.assertFalse(relay.is_alive())

    def test_route_eof_retires_only_that_route(self):
        handoff = CaptureHandoff(self.root, capacity=MI)
        handoff.append(1, 64, BytesIO(gz(b'r' * 64)))

        qc = self.new_fixture()
        archive = self.new_fixture()
        ar_buf = self.new_buf()
        holder = {}
        relay = self.start_relay(
            handoff, {'qc': qc.fds(), 'archive': archive.fds()},
            holder=holder)
        self.start_reader(archive, ar_buf)
        self.wait_messages(ar_buf, 1)
        # qc reader never drains; the consumer closing its confirmation
        # *write* end gives the relay an EOF on its ack read fd, retiring qc
        # while the archive route keeps working.
        os.close(qc.ack_wr)
        qc.ack_wr = -1
        self.send_ack(archive, 1)
        # Archive retires on its own confirmation EOF and relay returns.
        os.close(archive.ack_wr)
        archive.ack_wr = -1
        relay.join(timeout=20)
        self.assertFalse(relay.is_alive())
        self.assertNotIn('error', holder)
        # qc never confirmed: the batch keeps occupying quota.
        self.assertTrue(os.path.exists(handoff._data_path(1)))

    def test_restart_resends_only_unconfirmed_batches(self):
        handoff = CaptureHandoff(self.root, capacity=MI)
        first = gz(b'first-batch' * 4)
        second = gz(b'second-batch' * 4)
        handoff.append(1, 44, BytesIO(first))
        handoff.append(2, 48, BytesIO(second))

        qc = self.new_fixture()
        archive = self.new_fixture()
        qc_buf = self.new_buf()
        ar_buf = self.new_buf()
        relay = self.start_relay(
            handoff, {'qc': qc.fds(), 'archive': archive.fds()})
        self.start_reader(qc, qc_buf)
        self.start_reader(archive, ar_buf)
        self.wait_messages(qc_buf, 1)
        self.wait_messages(ar_buf, 1)
        # Only qc confirms batch 1 before the handoff process is killed.
        self.send_ack(qc, 1)

        def qc_confirmed_one():
            with handoff._exclusive_lock():
                return handoff._read_meta_locked()['confirmed']['qc'] == [1]

        self.wait_until(qc_confirmed_one)
        # Simulate a forced end: both consumers close their confirmation
        # write ends, so the relay observes EOF and retires both routes.
        os.close(qc.ack_wr)
        os.close(archive.ack_wr)
        qc.ack_wr = archive.ack_wr = -1
        relay.join(timeout=20)
        self.assertFalse(relay.is_alive())

        reopened = CaptureHandoff(self.root, capacity=MI)
        qc2 = self.new_fixture()
        archive2 = self.new_fixture()
        qc2_buf = self.new_buf()
        ar2_buf = self.new_buf()
        relay2 = self.start_relay(
            reopened,
            {'qc': qc2.fds(), 'archive': archive2.fds()})
        self.start_reader(qc2, qc2_buf)
        self.start_reader(archive2, ar2_buf)
        qc2_msgs = self.wait_messages(qc2_buf, 1)
        ar2_msgs = self.wait_messages(ar2_buf, 2)
        # qc already confirmed 1: it gets only 2; archive gets 1 then 2.
        self.assertEqual([m[0] for m in qc2_msgs], [2])
        self.assertEqual([m[0] for m in ar2_msgs], [1, 2])

        os.close(qc2.ack_wr)
        os.close(archive2.ack_wr)
        qc2.ack_wr = archive2.ack_wr = -1
        relay2.join(timeout=20)
        self.assertFalse(relay2.is_alive())

    def test_bad_route_arguments(self):
        handoff = CaptureHandoff(self.root, capacity=MI)
        good = self.new_fixture()
        with self.assertRaises(ValueError):
            handoff.relay({'qc': good.fds()})  # missing archive
        with self.assertRaises(ValueError):
            handoff.relay({
                'qc': good.fds(),
                'archive': good.fds()})     # reused descriptors
        blocking_rd, blocking_wr = os.pipe()
        extra = self.new_fixture()
        extra2 = self.new_fixture()
        try:
            with self.assertRaises(ValueError):
                handoff.relay({
                    'qc': (blocking_wr, extra.ack_rd),  # blocking send fd
                    'archive': (extra2.send_wr, extra2.ack_rd)})
        finally:
            os.close(blocking_rd)
            os.close(blocking_wr)
        with self.assertRaises(TypeError):
            handoff.relay(
                {'qc': good.fds(), 'archive': self.new_fixture().fds()},
                confirmed='nope')


class HeapPeakTests(HandoffTestBase):
    def test_append_peak_under_four_mib_for_eight_mib_batch(self):
        handoff = CaptureHandoff(self.root, capacity=16 * MI)
        payload = repeating(8 * MI, seed=21)
        blob = gz(payload)
        tracemalloc.start()
        base = tracemalloc.get_traced_memory()[1]
        try:
            result = handoff.append(1, len(payload), OneByteStream(blob))
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        self.assertEqual(result, 'appended')
        self.assertLess(peak - base, 4 * MI)

    def test_relay_peak_under_four_mib_while_pipe_blocked(self):
        import gc
        handoff = CaptureHandoff(self.root, capacity=16 * MI)

        def make_batch():
            payload = repeating(8 * MI, seed=22)
            handoff.append(1, len(payload), BytesIO(gz(payload)))

        make_batch()  # all large locals die when the frame returns
        gc.collect()

        # No reader on qc: its send pipe fills and stays blocked, exercising
        # the steady-state non-blocking write path without consuming heap.
        qc = self.new_fixture()
        archive = self.new_fixture()
        spill_path = os.path.join(self.root, 'archive-spill.bin')
        spill_fd = os.open(
            spill_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        holder = {}
        stop = threading.Event()

        def file_reader():
            # os.read -> os.write keeps the 8 MiB payload off the Python
            # heap (only transient 64 KiB buffers exist at any instant).
            while not stop.is_set():
                try:
                    chunk = os.read(archive.send_rd, 65536)
                except BlockingIOError:
                    time.sleep(0.005)
                    continue
                if not chunk:
                    return
                view = memoryview(chunk)
                while view:
                    written = os.write(spill_fd, view)
                    view = view[written:]

        reader_thread = threading.Thread(target=file_reader, daemon=True)
        reader_thread.start()
        self._threads.append(reader_thread)
        expected = HDR.size + 8 * MI
        tracemalloc.start()
        base = tracemalloc.get_traced_memory()[1]
        relay = self.start_relay(
            handoff, {'qc': qc.fds(), 'archive': archive.fds()},
            holder=holder)
        try:
            self.wait_until(
                lambda: os.path.getsize(spill_path) >= expected)
            time.sleep(0.3)  # let the blocked qc route EAGAIN-stall
            peak = tracemalloc.get_traced_memory()[1]
            self.assertLess(peak - base, 4 * MI)
            self.send_ack(archive, 1)
            os.close(qc.ack_wr)
            os.close(archive.ack_wr)
            qc.ack_wr = archive.ack_wr = -1
            relay.join(timeout=20)
            self.assertFalse(relay.is_alive())
            self.assertNotIn('error', holder)
        finally:
            tracemalloc.stop()
            stop.set()
            reader_thread.join(timeout=10)
            os.close(spill_fd)


if __name__ == '__main__':
    unittest.main(verbosity=2)
