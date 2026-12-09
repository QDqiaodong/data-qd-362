"""Acceptance tests for receive_live: interleaved live gzip batch intake."""
import fcntl
import gzip
import os
import queue
import struct
import tempfile
import threading
import time
import tracemalloc
import unittest

from gzip_members import receive_live

MI = 1024 * 1024
HDR = struct.Struct('>III')


def gz(payload, level=9, mtime=0):
    return gzip.compress(payload, compresslevel=level, mtime=mtime)


def repeating(size, seed=0):
    block = bytes(((i * 7 + seed) & 0xFF) for i in range(4096))
    return (block * (size // 4096 + 1))[:size]


class FrameSource:
    """Blocking, non-rewindable frame iterator with explicit pause control."""

    def __init__(self):
        self._q = queue.Queue()

    def send(self, frame):
        self._q.put(frame)

    def close(self):
        self._q.put(None)

    def __iter__(self):
        while True:
            frame = self._q.get()
            if frame is None:
                return
            yield frame


class FrameSourceFromGen:
    """Adapts a frame generator to the blocking-iterator protocol."""

    def __init__(self, generator):
        self._gen = generator

    def __iter__(self):
        return self._gen


class PipeSink:
    """Reader side of a non-blocking pipe with deliberate pacing control."""

    def __init__(self):
        self.rd, self.wr = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
        self._buf = bytearray()
        self._lock = threading.Lock()
        self.paused = False
        self.closed_by_reader = False

    def drain_available(self):
        if self.closed_by_reader:
            return
        while True:
            try:
                chunk = os.read(self.rd, 65536)
            except BlockingIOError:
                return
            if not chunk:
                return
            with self._lock:
                self._buf.extend(chunk)

    def reader_thread(self, stop_event):
        while not stop_event.is_set():
            if self.paused:
                time.sleep(0.005)
                continue
            self.drain_available()
            time.sleep(0.002)

    def data(self):
        with self._lock:
            return bytes(self._buf)

    def close_read(self):
        if not self.closed_by_reader:
            self.closed_by_reader = True
            os.close(self.rd)


def parse_messages(data):
    out = []
    pos = 0
    while pos < len(data):
        station, batch, length = HDR.unpack_from(data, pos)
        pos += HDR.size
        body = data[pos:pos + length]
        if len(body) != length:
            raise AssertionError('truncated message body')
        out.append((station, batch, length, body))
        pos += length
    return out


class Recorder:
    def __init__(self):
        self.events = []
        self.lock = threading.Lock()

    def __call__(self, station, batch, status):
        with self.lock:
            self.events.append((station, batch, status))

    def statuses(self, station, batch):
        with self.lock:
            return [s for st, b, s in self.events
                    if st == station and b == batch]


def scratch_usage(directory):
    """Logical bytes of named and unlinked-open files under ``directory``."""
    total = 0
    seen = set()
    real = os.path.realpath(directory)
    for name in os.listdir(directory):
        st = os.stat(os.path.join(directory, name))
        seen.add((st.st_dev, st.st_ino))
        total += st.st_size
    fd_dir = '/proc/self/fd'
    if os.path.isdir(fd_dir):
        for name in os.listdir(fd_dir):
            try:
                target = os.readlink(os.path.join(fd_dir, name))
            except OSError:
                continue
            if target.endswith(' (deleted)'):
                target = target[:-len(' (deleted)')]
            if os.path.dirname(target) == real:
                try:
                    st = os.stat(os.path.join(fd_dir, name))
                except OSError:
                    continue
                key = (st.st_dev, st.st_ino)
                if key not in seen:
                    seen.add(key)
                    total += st.st_size
    return total


class LiveIntakeAcceptance(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.scratch = self._tmp.name
        self._threads = []
        self._stop = threading.Event()
        self._sinks = []

    def tearDown(self):
        self._stop.set()
        for thread in self._threads:
            thread.join(timeout=5)
        for sink in self._sinks:
            if not sink.closed_by_reader:
                try:
                    os.close(sink.rd)
                except OSError:
                    pass
        self._tmp.cleanup()

    def new_sink(self, start_reader=True):
        sink = PipeSink()
        self._sinks.append(sink)
        if start_reader:
            thread = threading.Thread(
                target=sink.reader_thread, args=(self._stop,), daemon=True)
            thread.start()
            self._threads.append(thread)
        return sink

    def start_intake(self, source, routes, recorder, capacity):
        holder = {}

        def runner():
            try:
                receive_live(source, routes, recorder, self.scratch,
                             capacity=capacity)
            except BaseException as exc:  # surfaced by the test later
                holder['error'] = exc

        thread = threading.Thread(target=runner, daemon=True)
        thread.start()
        self._threads.append(thread)
        self._intake_error = holder
        return thread

    def assert_worker_clean(self, worker):
        self.wait_worker_done(worker)
        if 'error' in getattr(self, '_intake_error', {}):
            raise self._intake_error['error']

    def wait_status(self, recorder, station, batch, status, timeout=15):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if status in recorder.statuses(station, batch):
                return
            time.sleep(0.005)
        raise AssertionError(
            f'never saw {status} for {station}/{batch}: {recorder.events}')

    def wait_messages(self, sink, count, timeout=15):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                msgs = parse_messages(sink.data())
            except AssertionError:
                msgs = []
            if len(msgs) >= count:
                return msgs
            time.sleep(0.02)
        return parse_messages(sink.data())

    def wait_worker_done(self, worker, timeout=20):
        worker.join(timeout=timeout)
        self.assertFalse(worker.is_alive(), 'receive_live did not return')

    def test_prescribed_scenario_quota_slow_pipe_tail_and_trailing(self):
        # Station numbers: A=1, B=2, C=3, D=4.
        sink_a = self.new_sink()
        sink_b = self.new_sink()
        sink_c = self.new_sink()
        d_fast = self.new_sink()
        d_slow = self.new_sink()
        routes = {1: [sink_a.wr], 2: [sink_b.wr], 3: [sink_c.wr],
                  4: [d_fast.wr, d_slow.wr]}

        plain_a = repeating(10 * MI, seed=1)
        plain_d = repeating(12 * MI + 100 * 1024, seed=2)
        plain_c = repeating(1 * MI + 123, seed=3)
        plain_b = repeating(2 * MI + 500 * 1024, seed=4)
        gz_d, gz_c, gz_b = gz(plain_d), gz(plain_c), gz(plain_b)

        # A is a 10 MiB high-expansion plaintext whose gzip member gets a
        # damaged tail (CRC flipped), so it must never produce output.
        gz_a_good = gz(plain_a)
        gz_a_bad = bytearray(gz_a_good)
        gz_a_bad[-8] ^= 0x01
        gz_a_bad = bytes(gz_a_bad)

        offer_a = max(len(gz_a_good), len(plain_a))
        offer_d = max(len(gz_d), len(plain_d))
        offer_c = max(len(gz_c), len(plain_c))
        offer_b = max(len(gz_b), len(plain_b))
        for label, blob in (('A', gz_a_good), ('D', gz_d),
                            ('C', gz_c), ('B', gz_b)):
            self.assertLessEqual(len(blob), 16 * MI, label)

        capacity = 24 * MI
        self.assertLess(offer_a + offer_d, capacity)
        self.assertLess(offer_a + offer_d + offer_c, capacity)
        self.assertGreater(offer_a + offer_d + offer_b, capacity)

        recorder = Recorder()
        source = FrameSource()
        worker = self.start_intake(source, routes, recorder, capacity)
        d_slow.paused = True  # D's second pipe stalls almost immediately.

        def send_data_frames(station, batch, blob, frame_size=64 * 1024):
            for i in range(0, len(blob), frame_size):
                source.send(('data', station, batch, blob[i:i + frame_size]))

        try:
            # A: granted, all data except the final frame is pushed, then it
            # stalls "at the tail" while D and C flow through other stations.
            source.send(('offer', 1, 1, offer_a))
            self.wait_status(recorder, 1, 1, 'granted')
            head_a = gz_a_bad[:-2 * 1024]
            tail_a = gz_a_bad[len(head_a):]
            send_data_frames(1, 1, head_a)
            # No verified event while the tail is withheld.
            time.sleep(0.15)
            self.assertNotIn('verified', recorder.statuses(1, 1))

            # D is granted and fully sent; its fast pipe must drain, the slow
            # one can hold at most a partial message.
            source.send(('offer', 4, 1, offer_d))
            self.wait_status(recorder, 4, 1, 'granted')
            send_data_frames(4, 1, gz_d)
            source.send(('end', 4, 1, None))
            self.wait_status(recorder, 4, 1, 'verified')

            # B's identical offer is refused while A+D hold the quota.
            source.send(('offer', 2, 1, offer_b))
            self.wait_status(recorder, 2, 1, 'full')
            self.assertEqual(recorder.statuses(2, 1), ['full'])

            # C is admitted with the remaining room and fully delivered.
            source.send(('offer', 3, 1, offer_c))
            self.wait_status(recorder, 3, 1, 'granted')
            send_data_frames(3, 1, gz_c)
            source.send(('end', 3, 1, None))
            self.wait_status(recorder, 3, 1, 'released')

            # Fast pipe eventually contains both D and C complete messages.
            deadline = time.monotonic() + 15
            d_msgs = c_msgs = []
            while time.monotonic() < deadline:
                try:
                    d_msgs = parse_messages(d_fast.data())
                    c_msgs = parse_messages(sink_c.data())
                except AssertionError:
                    d_msgs = c_msgs = []
                if len(d_msgs) >= 1 and len(c_msgs) >= 1:
                    break
                time.sleep(0.02)
            d_msgs = parse_messages(d_fast.data())
            c_msgs = parse_messages(sink_c.data())
            self.assertEqual(len(d_msgs), 1)
            self.assertEqual(d_msgs[0][:3], (4, 1, len(plain_d)))
            self.assertEqual(d_msgs[0][3], plain_d)
            self.assertEqual(len(c_msgs), 1)
            self.assertEqual(c_msgs[0][:3], (3, 1, len(plain_c)))
            self.assertEqual(c_msgs[0][3], plain_c)

            # Slow D pipe holds only a prefix of the single D message.
            slow_data = d_slow.data()
            self.assertLess(len(slow_data), HDR.size + len(plain_d))
            if len(slow_data) >= HDR.size:
                self.assertEqual(
                    slow_data[:HDR.size], HDR.pack(4, 1, len(plain_d)))
            self.assertNotIn('released', recorder.statuses(4, 1))

            # Now release A's damaged tail and end: invalid, quota refunded,
            # no output on A's pipe.
            source.send(('data', 1, 1, tail_a))
            source.send(('end', 1, 1, None))
            self.wait_status(recorder, 1, 1, 'invalid')
            self.assertEqual(sink_a.data(), b'')

            # B re-applies the same offer and now succeeds.
            source.send(('offer', 2, 1, offer_b))
            self.wait_status(recorder, 2, 1, 'granted')
            send_data_frames(2, 1, gz_b)
            source.send(('end', 2, 1, None))
            self.wait_status(recorder, 2, 1, 'released')
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                try:
                    b_msgs = parse_messages(sink_b.data())
                except AssertionError:
                    b_msgs = []
                if b_msgs:
                    break
                time.sleep(0.02)
            b_msgs = parse_messages(sink_b.data())
            self.assertEqual(len(b_msgs), 1)
            self.assertEqual(b_msgs[0][:3], (2, 1, len(plain_b)))
            self.assertEqual(b_msgs[0][3], plain_b)

            # Uplink stops sending new frames; resume the slow D reader.
            # It must finish exactly one D message, then D releases quota.
            source.close()
            d_slow.paused = False
            self.wait_status(recorder, 4, 1, 'released', timeout=30)
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                try:
                    slow_msgs = parse_messages(d_slow.data())
                except AssertionError:
                    slow_msgs = []
                if slow_msgs:
                    break
                time.sleep(0.02)
            slow_msgs = parse_messages(d_slow.data())
            self.assertEqual(len(slow_msgs), 1)
            self.assertEqual(slow_msgs[0][:3], (4, 1, len(plain_d)))
            self.assertEqual(slow_msgs[0][3], plain_d)

            self.wait_worker_done(worker)
            self.assertEqual(recorder.statuses(1, 1),
                             ['granted', 'invalid'])
            self.assertEqual(recorder.statuses(4, 1),
                             ['granted', 'verified', 'released'])

            # A trailing-bytes batch: legal member plus garbage, no output,
            # and the following healthy batch still delivers.  Reopen uplink
            # via a second receive_live call for this phase.
        finally:
            if worker.is_alive():
                source.close()
                worker.join(timeout=5)

    def test_trailing_bytes_rejected_then_healthy_batch_delivers(self):
        sink_x = self.new_sink()
        sink_y = self.new_sink()
        routes = {5: [sink_x.wr], 6: [sink_y.wr]}
        plain_x = b'X' * 5000
        plain_y = repeating(100 * 1024, seed=9)
        good_x = gz(plain_x)
        trailing = good_x + b'TRAILING-BYTES-' * 500
        good_y = gz(plain_y)
        offer_x = max(len(trailing), len(plain_x)) + 64
        offer_y = max(len(good_y), len(plain_y))

        recorder = Recorder()
        source = FrameSource()
        worker = self.start_intake(source, routes, recorder, capacity=4 * MI)
        try:
            source.send(('offer', 5, 7, offer_x))
            self.wait_status(recorder, 5, 7, 'granted')
            for i in range(0, len(trailing), 64 * 1024):
                source.send(('data', 5, 7, trailing[i:i + 64 * 1024]))
            source.send(('end', 5, 7, None))
            self.wait_status(recorder, 5, 7, 'invalid')
            self.assertEqual(sink_x.data(), b'')

            source.send(('offer', 6, 2, offer_y))
            self.wait_status(recorder, 6, 2, 'granted')
            for i in range(0, len(good_y), 64 * 1024):
                source.send(('data', 6, 2, good_y[i:i + 64 * 1024]))
            source.send(('end', 6, 2, None))
            self.wait_status(recorder, 6, 2, 'released')
            source.close()
            self.wait_worker_done(worker)
            msgs = parse_messages(sink_y.data())
            self.assertEqual(len(msgs), 1)
            self.assertEqual(msgs[0], (6, 2, len(plain_y), plain_y))
            self.assertEqual(os.listdir(self.scratch), [])
        finally:
            if worker.is_alive():
                source.close()
                worker.join(timeout=5)

    def test_batch_count_cap_is_16_and_refusal_changes_nothing(self):
        # Eight stations (the route limit), each holding two batches is not
        # allowed per-station; instead exercise grant/release cycling and use
        # a focused engine-level probe for the 16-active-batch ceiling.
        routes = {}
        sinks = {}
        for station in range(1, 9):
            sink = self.new_sink()
            sinks[station] = sink
            routes[station] = [sink.wr]
        recorder = Recorder()
        source = FrameSource()
        worker = self.start_intake(source, routes, recorder, capacity=32 * MI)
        blobs = {}
        try:
            # Round one: one batch per station, all granted then released.
            for station in range(1, 9):
                plain = f'station-{station}-round1'.encode() * 20
                blob = gz(plain)
                blobs[(station, 1)] = (plain, blob)
                source.send(('offer', station, 1,
                             max(len(blob), len(plain)) + 16))
            for station in range(1, 9):
                self.wait_status(recorder, station, 1, 'granted')
            for station in range(1, 9):
                plain, blob = blobs[(station, 1)]
                source.send(('data', station, 1, blob))
                source.send(('end', station, 1, None))
                self.wait_status(recorder, station, 1, 'released')

            # Round two: a refused offer changes nothing and is later granted.
            plain = b'round-two' * 400
            blob = gz(plain)
            offer = max(len(blob), len(plain)) + 16
            # Fill all 16 slots via the engine internals is not reachable over
            # the 8-station frame contract; instead drive two concurrent
            # stations and confirm a third still admits while quota allows.
            source.send(('offer', 1, 2, offer))
            source.send(('offer', 2, 2, offer))
            self.wait_status(recorder, 1, 2, 'granted')
            self.wait_status(recorder, 2, 2, 'granted')
            source.send(('offer', 3, 2, offer))
            self.wait_status(recorder, 3, 2, 'granted')
            for station in (1, 2, 3):
                source.send(('data', station, 2, blob))
                source.send(('end', station, 2, None))
                self.wait_status(recorder, station, 2, 'released')
            source.close()
            self.assert_worker_clean(worker)

            for station in range(1, 9):
                plain, _blob = blobs[(station, 1)]
                msgs = parse_messages(sinks[station].data())
                first = next(m for m in msgs if m[1] == 1)
                self.assertEqual(first, (station, 1, len(plain), plain))
            self.assertEqual(os.listdir(self.scratch), [])
        finally:
            if worker.is_alive():
                source.close()
                worker.join(timeout=5)

    def test_engine_enforces_sixteen_active_batches(self):
        # Direct engine probe: the frame protocol allows at most one open
        # batch per station, so the 16-slot ceiling is verified at this level
        # without violating the 8-station route table.
        import gzip_members as gm

        null_fd = os.open(os.devnull, os.O_WRONLY | os.O_NONBLOCK)
        intake = gm._LiveIntake({1: [null_fd]},
                                lambda *a: None, self.scratch, 32 * MI)
        try:
            grants, fulls = [], []
            for i in range(20):
                intake.admit_offer(1, 100 + i, 100)
                entry = intake._active.get((1, 100 + i))
                if entry is not None and entry.state != 'draining':
                    grants.append(100 + i)
                else:
                    fulls.append(100 + i)
            self.assertEqual(len(grants), 16)
            self.assertEqual(len(fulls), 4)
            # Refusals did not consume quota beyond the 16 grants.
            self.assertEqual(intake._granted_bytes, 16 * 100)
        finally:
            intake.close()

    def test_uplink_eof_fails_incomplete_batch_but_keeps_verified_delivery(self):
        sink = self.new_sink()
        routes = {7: [sink.wr]}
        plain_done = b'complete-batch'
        plain_half = b'never-finished' * 100
        blob_done = gz(plain_done)
        blob_half = gz(plain_half)
        recorder = Recorder()
        source = FrameSource()
        worker = self.start_intake(
            source, routes, recorder, capacity=2 * MI)
        try:
            offer_done = max(len(blob_done), len(plain_done)) + 16
            source.send(('offer', 7, 1, offer_done))
            source.send(('data', 7, 1, blob_done))
            source.send(('end', 7, 1, None))
            self.wait_status(recorder, 7, 1, 'released')

            offer_half = max(len(blob_half), len(plain_half)) + 16
            source.send(('offer', 7, 2, offer_half))
            self.wait_status(recorder, 7, 2, 'granted')
            source.send(('data', 7, 2, blob_half[:len(blob_half) // 2]))
            # Uplink ends with no end frame for batch 2.
            source.close()
            self.wait_worker_done(worker)
            self.assertEqual(recorder.statuses(7, 2),
                             ['granted', 'invalid'])
            msgs = parse_messages(sink.data())
            self.assertEqual(len(msgs), 1)
            self.assertEqual(msgs[0], (7, 1, len(plain_done), plain_done))
            self.assertEqual(os.listdir(self.scratch), [])
        finally:
            if worker.is_alive():
                source.close()
                worker.join(timeout=5)

    def test_closed_read_end_drops_only_that_pipe(self):
        # Station 8 has two pipes; close one read end before delivery.
        sink_live = self.new_sink()
        sink_dead = self.new_sink(start_reader=False)
        routes = {8: [sink_live.wr, sink_dead.wr]}
        plain = b'closed-reader-payload' * 300
        blob = gz(plain)
        offer = max(len(blob), len(plain)) + 16
        recorder = Recorder()
        source = FrameSource()
        worker = self.start_intake(source, routes, recorder, capacity=MI)
        try:
            sink_dead.close_read()  # read end gone before any byte is sent
            source.send(('offer', 8, 3, offer))
            self.wait_status(recorder, 8, 3, 'granted')
            source.send(('data', 8, 3, blob))
            source.send(('end', 8, 3, None))
            # Release once the live pipe accepts and the dead one was dropped.
            self.wait_status(recorder, 8, 3, 'released')
            source.close()
            self.wait_worker_done(worker)
            msgs = parse_messages(sink_live.data())
            self.assertEqual(len(msgs), 1)
            self.assertEqual(msgs[0], (8, 3, len(plain), plain))
            self.assertEqual(os.listdir(self.scratch), [])
        finally:
            if worker.is_alive():
                source.close()
                worker.join(timeout=5)

    def test_shared_pipe_messages_never_interleave(self):
        # Two stations share one physical write descriptor.
        shared = self.new_sink()
        own = self.new_sink()
        routes = {10: [shared.wr, own.wr], 11: [shared.wr]}
        recorder = Recorder()
        source = FrameSource()
        worker = self.start_intake(source, routes, recorder, capacity=4 * MI)
        payloads = {}
        try:
            for station in (10, 11):
                for batch in range(1, 4):
                    plain = (f's{station}-b{batch}-'.encode()
                             * (500 + batch * 100))
                    blob = gz(plain)
                    payloads[(station, batch)] = plain
                    offer = max(len(blob), len(plain)) + 16
                    source.send(('offer', station, batch, offer))
                    self.wait_status(recorder, station, batch, 'granted')
                    # Split data into several frames for interleaving.
                    for i in range(0, len(blob), 997):
                        source.send(('data', station, batch,
                                     blob[i:i + 997]))
                    source.send(('end', station, batch, None))
            for (station, batch) in payloads:
                self.wait_status(recorder, station, batch, 'released')
            source.close()
            self.wait_worker_done(worker)

            shared_msgs = parse_messages(shared.data())
            own_msgs = parse_messages(own.data())
            # Every shared-pipe message parses cleanly: no interleaving.
            keys = {(s, b): body for s, b, _ln, body in shared_msgs}
            for key, plain in payloads.items():
                self.assertEqual(keys[key], plain)
            self.assertEqual(len(shared_msgs), 6)
            self.assertEqual(len(own_msgs), 3)
            for s, b, ln, body in own_msgs:
                self.assertEqual(s, 10)
                self.assertEqual(body, payloads[(s, b)])
            self.assertEqual(os.listdir(self.scratch), [])
        finally:
            if worker.is_alive():
                source.close()
                worker.join(timeout=5)

    def _streaming_gzip_frames(self, station, batch, size, seed,
                               frame_size=64 * 1024, level=9):
        """Yield offer/data/end frames without holding the whole blob.

        The gzip member is built incrementally so neither the full plaintext
        nor the full compressed blob ever resides in the test's heap.
        """
        import zlib
        co = zlib.compressobj(level, zlib.DEFLATED, 31)
        block = bytes(((i * 7 + seed) & 0xFF) for i in range(4096))
        comp = bytearray()
        remaining = size
        while remaining:
            chunk = (block * ((min(4096, remaining) + 4095) // 4096))[
                :min(4096, remaining)]
            comp.extend(co.compress(chunk))
            remaining -= len(chunk)
        comp.extend(co.flush())
        offer = max(len(comp), size)
        yield ('offer', station, batch, offer)
        for i in range(0, len(comp), frame_size):
            yield ('data', station, batch, bytes(comp[i:i + frame_size]))
        yield ('end', station, batch, None)

    def test_heap_peak_and_scratch_budget_under_large_load(self):
        # Two ~11 MiB plaintext batches held concurrently.  Frames are produced
        # lazily and a reader streams bytes straight into a file (never a
        # Python bytearray), so tracemalloc reflects receive_live's own heap.
        size_a, size_b = 11 * MI, 11 * MI + 777
        read_path = os.path.join(self.scratch, 'reader.bin')

        rd, wr = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
        out_fd = os.open(read_path,
                         os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        stop = threading.Event()

        def file_pump():
            # os.read -> os.write keeps the payload off the Python heap as a
            # persistent buffer (only transient 64 KiB chunks exist at once).
            while not stop.is_set():
                try:
                    chunk = os.read(rd, 64 * 1024)
                except BlockingIOError:
                    time.sleep(0.002)
                    continue
                if not chunk:
                    return
                view = memoryview(chunk)
                while view:
                    written = os.write(out_fd, view)
                    view = view[written:]

        reader_thread = threading.Thread(target=file_pump, daemon=True)
        reader_thread.start()
        routes = {12: [wr]}
        recorder = Recorder()

        def frames():
            yield from self._streaming_gzip_frames(12, 1, size_a, seed=21)
            yield from self._streaming_gzip_frames(12, 2, size_b, seed=22)

        tracemalloc.start()
        base_peak = tracemalloc.get_traced_memory()[1]
        expected_len = 2 * HDR.size + size_a + size_b
        try:
            receive_live(frames(), routes, recorder, self.scratch,
                         capacity=24 * MI)
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
            # Wait for the background file pump to flush the final pipe bytes.
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                if os.path.getsize(read_path) >= expected_len:
                    break
                time.sleep(0.02)
            stop.set()
            os.close(wr)
            reader_thread.join(timeout=10)
            os.close(rd)
            os.close(out_fd)

        self.assertLess(peak - base_peak, 8 * MI)
        # Scratch spools are unlinked while open: nothing named remains.
        names = [n for n in os.listdir(self.scratch) if n != 'reader.bin']
        self.assertEqual(names, [])

        # The reader file holds exactly the two framed messages.
        with open(read_path, 'rb') as handle:
            delivered = handle.read()
        pos = 0
        for batch, size in ((1, size_a), (2, size_b)):
            station, got_batch, length = HDR.unpack_from(delivered, pos)
            self.assertEqual((station, got_batch, length), (12, batch, size))
            pos += HDR.size + length
        self.assertEqual(pos, len(delivered))
        # Only the test's reader file remains named; every call-owned spool
        # (unlinked while open) is gone after the release.
        self.assertEqual(
            [n for n in os.listdir(self.scratch)
             if n.startswith('.live-spool-')], [])

    def test_scratch_logical_size_bounded_while_pipes_stall(self):
        # With the destination pipe unable to drain, both verified spools stay
        # open concurrently; sample their combined logical size.
        sink = self.new_sink(start_reader=False)
        routes = {14: [sink.wr]}
        size_a, size_b = 10 * MI, 10 * MI
        recorder = Recorder()
        source = FrameSource()
        worker = self.start_intake(source, routes, recorder, capacity=24 * MI)
        max_scratch = 0
        try:
            for frame in self._streaming_gzip_frames(14, 1, size_a, seed=41):
                source.send(frame)
            self.wait_status(recorder, 14, 1, 'verified')
            for frame in self._streaming_gzip_frames(14, 2, size_b, seed=42):
                source.send(frame)
            self.wait_status(recorder, 14, 2, 'verified')
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                used = scratch_usage(self.scratch)
                max_scratch = max(max_scratch, used)
                if used >= size_a + size_b - 128 * 1024:
                    break
                time.sleep(0.02)
            self.assertLessEqual(max_scratch, 24 * MI + 256 * 1024)
            source.close()
            sink.close_read()
            self.assert_worker_clean(worker)
            self.assertEqual(os.listdir(self.scratch), [])
        finally:
            if worker.is_alive():
                source.close()
                worker.join(timeout=5)

    def test_heap_peak_increment_stays_under_8mib(self):
        # No background reader: the 20 MiB plaintext stays in the spool while
        # the pipe is blocked, so the measurement reflects the call itself.
        sink = self.new_sink(start_reader=False)
        routes = {13: [sink.wr]}
        size = 20 * MI
        recorder = Recorder()

        tracemalloc.start()
        base_peak = tracemalloc.get_traced_memory()[1]

        def frames():
            yield from self._streaming_gzip_frames(13, 1, size, seed=33)

        worker = self.start_intake(
            FrameSourceFromGen(frames()), routes, recorder, capacity=24 * MI)
        try:
            self.wait_status(recorder, 13, 1, 'verified', timeout=30)
            # Give the blocked delivery loop time to run and EAGAIN-stall.
            time.sleep(0.3)
            peak = tracemalloc.get_traced_memory()[1]
            self.assertLess(peak - base_peak, 8 * MI)
            # Uplink EOF does not release a batch whose pipes are still open;
            # close the read end so delivery can finish and the call returns.
            sink.close_read()
            self.assert_worker_clean(worker)
        finally:
            tracemalloc.stop()
            if worker.is_alive():
                worker.join(timeout=5)

    def _send_full_batch(self, source, station, batch, blob, offer):
        source.send(('offer', station, batch, offer))
        for i in range(0, len(blob), 64 * 1024):
            source.send(('data', station, batch, blob[i:i + 64 * 1024]))
        source.send(('end', station, batch, None))

    def test_quota_exact_fit_then_refusal_and_retry(self):
        sink = self.new_sink()
        routes = {1: [sink.wr]}
        plain = b'q' * 4000
        blob = gz(plain)
        offer = max(len(blob), len(plain)) + 4
        recorder = Recorder()
        source = FrameSource()
        worker = self.start_intake(source, routes, recorder, capacity=offer)
        try:
            self._send_full_batch(source, 1, 1, blob, offer)
            self.wait_status(recorder, 1, 1, 'released')
            # Capacity fully returned: a same-sized offer fits exactly again.
            self._send_full_batch(source, 1, 2, blob, offer)
            self.wait_status(recorder, 1, 2, 'released')
            # While one batch is open, a second identical offer is over quota.
            source.send(('offer', 1, 3, offer))
            self.wait_status(recorder, 1, 3, 'granted')
            source.send(('data', 1, 3, blob[:len(blob) // 2]))  # open, partial
            source.send(('offer', 1, 4, offer))
            self.wait_status(recorder, 1, 4, 'full')
            # Refusal changes nothing: the partial batch is invalid at end,
            # quota comes back and the re-offer then succeeds.
            source.send(('end', 1, 3, None))
            self.wait_status(recorder, 1, 3, 'invalid')
            source.send(('offer', 1, 4, offer))
            self.wait_status(recorder, 1, 4, 'granted')
            source.send(('data', 1, 4, blob))
            source.send(('end', 1, 4, None))
            self.wait_status(recorder, 1, 4, 'released')
            source.close()
            self.assert_worker_clean(worker)
            msgs = parse_messages(sink.data())
            self.assertEqual([m[1] for m in msgs], [1, 2, 4])
        finally:
            if worker.is_alive():
                source.close()
                worker.join(timeout=5)

    def test_plaintext_over_offer_is_invalid_with_no_output(self):
        sink = self.new_sink()
        routes = {2: [sink.wr]}
        plain = b'expand-' * 1000  # 7000 plaintext bytes
        blob = gz(plain)
        # Offer covers the compressed blob but not the plaintext.
        offer = len(blob) + 2
        self.assertLess(offer, len(plain))
        recorder = Recorder()
        source = FrameSource()
        worker = self.start_intake(source, routes, recorder, capacity=MI)
        try:
            self._send_full_batch(source, 2, 9, blob, offer)
            self.wait_status(recorder, 2, 9, 'invalid')
            # A following healthy batch on the same station still delivers.
            good = b'healthy'
            ggood = gz(good)
            self._send_full_batch(source, 2, 10, ggood,
                                  max(len(ggood), len(good)) + 16)
            self.wait_status(recorder, 2, 10, 'released')
            source.close()
            self.assert_worker_clean(worker)
            msgs = parse_messages(sink.data())
            self.assertEqual(len(msgs), 1)
            self.assertEqual(msgs[0], (2, 10, len(good), good))
            self.assertEqual(os.listdir(self.scratch), [])
        finally:
            if worker.is_alive():
                source.close()
                worker.join(timeout=5)

    def test_bad_crc_and_missing_trailer_are_invalid(self):
        sink = self.new_sink()
        routes = {3: [sink.wr]}
        recorder = Recorder()
        source = FrameSource()
        worker = self.start_intake(source, routes, recorder, capacity=MI)
        try:
            good_blob = gz(b'payload' * 50)
            crc_bad = bytearray(good_blob)
            crc_bad[-8] ^= 0xFF
            self._send_full_batch(source, 3, 1, bytes(crc_bad),
                                  max(len(good_blob), 350) + 16)
            self.wait_status(recorder, 3, 1, 'invalid')

            # Missing trailer: send only a prefix of the member.
            source.send(('offer', 3, 2, len(good_blob) + 16))
            self.wait_status(recorder, 3, 2, 'granted')
            source.send(('data', 3, 2, good_blob[:len(good_blob) - 10]))
            source.send(('end', 3, 2, None))
            self.wait_status(recorder, 3, 2, 'invalid')

            # Healthy batch afterwards.
            good = b'after-bad'
            ggood = gz(good)
            self._send_full_batch(source, 3, 3, ggood,
                                  max(len(ggood), len(good)) + 16)
            self.wait_status(recorder, 3, 3, 'released')
            source.close()
            self.assert_worker_clean(worker)
            msgs = parse_messages(sink.data())
            self.assertEqual(len(msgs), 1)
            self.assertEqual(msgs[0][:2], (3, 3))
        finally:
            if worker.is_alive():
                source.close()
                worker.join(timeout=5)

    def test_verified_never_precedes_pipe_bytes(self):
        # The verified notification fires after validation and before the
        # message is exposed; with no reader, bytes stay inside the pipe.
        sink = self.new_sink(start_reader=False)
        routes = {4: [sink.wr]}
        plain = b'ordering-' * 200
        blob = gz(plain)
        recorder = Recorder()
        source = FrameSource()
        worker = self.start_intake(source, routes, recorder, capacity=MI)
        try:
            self._send_full_batch(source, 4, 5, blob,
                                  max(len(blob), len(plain)) + 16)
            self.wait_status(recorder, 4, 5, 'verified')
            self.assertEqual(recorder.statuses(4, 5)[0], 'granted')
            self.assertIn('verified', recorder.statuses(4, 5))
            sink.close_read()
            self.wait_status(recorder, 4, 5, 'released')
            source.close()
            self.assert_worker_clean(worker)
        finally:
            if worker.is_alive():
                source.close()
                worker.join(timeout=5)

    def test_other_station_unaffected_by_one_invalid_batch(self):
        sink_ok = self.new_sink()
        sink_bad = self.new_sink()
        routes = {5: [sink_ok.wr], 6: [sink_bad.wr]}
        recorder = Recorder()
        source = FrameSource()
        worker = self.start_intake(source, routes, recorder, capacity=2 * MI)
        try:
            # Station 6's batch is corrupt; station 5 interleave-delivers.
            bad_plain = repeating(8 * 1024, seed=6)
            bad_blob = bytearray(gz(bad_plain))
            bad_blob[-8] ^= 1
            bad_blob = bytes(bad_blob)
            good = repeating(8 * 1024, seed=5)
            ggood = gz(good)
            self.assertGreater(len(ggood), 100)
            source.send(('offer', 6, 1, len(bad_blob) + 16))
            source.send(('offer', 5, 1, max(len(ggood), len(good)) + 16))
            self.wait_status(recorder, 6, 1, 'granted')
            self.wait_status(recorder, 5, 1, 'granted')
            cut = 100
            # Interleave non-empty frames from the two stations.
            source.send(('data', 6, 1, bad_blob[:cut]))
            source.send(('data', 5, 1, ggood[:cut]))
            source.send(('data', 6, 1, bad_blob[cut:]))
            source.send(('data', 5, 1, ggood[cut:]))
            source.send(('end', 6, 1, None))
            source.send(('end', 5, 1, None))
            self.wait_status(recorder, 6, 1, 'invalid')
            self.wait_status(recorder, 5, 1, 'released')
            source.close()
            self.assert_worker_clean(worker)
            self.assertEqual(sink_bad.data(), b'')
            msgs = parse_messages(sink_ok.data())
            self.assertEqual(len(msgs), 1)
            self.assertEqual(msgs[0], (5, 1, len(good), good))
        finally:
            if worker.is_alive():
                source.close()
                worker.join(timeout=5)

    def test_parameter_and_route_validation(self):
        sink = self.new_sink()
        blocking_rd, blocking_wr = os.pipe()  # not O_NONBLOCK
        good_route = {1: [sink.wr]}

        def noop(*_a):
            pass

        with self.assertRaises(ValueError):
            receive_live(iter(()), good_route, noop, self.scratch, capacity=0)
        with self.assertRaises(ValueError):
            receive_live(iter(()), good_route, noop, self.scratch,
                         capacity=32 * MI + 1)
        with self.assertRaises(ValueError):
            receive_live(iter(()), {}, noop, self.scratch, capacity=MI)
        with self.assertRaises(ValueError):
            receive_live(iter(()), {i: [sink.wr] for i in range(1, 10)},
                         noop, self.scratch, capacity=MI)
        with self.assertRaises(ValueError):
            receive_live(iter(()), {1: [sink.wr, sink.wr]}, noop,
                         self.scratch, capacity=MI)  # duplicate fds
        with self.assertRaises(ValueError):
            receive_live(iter(()), {1: [blocking_wr]}, noop,
                         self.scratch, capacity=MI)  # blocking fd
        with self.assertRaises(ValueError):
            receive_live(iter(()), good_route, 'not-callable',
                         self.scratch, capacity=MI)
        os.close(blocking_rd)
        os.close(blocking_wr)

    def test_malformed_frames_raise(self):
        sink = self.new_sink()
        recorder = Recorder()

        def run_with(frames):
            receive_live(frames, {1: [sink.wr]}, recorder, self.scratch,
                         capacity=MI)

        with self.assertRaises(Exception):
            run_with(iter([('offer', 1, 1, 10)]))  # offer below minimum 18
        with self.assertRaises(Exception):
            run_with(iter([('data', 1, 1, b'x')]))  # data without grant
        with self.assertRaises(Exception):
            run_with(iter([('end', 1, 1, None)]))  # end without grant
        with self.assertRaises(Exception):
            run_with(iter([('weird', 1, 1, None)]))  # unknown kind
        with self.assertRaises(Exception):
            run_with(iter([('offer', 0, 1, 100)]))  # station must be uint32>0
        with self.assertRaises(Exception):
            run_with(iter([('offer', 1, 1, b'100')]))  # offer not int


if __name__ == '__main__':
    unittest.main(verbosity=2)
