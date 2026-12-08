"""Deliver validated members of a concatenated gzip capture, in stream order."""
from dataclasses import dataclass
import hashlib
import os
import tempfile
import zlib

READ_SIZE = 8192
DEFAULT_LIMIT = 4 * 1024 * 1024

RESTORE_READ_SIZE = 16 * 1024
MAX_SCAN_LIMIT = 64 * 1024
MAX_TRIALS = 8
MAX_COMPRESSED_CAP = 1024 * 1024
MAX_OUTPUT_CAP = 24 * 1024 * 1024
MAX_BUDGET_CAP = 256 * 1024 * 1024
GZIP_MAGIC = b'\x1f\x8b\x08'
SPOOL_PREFIX = '.restore-'
SPOOL_SUFFIX = '.tmp'


class InvalidMember(ValueError):
    def __init__(self, number, offset, reason):
        self.number, self.offset = number, offset
        super().__init__(f'member {number} at byte {offset}: {reason}')


@dataclass(frozen=True)
class Member:
    number: int
    offset: int
    compressed_size: int
    payload: bytes


def members(stream, *, max_compressed=DEFAULT_LIMIT, max_output=DEFAULT_LIMIT):
    """Yield only after the member's deflate stream, CRC32 and ISIZE validate."""
    if type(max_compressed) is not int or max_compressed < 18:
        raise ValueError('compressed limit must be at least 18 bytes')
    if type(max_output) is not int or max_output < 0:
        raise ValueError('output limit must be nonnegative')
    data = b''
    offset, number = 0, 1
    while data or (data := stream.read(READ_SIZE)):
        decoder = zlib.decompressobj(wbits=31)
        payload = bytearray()
        consumed = 0
        while True:
            if not data:
                data = stream.read(READ_SIZE)
                if not data:
                    raise InvalidMember(number, offset, 'truncated gzip stream')
            allowance = max_compressed - consumed
            if allowance == 0:
                raise InvalidMember(number, offset, 'compressed size limit exceeded')
            part, rest = data[:allowance], data[allowance:]
            try:
                payload.extend(decoder.decompress(part, max_output - len(payload) + 1))
            except zlib.error as exc:
                raise InvalidMember(number, offset, 'invalid gzip data or trailer') from exc
            if len(payload) > max_output:
                raise InvalidMember(number, offset, 'output size limit exceeded')
            if decoder.eof:
                consumed += len(part) - len(decoder.unused_data)
                data = decoder.unused_data + rest
                break
            consumed += len(part)
            data = rest
            if consumed == max_compressed:
                raise InvalidMember(number, offset, 'compressed size limit exceeded')
        yield Member(number, offset, consumed, bytes(payload))
        offset += consumed
        number += 1


class _Window:
    """Sliding byte window over a blocking stream that may answer short reads.

    Only ``read(RESTORE_READ_SIZE)`` calls are issued.  The buffered span stays
    within one scan window plus one compressed-member limit (~1.1 MiB) because
    the base is advanced to every verified member end.  ``eof`` records the
    stream-level end (a read returned b''); buffered bytes may still follow.
    """

    def __init__(self, stream):
        self._stream = stream
        self._buf = bytearray()
        self.base = 0
        self.eof = False

    @property
    def buffer(self):
        return self._buf

    @property
    def end(self):
        return self.base + len(self._buf)

    def ensure(self, end):
        """Extend the buffered span toward ``end``, stopping at stream EOF."""
        while not self.eof and self.end < end:
            chunk = self._stream.read(RESTORE_READ_SIZE)
            if not chunk:
                self.eof = True
                break
            self._buf.extend(chunk)

    def advance(self, new_base):
        drop = new_base - self.base
        if drop < 0:
            raise ValueError('window base can only advance forward')
        if drop:
            del self._buf[:drop]
            self.base = new_base


def _require_int(name, value, low, high):
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f'{name} must be an integer in [{low}, {high}]')


def _remove_spool(path):
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass


def _run_trial(window, candidate, max_compressed, max_output, archive_dir):
    """Validate one gzip candidate, spooling plaintext to a temp file.

    The plaintext is hashed while streaming, so its full bytes never reside on
    the Python heap.  Returns ``(compressed_size, plain_len, digest, spool)``
    with the spool closed, or ``None`` when the candidate is not a complete,
    in-limits gzip member.  Failed attempts remove their spool themselves.
    """
    fd, spool_path = tempfile.mkstemp(dir=archive_dir,
                                      prefix=SPOOL_PREFIX, suffix=SPOOL_SUFFIX)
    spool = os.fdopen(fd, 'wb')
    decoder = zlib.decompressobj(wbits=31)
    hasher = hashlib.sha256()
    plain_len = 0
    pos = candidate
    fed = 0
    # Input the decoder has not consumed yet.  When output is throttled by
    # max_length, zlib keeps the tail of the last chunk internally; once it
    # catches up it consumes that input and asks for more, so the window cursor
    # only ever advances over genuinely consumed bytes.
    held = b''
    outcome = None
    try:
        while True:
            if not held:
                window.ensure(pos + 1)
                if window.end <= pos:
                    break  # EOF before the member completed
                if fed >= max_compressed:
                    break  # compressed size limit exceeded
                base = window.base
                take = min(max_compressed - fed, window.end - pos, RESTORE_READ_SIZE)
                held = bytes(memoryview(window.buffer)[pos - base:pos - base + take])
            room = max_output - plain_len
            try:
                if room == 0:
                    piece = decoder.decompress(held, 1)
                    if piece:
                        break  # output size limit exceeded
                else:
                    piece = decoder.decompress(held, min(room, RESTORE_READ_SIZE))
            except zlib.error:
                break
            leftover = decoder.unconsumed_tail
            eaten = len(held) - len(leftover)
            fed += eaten
            pos += eaten
            held = leftover
            if piece:
                spool.write(piece)
                hasher.update(piece)
                plain_len += len(piece)
            if decoder.eof:
                decoder.flush()  # gzip trailer (CRC32/ISIZE) already checked
                # Two zlib states occur on the eof round, depending on whether
                # output was throttled:
                #   * held (unconsumed_tail) non-empty -> the trailing bytes
                #     past the member are parked there and were never added to
                #     fed, so fed already equals the member size;
                #   * held empty -> the whole final block was consumed and any
                #     trailing bytes live only in unused_data, so drop them.
                if held:
                    compressed_size = fed
                else:
                    compressed_size = fed - len(decoder.unused_data)
                outcome = (compressed_size, plain_len,
                           hasher.hexdigest(), spool_path)
                break
    except BaseException:
        spool.close()
        _remove_spool(spool_path)
        raise
    else:
        spool.close()
    if outcome is None:
        _remove_spool(spool_path)
    return outcome


def _file_digest(path):
    hasher = hashlib.sha256()
    with open(path, 'rb') as handle:
        while True:
            chunk = handle.read(RESTORE_READ_SIZE)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def _archive_member(archive_dir, number, digest, plain_len, spool_path, remaining):
    """Apply the reused/conflict/quota/archived rules; returns (status, budget)."""
    final_path = os.path.join(archive_dir, f'{number}.raw')
    try:
        if os.path.exists(final_path):
            status = 'reused' if _file_digest(final_path) == digest else 'conflict'
            _remove_spool(spool_path)
            return status, remaining
        if plain_len > remaining:
            _remove_spool(spool_path)
            return 'quota', remaining
        os.replace(spool_path, final_path)
    except OSError:
        _remove_spool(spool_path)
        raise
    return 'archived', remaining - plain_len


def restore_capture(stream, catalog, archive_dir, *, scan_limit, max_compressed,
                    max_output, archive_budget):
    """Recover verifiable batches from a damaged concatenated-gzip capture.

    Searches forward from the stream start (and each verified member's
    compressed end) for gzip members that fully validate within the limits and
    whose SHA-256 plaintext digest matches a catalog entry later than the last
    verified batch.  Verified batches are archived into ``archive_dir`` as
    ``<batch number>.raw``.  Returns ``(records, stop)``; see the module
    documentation for the record and stop-reason contracts.
    """
    _require_int('scan_limit', scan_limit, 0, MAX_SCAN_LIMIT)
    _require_int('max_compressed', max_compressed, 18, MAX_COMPRESSED_CAP)
    _require_int('max_output', max_output, 0, MAX_OUTPUT_CAP)
    _require_int('archive_budget', archive_budget, 0, MAX_BUDGET_CAP)

    window = _Window(stream)
    records = []
    anchor = 0
    last_index = -1
    remaining = archive_budget

    while True:
        limit_end = anchor + scan_limit  # candidate at this exact offset is allowed
        window.ensure(limit_end + 3)
        trials = 0
        rel_cursor = 0
        verified = False

        while True:
            base = window.base
            search_end = min(limit_end + 3 - base, len(window.buffer))
            rel = window.buffer.find(GZIP_MAGIC, rel_cursor, search_end)
            if rel < 0:
                if window.eof and window.end <= anchor:
                    return records, ('eof', anchor)
                return records, ('unrecovered', anchor)
            candidate = base + rel
            trials += 1
            if trials > MAX_TRIALS:
                return records, ('trial_limit', candidate)

            outcome = _run_trial(window, candidate, max_compressed,
                                 max_output, archive_dir)
            if outcome is None:
                rel_cursor = rel + 1
                continue

            compressed_size, plain_len, digest, spool_path = outcome
            try:
                catalog_index = catalog.index(digest)
            except ValueError:
                _remove_spool(spool_path)
                rel_cursor = rel + 1
                continue
            if catalog_index <= last_index:
                _remove_spool(spool_path)
                rel_cursor = rel + 1
                continue

            status, remaining = _archive_member(
                archive_dir, catalog_index + 1, digest, plain_len,
                spool_path, remaining)
            records.append((catalog_index + 1, candidate, compressed_size,
                            plain_len, status))
            last_index = catalog_index
            anchor = candidate + compressed_size
            window.advance(anchor)
            verified = True
            break

        if verified:
            continue
