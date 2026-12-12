"""Deliver validated members of a concatenated gzip capture, in stream order."""
from contextlib import contextmanager
from dataclasses import dataclass
import collections
import fcntl
import hashlib
import json
import os
import queue
import re
import selectors
import shutil
import struct
import tempfile
import threading
import time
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


# ---------------------------------------------------------------------------
# Redundant stripe publication and on-demand batch delivery
# ---------------------------------------------------------------------------

STRIPE_READ_SIZE = 16 * 1024
STRIPE_PIECE_SIZE = 16 * 1024
STRIPE_XOR_CHUNK = 64 * 1024

MIN_STRIPE_BATCHES = 3
MAX_STRIPE_BATCHES = 6

MAX_BATCH_COMPRESSED = 16 * 1024 * 1024
MAX_BATCH_PLAIN = 24 * 1024 * 1024
MAX_REPAIR_SIZE = MAX_BATCH_PLAIN + 64 * 1024
MAX_MANIFEST_JSON = 64 * 1024

BATCH_NAME_TEMPLATE = 'batch-{number}.gz'
REPAIR_NAME = 'repair.bin'

_STAGE_PREFIX = '.gzip-stripe-stage-'
_SPOOL_PREFIX = '.gzip-stripe-spool-'
_WORK_PREFIX = '.gzip-deliver-work-'
_DELIVER_TMP_PREFIX = '.gzip-deliver-'


class UnrecoverableBatch(Exception):
    """A requested batch cannot be delivered directly or from the stripe."""

    def __init__(self, number, reason):
        self.number = number
        self.reason = reason
        super().__init__(f'batch {number} is unrecoverable: {reason}')


def batch_object_name(number):
    """Object name published for the 1-based batch ``number``."""
    return BATCH_NAME_TEMPLATE.format(number=number)


def _sha256_file(path):
    hasher = hashlib.sha256()
    with open(path, 'rb') as handle:
        while True:
            chunk = handle.read(STRIPE_READ_SIZE)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def _read_exact(handle, size):
    """Read exactly ``size`` bytes from a local file, tolerating short reads."""
    pieces = []
    remaining = size
    while remaining:
        chunk = handle.read(remaining)
        if not chunk:
            break
        pieces.append(chunk)
        remaining -= len(chunk)
    return b''.join(pieces)


@contextmanager
def _opened_stream(stream):
    """Own a stream returned by ``open_object`` and release it on exit.

    Real binary objects expose ``close``; minimal read-only duck streams (only
    ``read(n)``) are accepted as well.  ``close`` is invoked at most once.
    """
    try:
        yield stream
    finally:
        close = getattr(stream, 'close', None)
        if callable(close):
            close()


def _validate_single_member(stream, number, max_compressed, max_output,
                            plain_sink, raw_sink=None):
    """Validate exactly one complete gzip member on ``stream``.

    The member's plaintext is streamed into ``plain_sink`` and hashed; every
    source byte is optionally copied to ``raw_sink`` so the published ``.gz``
    is the source's original bytes.  At most ``STRIPE_READ_SIZE`` bytes are
    requested per ``read`` call and decompressed output is throttled, so a
    24 MiB payload never materialises on the Python heap.

    Returns ``(compressed_size, plain_size, plain_sha256)``.  Every structural,
    checksum or limit failure raises ``InvalidMember`` with ``number``.
    """
    decoder = zlib.decompressobj(wbits=31)
    hasher = hashlib.sha256()
    plain_len = 0
    fed = 0
    held = b''

    while True:
        if not held:
            chunk = stream.read(STRIPE_READ_SIZE)
            if not chunk:
                break  # source reached EOF before a complete member
            held = bytes(chunk)
            if raw_sink is not None:
                raw_sink.write(held)

        room = max_output - plain_len
        try:
            if room <= 0:
                # Output budget already spent: a single probe byte decides
                # whether the member wants more plaintext than allowed.
                piece = decoder.decompress(held, 1)
                if piece:
                    raise InvalidMember(number, fed, 'plaintext size limit exceeded')
            else:
                piece = decoder.decompress(
                    held, min(room, STRIPE_PIECE_SIZE))
        except zlib.error as exc:
            raise InvalidMember(
                number, 0, 'invalid gzip data or trailer') from exc

        leftover = decoder.unconsumed_tail
        eaten = len(held) - len(leftover)
        fed += eaten
        held = leftover

        if piece:
            plain_sink.write(piece)
            hasher.update(piece)
            plain_len += len(piece)
        if plain_len > max_output:
            raise InvalidMember(number, fed, 'plaintext size limit exceeded')

        if decoder.eof:
            try:
                decoder.flush()
            except zlib.error as exc:
                raise InvalidMember(
                    number, fed, 'invalid gzip data or trailer') from exc

            unused = bytes(decoder.unused_data)
            member_size = fed - len(unused)
            if member_size > max_compressed:
                raise InvalidMember(
                    number, member_size, 'compressed size limit exceeded')

            # Bytes parked after the member inside the last fed chunk plus
            # anything else the source still carries are trailing bytes.
            trailing = bytearray(unused)
            while True:
                more = stream.read(STRIPE_READ_SIZE)
                if not more:
                    break
                trailing.extend(more)
            if trailing:
                raise InvalidMember(
                    number, member_size, 'trailing bytes after gzip member')

            return member_size, plain_len, hasher.hexdigest()

        if fed > max_compressed:
            raise InvalidMember(
                number, fed, 'compressed size limit exceeded')

    raise InvalidMember(number, 0, 'truncated gzip stream or missing trailer')


def _xor_stripe(plain_paths, plain_sizes, max_plain, repair_path):
    """Write the XOR parity of all batch plaintexts, zero-padded to max length.

    XOR with zero padding means the parity file is exactly ``max_plain``
    bytes (at most 24 MiB).  Chunk XOR is done with big integers so the byte
    combination runs in C while Python heap stays bounded.
    """
    handles = [open(path, 'rb') for path in plain_paths]
    try:
        with open(repair_path, 'wb') as out:
            for start in range(0, max_plain, STRIPE_XOR_CHUNK):
                size = min(STRIPE_XOR_CHUNK, max_plain - start)
                parity = 0
                for handle, plain_size in zip(handles, plain_sizes):
                    available = min(size, plain_size - start)
                    if available <= 0:
                        continue  # this batch contributes zero padding here
                    block = _read_exact(handle, available)
                    if len(block) < available:
                        block = block + b'\x00' * (available - len(block))
                    parity ^= int.from_bytes(block, 'little')
                out.write(parity.to_bytes(size, 'little'))
    finally:
        for handle in handles:
            handle.close()


def _sha256_spool_object(open_object, name, spool_path, number):
    """Fetch ``name`` once, spool its raw bytes and hash them.

    ``FileNotFoundError`` from the opener means the spare object is absent and
    is reported as ``UnrecoverableBatch``; any other I/O error propagates.
    Returns ``(size, digest)`` with the fetched stream closed.
    """
    try:
        stream = open_object(name)
    except FileNotFoundError as exc:
        raise UnrecoverableBatch(number, f'redundancy object {name!r} is missing') from exc
    hasher = hashlib.sha256()
    size = 0
    with _opened_stream(stream):
        with open(spool_path, 'wb') as sink:
            while True:
                chunk = stream.read(STRIPE_READ_SIZE)
                if not chunk:
                    break
                sink.write(chunk)
                hasher.update(chunk)
                size += len(chunk)
    return size, hasher.hexdigest()


def _new_destination_temp(destination):
    """Create a hidden temp file next to ``destination``.

    Returns ``(destination_str, tmp_path)`` with the temp fd closed; the path
    is truncated/rewritten by the caller.  The temp lives in the destination
    directory so the final publish is an atomic ``os.replace``.
    """
    destination_str = os.fsdecode(os.fspath(destination))
    parent = os.path.dirname(destination_str) or '.'
    fd, tmp_path = tempfile.mkstemp(dir=parent, prefix=_DELIVER_TMP_PREFIX,
                                    suffix='.tmp')
    os.close(fd)
    return destination_str, tmp_path


def _discard_temp(tmp_path):
    try:
        os.unlink(tmp_path)
    except FileNotFoundError:
        pass


def _try_direct(manifest_meta, number, target_name, open_object, destination):
    """Validate and atomically deliver the requested original object.

    Returns ``True`` when the plaintext matched the manifest and was published.
    Returns ``False`` when the object is absent or fails the single-member /
    length / digest rules, signalling that the stripe repair path must run.
    Any other I/O error propagates after all acquired streams and temp files
    are released.
    """
    target_size = manifest_meta['plain_size']
    target_digest = manifest_meta['sha256']
    destination_str, tmp_path = _new_destination_temp(destination)
    try:
        try:
            target_stream = open_object(target_name)
        except FileNotFoundError:
            return False

        try:
            # ``_opened_stream`` closes the fetched stream exactly once,
            # including when validation raises; the temp sink is closed by its
            # own context.
            with _opened_stream(target_stream), open(tmp_path, 'wb') as sink:
                _member_size, plain_size, plain_digest = _validate_single_member(
                    target_stream, number, MAX_BATCH_COMPRESSED, MAX_BATCH_PLAIN,
                    sink)

            if plain_size == target_size and plain_digest == target_digest:
                os.replace(tmp_path, destination_str)
                return True
            return False
        except InvalidMember:
            # Truncation, bad trailer/CRC, limits or trailing bytes: the
            # requested object is not a usable direct source.
            return False
    finally:
        _discard_temp(tmp_path)


def build_stripe(sources, output_dir):
    """Validate a group of 3–6 batches and publish the stripe objects.

    Each element of ``sources`` is a blocking binary stream of exactly one
    complete standard gzip member (compressed ≤ 16 MiB, plaintext ≤ 24 MiB).
    On success the previously absent ``output_dir`` is published in one atomic
    directory rename containing the original bytes as ``batch-<n>.gz`` for
    every batch plus a single XOR parity object ``repair.bin``
    (≤ 24 MiB + 64 KiB).  Returns the JSON-round-trippable trusted manifest.

    Any validation failure raises ``InvalidMember`` whose ``number`` is the
    1-based input batch and leaves no ``output_dir`` behind.
    """
    try:
        source_list = list(sources)
    except TypeError as exc:
        raise ValueError('sources must be an iterable of binary streams') from exc

    if not MIN_STRIPE_BATCHES <= len(source_list) <= MAX_STRIPE_BATCHES:
        raise ValueError(
            f'sources must contain {MIN_STRIPE_BATCHES} to {MAX_STRIPE_BATCHES} '
            f'batch streams, got {len(source_list)}')

    output_path = os.fsdecode(os.fspath(output_dir))
    parent = os.path.dirname(os.path.abspath(output_path))
    if os.path.lexists(output_path):
        raise FileExistsError(f'publish directory already exists: {output_path}')

    stage = tempfile.mkdtemp(prefix=_STAGE_PREFIX, dir=parent)
    spool_root = tempfile.mkdtemp(prefix=_SPOOL_PREFIX)
    plain_paths = []
    published = False
    try:
        batches = []
        for number, stream in enumerate(source_list, start=1):
            raw_path = os.path.join(stage, batch_object_name(number))
            fd, plain_path = tempfile.mkstemp(
                prefix=f'plain-{number}-', suffix='.bin', dir=spool_root)
            os.close(fd)
            plain_paths.append(plain_path)

            with open(raw_path, 'wb') as raw_sink, \
                    open(plain_path, 'wb') as plain_sink:
                _validate_single_member(
                    stream, number, MAX_BATCH_COMPRESSED, MAX_BATCH_PLAIN,
                    plain_sink, raw_sink)

            plain_size = os.path.getsize(plain_path)
            batches.append({
                'plain_size': plain_size,
                'sha256': _sha256_file(plain_path),
            })

        max_plain = max(item['plain_size'] for item in batches)
        repair_path = os.path.join(stage, REPAIR_NAME)
        _xor_stripe(plain_paths,
                    [item['plain_size'] for item in batches],
                    max_plain, repair_path)

        repair_size = os.path.getsize(repair_path)
        if repair_size > MAX_REPAIR_SIZE:
            raise InvalidMember(
                0, repair_size,
                f'repair object exceeds {MAX_REPAIR_SIZE} bytes')
        repair_digest = _sha256_file(repair_path)

        manifest = {
            'batches': batches,
            'repair_size': repair_size,
            'repair_sha256': repair_digest,
        }
        manifest_json = json.dumps(manifest, separators=(',', ':'))
        if len(manifest_json.encode('utf-8')) > MAX_MANIFEST_JSON:
            raise ValueError('manifest JSON exceeds 64 KiB')

        # The whole directory appears at once, with every object already in
        # its final name and no temporary files inside it.
        os.rename(stage, output_path)
        published = True
        return manifest
    except BaseException:
        if not published:
            shutil.rmtree(stage, ignore_errors=True)
        raise
    finally:
        shutil.rmtree(spool_root, ignore_errors=True)


def _load_manifest(manifest):
    if isinstance(manifest, (str, bytes, bytearray)):
        return json.loads(manifest)
    return manifest


def _reconstruct_target(repair_path, target_size, witness_entries, output_path):
    """XOR repair parity with every verified witness plaintext.

    Streams the reconstructed target (exactly ``target_size`` bytes) into
    ``output_path`` and returns ``(length, sha256)``.  ``witness_entries``
    is a list of ``(plain_spool_path, plain_size)`` for every batch except
    the requested one.
    """
    hasher = hashlib.sha256()
    written = 0
    with open(output_path, 'wb') as out, open(repair_path, 'rb') as repair:
        for start in range(0, target_size, STRIPE_XOR_CHUNK):
            size = min(STRIPE_XOR_CHUNK, target_size - start)
            repair_block = _read_exact(repair, size)
            if len(repair_block) < size:
                repair_block = repair_block + b'\x00' * (size - len(repair_block))
            value = int.from_bytes(repair_block, 'little')
            for spool_path, witness_size in witness_entries:
                available = min(size, witness_size - start)
                if available <= 0:
                    continue
                with open(spool_path, 'rb') as witness:
                    witness.seek(start)
                    block = _read_exact(witness, available)
                if len(block) < available:
                    block = block + b'\x00' * (available - len(block))
                value ^= int.from_bytes(block, 'little')
            piece = value.to_bytes(size, 'little')
            out.write(piece)
            hasher.update(piece)
            written += len(piece)
    return written, hasher.hexdigest()


def deliver_batch(manifest, number, open_object, destination):
    """Deliver the plaintext of batch ``number`` atomically.

    The requested original object is checked first; a valid object whose
    plaintext length and SHA-256 match the trusted manifest is delivered
    directly and ``'direct'`` is returned without opening anything else.

    If the requested object is absent (``FileNotFoundError``) or fails
    validation, ``repair.bin`` plus all remaining original batches are
    verified and XOR-recombined.  Only when the repair object's length and
    digest, every witness batch's single-member rule plus plaintext length and
    digest, and the reconstructed length and digest all verify is the result
    atomically published and ``'repaired'`` returned.

    Any required spare object missing or invalid raises ``UnrecoverableBatch``;
    other I/O errors propagate.  A failed call never replaces an existing
    ``destination`` and never creates one where none existed.
    """
    manifest = _load_manifest(manifest)
    batches = manifest.get('batches') if isinstance(manifest, dict) else None
    if not isinstance(batches, list) or not batches:
        raise ValueError('manifest must contain a non-empty "batches" list')
    if not isinstance(number, int) or isinstance(number, bool) \
            or not 1 <= number <= len(batches):
        raise ValueError(
            f'batch number must be an integer in [1, {len(batches)}], '
            f'got {number!r}')

    target_meta = batches[number - 1]
    target_size = target_meta['plain_size']
    target_digest = target_meta['sha256']
    target_name = batch_object_name(number)

    # ---- Fast path: the requested original object is intact. -------------
    # This opens the target object at most once and never touches any other
    # object on success.  A missing or invalid target falls through to repair.
    if _try_direct(target_meta, number, target_name, open_object, destination):
        return 'direct'

    # ---- Repair path: repair.bin + every other original batch. ------------
    work_dir = tempfile.mkdtemp(prefix=_WORK_PREFIX)
    try:
        repair_spool = os.path.join(work_dir, REPAIR_NAME + '.spool')
        repair_size, repair_digest = _sha256_spool_object(
            open_object, REPAIR_NAME, repair_spool, number)
        if repair_size != manifest.get('repair_size') \
                or repair_digest != manifest.get('repair_sha256'):
            raise UnrecoverableBatch(
                number, 'repair.bin failed its length/SHA-256 verification')

        witness_entries = []
        for other in range(1, len(batches) + 1):
            if other == number:
                continue
            meta = batches[other - 1]
            witness_spool = os.path.join(work_dir, f'batch-{other}.plain')
            try:
                stream = open_object(batch_object_name(other))
            except FileNotFoundError as exc:
                raise UnrecoverableBatch(
                    number, f'batch-{other}.gz object is missing') from exc

            try:
                with _opened_stream(stream):
                    with open(witness_spool, 'wb') as sink:
                        _member_size, plain_size, plain_digest = \
                            _validate_single_member(
                                stream, other, MAX_BATCH_COMPRESSED,
                                MAX_BATCH_PLAIN, sink)
            except InvalidMember as exc:
                raise UnrecoverableBatch(
                    number, f'batch-{other}.gz failed validation: {exc}') from exc

            if plain_size != meta['plain_size'] \
                    or plain_digest != meta['sha256']:
                raise UnrecoverableBatch(
                    number, f'batch-{other}.gz plaintext does not match manifest')
            witness_entries.append((witness_spool, meta['plain_size']))

        destination_str, tmp_path = _new_destination_temp(destination)
        try:
            written, reconstructed_digest = _reconstruct_target(
                repair_spool, target_size, witness_entries, tmp_path)
            if written != target_size or reconstructed_digest != target_digest:
                raise UnrecoverableBatch(
                    number, 'reconstructed plaintext failed length/SHA-256 verification')
            os.replace(tmp_path, destination_str)
            return 'repaired'
        except BaseException:
            _discard_temp(tmp_path)
            raise
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)


# ---------------------------------------------------------------------------
# Reopenable local capture log with replay/conflict/retire semantics
# ---------------------------------------------------------------------------

CAPTURE_READ_SIZE = 16 * 1024
MAX_CAPTURE_CAPACITY = 128 * 1024 * 1024
MAX_RETAINED_BATCHES = 64
CAPTURE_META_NAME = 'meta.json'
CAPTURE_LOCK_NAME = '.lock'
CAPTURE_DATA_DIR = 'data'
CAPTURE_TMP_DIR = 'tmp'
CAPTURE_META_VERSION = 1

_DATA_NAME_RE = re.compile(r'(\d+)\.gz\Z')


class _DiscardSink:
    """Plaintext sink that drops every byte (validation still runs)."""

    def write(self, data):
        return len(data)


def _unlink_quiet(path):
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    except OSError:
        pass


def _fsync_directory(path):
    flags = os.O_RDONLY
    if hasattr(os, 'O_DIRECTORY'):
        flags |= os.O_DIRECTORY
    fd = os.open(path, flags)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _stage_json(directory, prefix, payload):
    """Write ``payload`` (bytes) to a durable temp file in ``directory``.

    Returns the temp path; the caller owns publication or removal.
    """
    fd, stage_path = tempfile.mkstemp(dir=directory, prefix=prefix, suffix='.tmp')
    try:
        with os.fdopen(fd, 'wb') as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        _unlink_quiet(stage_path)
        raise
    return stage_path


def _files_byte_equal(path_a, path_b):
    """Chunked byte comparison so neither member is materialised on the heap."""
    with open(path_a, 'rb') as handle_a, open(path_b, 'rb') as handle_b:
        while True:
            chunk_a = handle_a.read(CAPTURE_READ_SIZE)
            chunk_b = handle_b.read(CAPTURE_READ_SIZE)
            if chunk_a != chunk_b:
                return False
            if not chunk_a:
                return True


class _SnapshotStream:
    """Concatenated original member bytes pinned by open file descriptors.

    Every covered member is opened when the snapshot is created, so a later
    prune (which unlinks the names) or writer restart cannot change the
    delivered bytes or the fixed end position.  Reads are served in bounded
    pieces and never buffer a whole member.
    """

    def __init__(self, paths):
        self._fds = []
        self._total = 0
        for path in paths:
            fd = os.open(path, os.O_RDONLY)
            try:
                self._total += os.fstat(fd).st_size
            except BaseException:
                os.close(fd)
                raise
            self._fds.append(fd)
        self._index = 0
        self._remaining = self._total
        self._closed = False

    def read(self, size=-1):
        if self._closed:
            raise ValueError('read from a closed capture snapshot')
        if size is None or size < 0:
            want = self._remaining
        elif size == 0:
            return b''
        else:
            want = min(int(size), self._remaining)
        if want == 0:
            return b''

        pieces = []
        delivered = 0
        while delivered < want and self._index < len(self._fds):
            chunk = os.read(self._fds[self._index], want - delivered)
            if not chunk:
                self._index += 1
                continue
            pieces.append(chunk)
            delivered += len(chunk)
            self._remaining -= len(chunk)
        if len(pieces) == 1:
            return pieces[0]
        return b''.join(pieces)

    def close(self):
        if self._closed:
            return
        self._closed = True
        for fd in self._fds:
            try:
                os.close(fd)
            except OSError:
                pass
        self._fds = []

    def __del__(self):
        try:
            self.close()
        except Exception:
            pass

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, traceback):
        self.close()
        return False


class CaptureLog:
    """A reopenable, locally persisted log of numbered gzip members.

    The writer (a single process that serialises ``append``/``prune``) commits
    members as immutable ``data/<seq>.gz`` objects and a small atomic
    ``meta.json`` boundary record.  Readers open :meth:`snapshot` streams that
    pin member inodes, so pruning or restarting the writer never mutates an
    already opened snapshot.
    """

    def __init__(self, root, *, capacity):
        if type(capacity) is not int:
            raise ValueError('capacity must be a positive integer of at most 128 MiB')
        if not 1 <= capacity <= MAX_CAPTURE_CAPACITY:
            raise ValueError('capacity must be an integer in [1, 128 MiB]')
        root_path = os.fspath(root)
        self._root = os.path.abspath(root_path)
        os.makedirs(self._root, exist_ok=True)
        if not os.path.isdir(self._root):
            raise NotADirectoryError(f'capture root is not a directory: {self._root}')

        self._capacity = capacity
        self._data_dir = os.path.join(self._root, CAPTURE_DATA_DIR)
        self._tmp_dir = os.path.join(self._root, CAPTURE_TMP_DIR)

        self._meta_path = os.path.join(self._root, CAPTURE_META_NAME)
        self._lock_path = os.path.join(self._root, CAPTURE_LOCK_NAME)
        self._call_lock = threading.Lock()

        # All processes reopening a log must agree on the quota.  A reader
        # constructing the object validates this up front as well.
        try:
            with open(self._meta_path, 'rb') as handle:
                existing = json.loads(handle.read().decode('utf-8'))
        except FileNotFoundError:
            existing = None
        except (OSError, json.JSONDecodeError):
            existing = None
        if isinstance(existing, dict) and existing.get('capacity') is not None \
                and int(existing['capacity']) != self._capacity:
            raise ValueError(
                f'CaptureLog capacity {self._capacity} differs from the persisted '
                f'capacity {existing["capacity"]} of {self._root}')

    @property
    def root(self):
        return self._root

    @property
    def capacity(self):
        return self._capacity

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, traceback):
        return False

    def _ensure_layout(self):
        os.makedirs(self._data_dir, exist_ok=True)
        os.makedirs(self._tmp_dir, exist_ok=True)

    def _member_path(self, seq):
        return os.path.join(self._data_dir, f'{seq:06d}.gz')

    def _fresh_meta(self):
        return {
            'v': CAPTURE_META_VERSION,
            'capacity': self._capacity,
            'high': 0,
            'through': 0,
            'bytes': 0,
        }

    def _read_meta(self):
        # A missing meta.json is the normal empty-log state and is reported at
        # once.  Parse/IO failures are retried briefly: meta is published by an
        # atomic replace, but a few local network/FUSE mounts exhibit weak
        # coherence while a concurrent writer replaces the record.
        last_error = None
        for attempt in range(6):
            try:
                with open(self._meta_path, 'rb') as handle:
                    raw = handle.read()
                meta = json.loads(raw.decode('utf-8'))
                if not isinstance(meta, dict):
                    raise ValueError('capture metadata is corrupt')
                return meta
            except FileNotFoundError:
                return None
            except (OSError, UnicodeDecodeError, json.JSONDecodeError,
                    ValueError) as exc:
                last_error = exc
                time.sleep(0.005 * (attempt + 1))
        raise ValueError(f'capture metadata is unreadable: {last_error}')

    def _write_meta_atomic(self, meta):
        payload = json.dumps(meta, separators=(',', ':')).encode('utf-8')
        stage_path = _stage_json(self._tmp_dir, 'meta-', payload)
        try:
            os.replace(stage_path, self._meta_path)
            _fsync_directory(self._root)
        except BaseException:
            _unlink_quiet(stage_path)
            raise

    @contextmanager
    def _writer_lock(self):
        """Best-effort cross-process writer serialization.

        The documented deployment has exactly one writer process; the lock is
        also released by the kernel when a writer is killed at a checkpoint.
        Some local mounts do not enforce flock, so correctness never depends
        on it alone -- the atomic metadata/rename protocol does.
        """
        fd = os.open(self._lock_path, os.O_RDWR | os.O_CREAT, 0o644)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
            except OSError:
                pass
            yield
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
            os.close(fd)

    def _recover(self):
        """Reconcile the directory with the committed metadata.

        Runs at the start of every mutating call on the (single) writer.
        Removes staging left by a process killed at ``prepared``/anywhere,
        drops data objects already retired by a committed prune whose unlink
        was interrupted, and adopts a data object renamed in the narrow append
        commit window before the metadata replace.  Returns canonical meta.
        """
        self._ensure_layout()
        data_sizes = {}
        for name in os.listdir(self._data_dir):
            match = _DATA_NAME_RE.match(name)
            if not match:
                continue
            seq = int(match.group(1))
            try:
                data_sizes[seq] = os.path.getsize(
                    os.path.join(self._data_dir, name))
            except OSError:
                continue

        # Everything under tmp/ is staging owned by an interrupted operation
        # of a previous writer; the current writer is the sole mutator.
        for name in os.listdir(self._tmp_dir):
            path = os.path.join(self._tmp_dir, name)
            try:
                if os.path.isdir(path) and not os.path.islink(path):
                    shutil.rmtree(path, ignore_errors=True)
                else:
                    os.unlink(path)
            except FileNotFoundError:
                pass

        meta = self._read_meta()
        if meta is None:
            if data_sizes:
                high = max(data_sizes)
                meta = self._fresh_meta()
                meta['high'] = high
            else:
                return self._fresh_meta()

        try:
            high = int(meta.get('high', 0))
            through = int(meta.get('through', 0))
            recorded_capacity = meta.get('capacity')
        except (TypeError, ValueError) as exc:
            raise ValueError('capture metadata is corrupt') from exc

        if recorded_capacity is not None and int(recorded_capacity) != self._capacity:
            raise ValueError(
                f'CaptureLog capacity {self._capacity} differs from the persisted '
                f'capacity {recorded_capacity} of {self._root}')

        if not 0 <= through <= high:
            raise ValueError('capture metadata has an invalid prune boundary')

        # Retired objects may linger if a prune committed its boundary but was
        # killed before unlinking; remove them now.
        for seq in list(data_sizes):
            if seq <= through:
                _unlink_quiet(self._member_path(seq))
                del data_sizes[seq]

        # Adoption window for append: data/<high+1>.gz was renamed and fsynced
        # but meta.json had not yet been replaced when the process died.
        while high + 1 in data_sizes:
            high += 1

        retained_bytes = sum(size for seq, size in data_sizes.items()
                            if through < seq <= high)

        canonical = self._fresh_meta()
        canonical['high'] = high
        canonical['through'] = through
        canonical['bytes'] = retained_bytes

        if (meta.get('high') != high or meta.get('through') != through
                or meta.get('bytes') != retained_bytes
                or meta.get('v') != CAPTURE_META_VERSION
                or meta.get('capacity') != self._capacity):
            self._write_meta_atomic(canonical)
        return canonical

    def _spool_member(self, stream, seq):
        """Validate one member from ``stream`` and spool its exact bytes.

        Returns the closed, fsynced staging path.  The caller's stream is
        never closed.  Every structural, checksum or limit defect raises
        ``InvalidMember`` and the staging file is removed.
        """
        fd, part_path = tempfile.mkstemp(
            dir=self._tmp_dir, prefix='member-', suffix='.part')
        spool = os.fdopen(fd, 'wb')
        try:
            _member_size, _plain_size, _plain_digest = _validate_single_member(
                stream, seq, MAX_BATCH_COMPRESSED, MAX_BATCH_PLAIN,
                _DiscardSink(), spool)
            spool.flush()
            os.fsync(spool.fileno())
        except BaseException:
            spool.close()
            _unlink_quiet(part_path)
            raise
        else:
            spool.close()
        return part_path

    def _append_retained(self, meta, seq, stream):
        """Compare a legal incoming member with an already retained seq."""
        part_path = self._spool_member(stream, seq)
        try:
            stored_path = self._member_path(seq)
            if not os.path.exists(stored_path):
                # The metadata claims the batch is retained but its object is
                # gone; recovery only removes seq <= through, so this is
                # external damage.  Surface the missing object rather than
                # silently changing the log.
                raise FileNotFoundError(stored_path)
            if _files_byte_equal(part_path, stored_path):
                return 'replayed'
            return 'conflict'
        finally:
            _unlink_quiet(part_path)

    def _append_new(self, meta, seq, stream, checkpoint):
        part_path = self._spool_member(stream, seq)
        meta_stage_path = None
        try:
            member_bytes = os.path.getsize(part_path)
            retained_count = meta['high'] - meta['through']
            if (retained_count >= MAX_RETAINED_BATCHES
                    or meta['bytes'] + member_bytes > self._capacity):
                return 'full'

            new_meta = {
                'v': CAPTURE_META_VERSION,
                'capacity': self._capacity,
                'high': seq,
                'through': meta['through'],
                'bytes': meta['bytes'] + member_bytes,
            }
            meta_payload = json.dumps(
                new_meta, separators=(',', ':')).encode('utf-8')
            meta_stage_path = _stage_json(self._tmp_dir, 'meta-', meta_payload)

            # Data is durable and the commit record is staged, but the
            # published meta.json still describes the pre-append state.
            if checkpoint is not None:
                checkpoint('prepared')

            final_path = self._member_path(seq)
            os.rename(part_path, final_path)
            _fsync_directory(self._data_dir)
            part_path = None  # type: ignore[assignment]

            os.replace(meta_stage_path, self._meta_path)
            _fsync_directory(self._root)
            meta_stage_path = None

            # The commit is persistent and visible; pause before returning.
            if checkpoint is not None:
                checkpoint('committed')
            return 'appended'
        finally:
            if part_path is not None:
                _unlink_quiet(part_path)
            if meta_stage_path is not None:
                _unlink_quiet(meta_stage_path)

    def append(self, seq, stream, *, checkpoint=None):
        """Append ``seq``'s exactly-one-gzip-member stream to the log.

        Returns one of ``'appended'``, ``'replayed'``, ``'conflict'``,
        ``'retired'`` or ``'full'``.  Retired and gap sequences are classified
        before the stream is read.  The caller keeps ownership of ``stream``
        and closes it.
        """
        if type(seq) is not int or seq < 1:
            raise ValueError('seq must be a positive integer')
        if checkpoint is not None and not callable(checkpoint):
            raise TypeError('checkpoint must be callable or None')

        with self._call_lock:
            with self._writer_lock():
                meta = self._recover()
                high = meta['high']
                through = meta['through']

                if seq > high:
                    if seq != high + 1:
                        raise ValueError(
                            f'sequence gap: next expected seq is {high + 1}, '
                            f'got {seq}')
                    return self._append_new(meta, seq, stream, checkpoint)

                if seq <= through:
                    return 'retired'

                return self._append_retained(meta, seq, stream)

    def prune(self, through, *, checkpoint=None):
        """Retire every batch with seq <= ``through`` (inclusive).

        ``through`` must be a nonnegative integer not above the highest
        committed seq.  Repeating the same or an earlier boundary is a
        no-op.  Retired compressed bytes release append quota immediately.
        """
        if type(through) is not int or through < 0:
            raise ValueError('through must be a nonnegative integer')
        if checkpoint is not None and not callable(checkpoint):
            raise TypeError('checkpoint must be callable or None')

        with self._call_lock:
            with self._writer_lock():
                meta = self._recover()
                high = meta['high']
                old_through = meta['through']

                if through > high:
                    raise ValueError(
                        f'prune boundary {through} exceeds highest committed '
                        f'seq {high}')

                new_through = max(old_through, through)
                if new_through == old_through:
                    return None

                # Recompute the retained byte total from the objects that
                # remain after advancing the boundary.
                retained_bytes = 0
                for seq in range(new_through + 1, high + 1):
                    try:
                        retained_bytes += os.path.getsize(self._member_path(seq))
                    except FileNotFoundError:
                        # Recovery reconciles committed ranges; a missing
                        # retained object is external damage and surfaces via
                        # the snapshot/open path.  Keep the accounting honest
                        # by ignoring the absent size.
                        pass

                new_meta = {
                    'v': CAPTURE_META_VERSION,
                    'capacity': self._capacity,
                    'high': high,
                    'through': new_through,
                    'bytes': retained_bytes,
                }
                meta_payload = json.dumps(
                    new_meta, separators=(',', ':')).encode('utf-8')
                meta_stage_path = _stage_json(
                    self._tmp_dir, 'meta-prune-', meta_payload)
                try:
                    # The new boundary is staged but meta.json still publishes
                    # the old one; all data objects are still present.
                    if checkpoint is not None:
                        checkpoint('prepared')

                    os.replace(meta_stage_path, self._meta_path)
                    _fsync_directory(self._root)
                    meta_stage_path = None

                    for seq in range(1, new_through + 1):
                        _unlink_quiet(self._member_path(seq))
                    _fsync_directory(self._data_dir)

                    if checkpoint is not None:
                        checkpoint('committed')
                    return None
                finally:
                    if meta_stage_path is not None:
                        _unlink_quiet(meta_stage_path)

    def snapshot(self, first):
        """Return a read-only short-read stream covering ``first``..high.

        The returned object is both a binary stream (``read(n)``) and a
        context manager.  It pins the member bytes it covers at creation;
        later appends, prunes and writer restarts leave its bytes and EOF
        fixed.  ``first`` at ``high + 1`` yields an empty stream; a pruned
        ``first`` raises ``KeyError``; out-of-range values raise
        ``ValueError``.
        """
        if type(first) is not int or first < 1:
            raise ValueError('first must be a positive integer')

        meta = self._read_meta()
        if meta is None:
            meta = self._fresh_meta()
        high = int(meta.get('high', 0))
        through = int(meta.get('through', 0))

        if first > high + 1:
            raise ValueError(
                f'snapshot first {first} is beyond highest committed seq {high}')
        if first <= through:
            raise KeyError(first)

        paths = [self._member_path(seq) for seq in range(first, high + 1)]
        if paths:
            self._ensure_layout()
        return _SnapshotStream(paths)


# ---------------------------------------------------------------------------
# Live interleaved batch intake and non-blocking pipe delivery
# ---------------------------------------------------------------------------

LIVE_CHUNK_SIZE = 16 * 1024
LIVE_MAX_DATA_FRAME = 64 * 1024
LIVE_MIN_OFFER = 18
LIVE_MAX_OFFER = 24 * 1024 * 1024
LIVE_MAX_COMPRESSED = 16 * 1024 * 1024
LIVE_MAX_PLAIN = 24 * 1024 * 1024
LIVE_MAX_CAPACITY = 32 * 1024 * 1024
LIVE_MAX_ACTIVE_BATCHES = 16
LIVE_MAX_STATIONS = 8
LIVE_MAX_PIPES_PER_STATION = 2
LIVE_QUEUE_DEPTH = 8
LIVE_MESSAGE_HEADER = struct.Struct('>III')
LIVE_SPOOL_PREFIX = '.live-spool-'


class LiveIntakeError(ValueError):
    """A malformed frame, route table or parameter violates the intake contract."""


class _LiveBatch:
    """One batch's admission accounting, streaming validation and spool."""

    __slots__ = ('station', 'batch', 'offer', 'state', 'decoder', 'hasher',
                 'plain_len', 'compressed_len', 'spool_fd', 'spool_path',
                 'held', 'done', 'outstanding')

    def __init__(self, station, batch, offer):
        self.station = station
        self.batch = batch
        self.offer = offer
        # 'receive' -> 'verified' -> 'delivering' -> 'released', or
        # 'draining' for an invalid batch whose remaining frames are ignored.
        self.state = 'receive'
        self.decoder = zlib.decompressobj(wbits=31)
        self.hasher = hashlib.sha256()
        self.plain_len = 0
        self.compressed_len = 0
        self.spool_fd = None
        self.spool_path = None
        # Bytes the throttled decoder has not consumed yet.
        self.held = b''
        # True once the single gzip member has fully validated.
        self.done = False
        # Number of target pipes that still owe this batch's full message.
        self.outstanding = 0

    def close_spool(self):
        if self.spool_fd is not None:
            try:
                os.close(self.spool_fd)
            except OSError:
                pass
            self.spool_fd = None

    def remove_spool(self):
        self.close_spool()
        if self.spool_path is not None:
            _unlink_quiet(self.spool_path)
            self.spool_path = None


class _PipeState:
    """Write cursor for one non-blocking destination pipe.

    One state per physical descriptor means stations sharing a pipe serialise
    automatically: ``pending`` is a strict FIFO of batches whose messages this
    pipe still owes; a message is never started until the previous one finished
    or the read end closed.
    """

    __slots__ = ('fd', 'pending', 'entry', 'header', 'header_sent',
                 'position', 'closed', 'armed')

    def __init__(self, fd):
        self.fd = fd
        # deque of _LiveBatch entries awaiting/under delivery on this pipe.
        self.pending = collections.deque()
        self.entry = None          # batch whose message is currently writing
        self.header = b''
        self.header_sent = 0
        self.position = 0
        self.closed = False
        self.armed = False


class _LiveIntake:
    """State machine driving validation, quota and all pipe deliveries."""

    def __init__(self, routes, notify, scratch_dir, capacity):
        self._route_fds = {
            station: tuple(dict.fromkeys(fds)) for station, fds in routes.items()
        }
        self._notify = notify
        self._scratch_dir = scratch_dir
        self._capacity = capacity

        self._active = {}          # (station, batch) -> _LiveBatch
        self._granted_bytes = 0
        self._pipes = {fd: _PipeState(fd) for fds in self._route_fds.values()
                       for fd in fds}
        self._selector = selectors.DefaultSelector()
        self._spool_seq = 0

    # -- quota / admission -------------------------------------------------

    def admit_offer(self, station, batch, offer):
        if station not in self._route_fds:
            raise LiveIntakeError(
                f'frame for station {station} has no route entry')
        key = (station, batch)
        if key in self._active:
            # A station must wait for its own end before a new offer; a
            # duplicate offer for an admitted batch is a protocol violation.
            raise LiveIntakeError(
                f'duplicate offer for station {station} batch {batch}')
        live_batches = sum(1 for entry in self._active.values()
                           if entry.state != 'draining')
        if live_batches >= LIVE_MAX_ACTIVE_BATCHES \
                or self._granted_bytes + offer > self._capacity:
            self._notify(station, batch, 'full')
            return
        entry = _LiveBatch(station, batch, offer)
        self._active[key] = entry
        self._granted_bytes += offer
        self._notify(station, batch, 'granted')

    # -- validation --------------------------------------------------------

    def _open_spool(self, entry):
        self._spool_seq += 1
        fd, path = tempfile.mkstemp(
            dir=self._scratch_dir,
            prefix=f'{LIVE_SPOOL_PREFIX}{entry.station}-{entry.batch}-',
            suffix=f'.{self._spool_seq}.tmp')
        entry.spool_fd = fd
        entry.spool_path = path
        # Unlink immediately: the open inode still backs the spool, and no
        # scratch name can survive an abrupt failure.  It counts toward disk
        # usage while open and is reclaimed the moment the fd closes.
        _unlink_quiet(path)

    def _fail(self, entry):
        """Mark a batch invalid, notify and return its admission immediately."""
        entry.remove_spool()
        self._granted_bytes -= entry.offer
        self._active.pop((entry.station, entry.batch), None)
        self._notify(entry.station, entry.batch, 'invalid')
        # Keep a lightweight tombstone only while frames of this batch may
        # still arrive; it carries no quota and no batch-count slot.
        tomb = _LiveBatch(entry.station, entry.batch, 0)
        tomb.state = 'draining'
        self._active[(entry.station, entry.batch)] = tomb

    def _feed(self, entry, chunk):
        """Stream one data frame through the decoder into the plaintext spool.

        Returns False when the batch has become invalid (caller already
        notified); True while the batch remains receivable.  Output is
        throttled to small pieces, so a 24 MiB plaintext never lands on the
        Python heap.
        """
        try:
            if entry.spool_fd is None:
                self._open_spool(entry)
            entry.compressed_len += len(chunk)
            if entry.compressed_len > entry.offer \
                    or entry.compressed_len > LIVE_MAX_COMPRESSED:
                return False
            entry.held = bytes(chunk)
            while entry.held:
                if entry.done:
                    # The member already ended: any further byte is trailing.
                    return False
                room = entry.offer - entry.plain_len
                try:
                    if room <= 0:
                        piece = entry.decoder.decompress(entry.held, 1)
                        if piece:
                            return False
                    else:
                        piece = entry.decoder.decompress(
                            entry.held, min(room, LIVE_CHUNK_SIZE))
                except zlib.error:
                    return False
                entry.held = entry.decoder.unconsumed_tail
                if piece:
                    # A regular-file spool write cannot short-write, but loop
                    # defensively so the whole piece is always persisted.
                    view = memoryview(piece)
                    while view:
                        written = os.write(entry.spool_fd, view)
                        if written <= 0:
                            return False
                        view = view[written:]
                    entry.hasher.update(piece)
                    entry.plain_len += len(piece)
                    if entry.plain_len > entry.offer \
                            or entry.plain_len > LIVE_MAX_PLAIN:
                        return False
                if entry.decoder.eof:
                    if entry.held:
                        # Output throttling parked part of the member; keep
                        # feeding it until the whole frame is consumed.
                        continue
                    if not self.decoder_is_complete(entry):
                        return False
                    if entry.decoder.unused_data:
                        # Bytes of this frame past the member's end.
                        return False
                    entry.done = True
                    entry.held = b''
            return True
        except OSError:
            return False

    @staticmethod
    def decoder_is_complete(entry):
        if not entry.decoder.eof:
            return False
        try:
            entry.decoder.flush()  # verifies the gzip CRC32/ISIZE trailer
        except zlib.error:
            return False
        return True

    def handle_data(self, station, batch, value):
        entry = self._active.get((station, batch))
        if entry is None:
            # Data for a batch that was never granted: contract violation.
            raise LiveIntakeError(
                f'data frame without a grant for station {station} batch {batch}')
        if entry.state == 'draining':
            return  # ignore the remainder of an already invalid batch
        if not self._feed(entry, value):
            self._fail(entry)

    def handle_end(self, station, batch):
        entry = self._active.get((station, batch))
        if entry is None:
            raise LiveIntakeError(
                f'end frame without a grant for station {station} batch {batch}')
        if entry.state == 'draining':
            self._active.pop((station, batch), None)
            return
        valid = entry.done and not entry.held
        if not valid:
            # Missing/bad trailer, an unfinished member or a limit breach.
            self._fail(entry)
            self._active.pop((station, batch), None)
            return
        entry.state = 'verified'
        # Keep the spool fd open: delivery preads through it.  The name was
        # unlinked at creation, so release is just closing this fd later.
        self._notify(station, batch, 'verified')
        self._enqueue_delivery(entry)

    # -- delivery ----------------------------------------------------------

    def _enqueue_delivery(self, entry):
        entry.state = 'delivering'
        entry.outstanding = 0
        for fd in self._route_fds[entry.station]:
            pipe = self._pipes[fd]
            if pipe.closed:
                # A pipe whose read end already closed never gets the message.
                continue
            entry.outstanding += 1
            pipe.pending.append(entry)
            if pipe.entry is None:
                self._activate_head(pipe)
        if entry.outstanding == 0:
            # Every target pipe was already closed.
            self._release_if_done(entry)

    def _activate_head(self, pipe):
        """Start writing the FIFO head's message and arm the selector."""
        if pipe.closed or pipe.entry is not None or not pipe.pending:
            return
        entry = pipe.pending[0]
        pipe.entry = entry
        pipe.header = LIVE_MESSAGE_HEADER.pack(
            entry.station, entry.batch, entry.plain_len)
        pipe.header_sent = 0
        pipe.position = 0
        if not pipe.armed:
            self._selector.register(pipe.fd, selectors.EVENT_WRITE)
            pipe.armed = True

    def pump(self, pipe):
        """Make as much non-blocking write progress as possible on one pipe."""
        if pipe.closed or pipe.entry is None:
            return
        entry = pipe.entry
        try:
            if pipe.header_sent < len(pipe.header):
                sent = os.write(
                    pipe.fd,
                    memoryview(pipe.header)[pipe.header_sent:])
                if sent == 0:
                    return
                pipe.header_sent += sent
                if pipe.header_sent < len(pipe.header):
                    return
            while True:
                chunk = os.pread(
                    entry.spool_fd, LIVE_CHUNK_SIZE, pipe.position)
                if not chunk:
                    break
                sent = os.write(pipe.fd, chunk)
                if sent == 0:
                    return
                pipe.position += sent
                if sent < len(chunk):
                    return  # EAGAIN/short write: resume from this position
        except BlockingIOError:
            return  # pipe temporarily full; registration stays active
        except OSError:
            # EPIPE/EBADF: the read end was closed.  This pipe stops, but no
            # other pipe and no uplink processing are affected.
            self._close_pipe(pipe)
            return
        if pipe.position >= entry.plain_len:
            self._message_accepted(pipe, entry)

    def _message_accepted(self, pipe, entry):
        """One full message landed: pop it, start the next, maybe release."""
        if pipe.pending and pipe.pending[0] is entry:
            pipe.pending.popleft()
        pipe.entry = None
        entry.outstanding -= 1
        self._release_if_done(entry)
        if pipe.pending:
            self._activate_head(pipe)
        elif not pipe.closed:
            self._disarm(pipe)

    def _close_pipe(self, pipe):
        """Read end gone: drop every queued message on just this pipe."""
        was_armed = pipe.armed
        pipe.closed = True
        pipe.entry = None
        abandoned = list(pipe.pending)
        pipe.pending.clear()
        if was_armed:
            self._disarm(pipe)
        for entry in abandoned:
            entry.outstanding -= 1
            self._release_if_done(entry)

    def _disarm(self, pipe):
        if pipe.armed:
            try:
                self._selector.unregister(pipe.fd)
            except (KeyError, ValueError):
                pass
            pipe.armed = False

    def _release_if_done(self, entry):
        if entry.state != 'delivering' or entry.outstanding > 0:
            return
        entry.state = 'released'
        entry.remove_spool()
        self._granted_bytes -= entry.offer
        self._active.pop((entry.station, entry.batch), None)
        self._notify(entry.station, entry.batch, 'released')

    # -- uplink lifecycle --------------------------------------------------

    def finish_uplink(self):
        """Frames stopped: incomplete batches fail; verified ones keep flowing."""
        for entry in list(self._active.values()):
            if entry.state == 'draining':
                self._active.pop((entry.station, entry.batch), None)
            elif entry.state == 'receive':
                self._fail(entry)
                self._active.pop((entry.station, entry.batch), None)

    def all_drained(self):
        return not any(
            entry.state in ('receive', 'verified', 'delivering')
            for entry in self._active.values())

    def close(self):
        for entry in list(self._active.values()):
            entry.remove_spool()
        for pipe in self._pipes.values():
            self._disarm(pipe)
        self._selector.close()


def _wake(wake_wr):
    """Signal the main loop; the pipe is level-triggered so a full pipe that
    raises BlockingIOError only means a wake is already pending."""
    try:
        os.write(wake_wr, b'\x00')
    except BlockingIOError:
        pass


def _pump_frames(frames, inbox, wake_wr):
    """Thread shim: blocking frame iterator -> bounded queue + wake pipe."""
    try:
        for frame in frames:
            inbox.put(frame)
            _wake(wake_wr)
    except BaseException as exc:  # surfaced by the main loop after draining
        inbox.put(('__error__', exc))
        _wake(wake_wr)
    finally:
        inbox.put(('__eof__', None))
        _wake(wake_wr)


def _require_u32(name, value):
    if type(value) is not int or not 0 < value <= 0xFFFFFFFF:
        raise LiveIntakeError(f'{name} must be a positive uint32, got {value!r}')


def receive_live(frames, routes, notify, scratch_dir, *, capacity):
    """Receive interleaved live gzip batches and deliver plaintext to pipes.

    ``frames`` is a blocking, non-rewindable iterator of
    ``(kind, station, batch, value)`` tuples with kinds ``'offer'``,
    ``'data'`` and ``'end'``.  Each accepted batch must contain exactly one
    complete standard gzip member whose compressed and plaintext lengths stay
    within both the member limits and the batch's own offer.

    Admission honours ``capacity`` (total granted, unreleased offers) and a
    ceiling of 16 active batches: a refusable request gets ``'full'`` with no
    quota change, an accepted one gets ``'granted'``.  Defective batches get
    ``'invalid'`` and an immediate quota refund while other stations continue.
    A whole validated batch is announced with ``'verified'`` before any pipe
    sees its bytes; every target pipe then receives one
    ``station|batch|plain_len`` big-endian header followed by the plaintext.
    Slow or closed pipes never block the uplink or other pipes, and writes
    resume exactly where they paused.  ``'released'`` (with quota refund)
    follows once every target pipe accepted the full message or closed.

    All spooling uses files inside ``scratch_dir`` (unlinked while open); the
    function cleans every spool before returning.
    """
    if not callable(notify):
        raise LiveIntakeError('notify must be callable')
    if type(capacity) is not int or not 1 <= capacity <= LIVE_MAX_CAPACITY:
        raise LiveIntakeError(
            f'capacity must be an integer in [1, {LIVE_MAX_CAPACITY}]')
    if not isinstance(routes, dict) or not 1 <= len(routes) <= LIVE_MAX_STATIONS:
        raise LiveIntakeError(
            f'routes must map 1..{LIVE_MAX_STATIONS} stations to pipe lists')

    normalized = {}
    seen_fds = set()
    for station, fds in routes.items():
        _require_u32('route station', station)
        if not isinstance(fds, (tuple, list)) \
                or not 1 <= len(fds) <= LIVE_MAX_PIPES_PER_STATION:
            raise LiveIntakeError(
                f'station {station} needs 1..{LIVE_MAX_PIPES_PER_STATION} pipes')
        clean = []
        for fd in fds:
            if type(fd) is not int or fd < 0:
                raise LiveIntakeError('route entries must be integer fds')
            if fd not in clean:
                clean.append(fd)
        if len(clean) != len(fds):
            raise LiveIntakeError(f'station {station} has duplicate pipe fds')
        normalized[station] = clean
        for fd in clean:
            if fd not in seen_fds:
                flags = fcntl.fcntl(fd, fcntl.F_GETFL)
                if not (flags & os.O_NONBLOCK):
                    raise LiveIntakeError(
                        f'pipe fd {fd} must be non-blocking (O_NONBLOCK)')
                seen_fds.add(fd)

    scratch = os.fsdecode(os.fspath(scratch_dir))
    os.makedirs(scratch, exist_ok=True)

    wake_rd, wake_wr = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
    inbox = queue.Queue(maxsize=LIVE_QUEUE_DEPTH)
    intake = _LiveIntake(normalized, notify, scratch, capacity)
    pump_error = None
    uplink_done = False

    worker = threading.Thread(
        target=_pump_frames, args=(frames, inbox, wake_wr),
        name='gzip-live-frames', daemon=True)
    worker.start()
    try:
        intake._selector.register(wake_rd, selectors.EVENT_READ)
        while True:
            # 1) Drain every frame the worker has already queued.
            while True:
                try:
                    frame = inbox.get_nowait()
                except queue.Empty:
                    break
                kind = frame[0]
                if kind == '__eof__':
                    uplink_done = True
                    break
                if kind == '__error__':
                    pump_error = frame[1]
                    uplink_done = True
                    break
                try:
                    _dispatch_frame(intake, frame)
                except BaseException:
                    uplink_done = True
                    pump_error = None
                    raise
            if uplink_done:
                intake.finish_uplink()

            # 2) Push every currently writable pipe as far as it accepts.
            for pipe in intake._pipes.values():
                if pipe.armed and not pipe.closed:
                    intake.pump(pipe)

            # 3) Drain the level-triggered wake pipe, then stop when finished.
            if uplink_done and intake.all_drained():
                while True:
                    try:
                        if not os.read(wake_rd, 4096):
                            break
                    except BlockingIOError:
                        break
                break
            for _key, _mask in intake._selector.select():
                if _key.fd == wake_rd:
                    while True:
                        try:
                            if not os.read(wake_rd, 4096):
                                break
                        except BlockingIOError:
                            break
                else:
                    intake.pump(intake._pipes[_key.fd])
    finally:
        try:
            intake.close()
        finally:
            os.close(wake_rd)
            os.close(wake_wr)
            worker.join(timeout=5)
        # Defensive: no scratch file of this call may remain named on disk.
        for name in os.listdir(scratch):
            if name.startswith(LIVE_SPOOL_PREFIX):
                _unlink_quiet(os.path.join(scratch, name))
    if pump_error is not None:
        raise pump_error


def _dispatch_frame(intake, frame):
    if not isinstance(frame, tuple) or len(frame) != 4:
        raise LiveIntakeError('each frame must be a 4-tuple')
    kind, station, batch, value = frame
    _require_u32('station', station)
    _require_u32('batch', batch)
    if kind == 'offer':
        if type(value) is not int \
                or not LIVE_MIN_OFFER <= value <= LIVE_MAX_OFFER:
            raise LiveIntakeError(
                f'offer must be an int in [{LIVE_MIN_OFFER}, {LIVE_MAX_OFFER}]')
        intake.admit_offer(station, batch, value)
    elif kind == 'data':
        if not isinstance(value, (bytes, bytearray)) \
                or not 1 <= len(value) <= LIVE_MAX_DATA_FRAME:
            raise LiveIntakeError(
                f'data payload must be 1..{LIVE_MAX_DATA_FRAME} bytes')
        intake.handle_data(station, batch, value)
    elif kind == 'end':
        if value is not None:
            raise LiveIntakeError('end frame value must be None')
        intake.handle_end(station, batch)
    else:
        raise LiveIntakeError(f'unknown frame kind {kind!r}')


# ---------------------------------------------------------------------------
# Offline revisions: small binary patches between validated gzip versions
# ---------------------------------------------------------------------------

REVISION_RECORD_SIZE = 64 * 1024
REVISION_MAX_RECORDS = 256
REVISION_MAX_PLAIN = REVISION_RECORD_SIZE * REVISION_MAX_RECORDS  # 16 MiB
REVISION_MAX_COMPRESSED = 17 * 1024 * 1024
REVISION_PATCH_BUDGET = 128 * 1024
REVISION_MAGIC = b'GZR1'
_REVISION_CHUNK = 16 * 1024
_REVISION_WORK_PREFIX = '.gzip-revision-work-'
_REVISION_TMP_PREFIX = '.gzip-revision-out-'


class RevisionTooLarge(Exception):
    """A legal revision cannot be represented inside the 128 KiB patch budget."""


class WrongRevisionBase(Exception):
    """The offered old member does not match the receipt's old plaintext."""


class InvalidRevision(Exception):
    """A patch is over budget, malformed, truncated, appended, or cannot
    reconstruct the plaintext length/digest promised by the receipt."""


def _validate_revision_member(stream, plain_sink):
    """Validate exactly one bounded gzip member, streaming plaintext to a sink.

    Like ``_validate_single_member`` but with the revision-specific 17 MiB
    compressed / 16 MiB plaintext caps, and with trailing-byte detection that
    only probes one byte instead of draining the (possibly blocking) stream:
    any byte after the complete member already proves the input violates the
    single-member rule, so it never accumulates on the heap.

    Returns ``(plain_size, plain_sha256)``.  Every structural, checksum,
    limit or trailing failure raises ``InvalidMember``.
    """
    decoder = zlib.decompressobj(wbits=31)
    hasher = hashlib.sha256()
    plain_len = 0
    fed = 0
    held = b''

    while True:
        if not held:
            chunk = stream.read(_REVISION_CHUNK)
            if not chunk:
                break  # source reached EOF before a complete member
            held = bytes(chunk)

        room = REVISION_MAX_PLAIN - plain_len
        try:
            if room <= 0:
                piece = decoder.decompress(held, 1)
                if piece:
                    raise InvalidMember(0, fed, 'plaintext size limit exceeded')
            else:
                piece = decoder.decompress(held, min(room, _REVISION_CHUNK))
        except zlib.error as exc:
            raise InvalidMember(
                0, 0, 'invalid gzip data or trailer') from exc

        leftover = decoder.unconsumed_tail
        eaten = len(held) - len(leftover)
        fed += eaten
        held = leftover

        if piece:
            plain_sink.write(piece)
            hasher.update(piece)
            plain_len += len(piece)
        if plain_len > REVISION_MAX_PLAIN:
            raise InvalidMember(0, fed, 'plaintext size limit exceeded')

        if decoder.eof:
            try:
                decoder.flush()  # verifies the gzip CRC32/ISIZE trailer
            except zlib.error as exc:
                raise InvalidMember(
                    0, fed, 'invalid gzip data or trailer') from exc

            unused = bytes(decoder.unused_data)
            if held:
                # Defensive: input the decoder never consumed past eof is by
                # definition trailing data after the single member.
                raise InvalidMember(0, fed, 'trailing bytes after gzip member')
            if fed > REVISION_MAX_COMPRESSED or \
                    fed - len(unused) > REVISION_MAX_COMPRESSED:
                raise InvalidMember(0, fed, 'compressed size limit exceeded')
            if unused:
                raise InvalidMember(
                    0, fed, 'trailing bytes after gzip member')
            # One bounded probe only; any byte past the member is a violation.
            if stream.read(1):
                raise InvalidMember(0, fed, 'trailing bytes after gzip member')
            return plain_len, hasher.hexdigest()

        if fed > REVISION_MAX_COMPRESSED:
            raise InvalidMember(0, fed, 'compressed size limit exceeded')

    raise InvalidMember(0, 0, 'truncated gzip stream or missing trailer')


def _index_records(path):
    """Stream a validated version plaintext and build its record index.

    Returns ``(ordered_numbers, index)`` where ``index`` maps record number to
    file offset.  Raises ``ValueError`` for any plaintext that is not a whole
    number of 64 KiB records, holds a non-positive number, or repeats one.
    Only one record and a small dict are on the heap.
    """
    index = {}
    ordered = []
    with open(path, 'rb') as handle:
        offset = 0
        while True:
            record = handle.read(REVISION_RECORD_SIZE)
            if not record:
                break
            if len(record) != REVISION_RECORD_SIZE:
                raise ValueError('version plaintext is not a whole number of 64 KiB records')
            number = struct.unpack('>I', record[:4])[0]
            if number == 0:
                raise ValueError('record number must be a positive integer')
            if number in index:
                raise ValueError(f'duplicate record number {number} within version')
            index[number] = offset
            ordered.append(number)
            offset += REVISION_RECORD_SIZE
    if not 1 <= len(ordered) <= REVISION_MAX_RECORDS:
        raise ValueError('each version must contain 1 to 256 records')
    return ordered, index


def make_revision(old, new):
    """Build a small binary patch between two validated gzip versions.

    ``old`` and ``new`` are blocking binary streams, each carrying exactly one
    standard gzip member (at most 17 MiB compressed, 16 MiB plaintext),
    readable once from start to finish; the caller closes them.  The plaintext
    of each version is 1..256 records of exactly 64 KiB, each beginning with a
    unique positive big-endian record number.

    Returns ``(patch, receipt)`` with ``receipt`` a trusted JSON object holding
    ``old_sha256``, ``new_sha256`` and ``new_size`` (plaintext byte size).
    Deletions, reorderings and at most one added or rewritten record always
    fit the 128 KiB patch budget; any other legal change that does not fit
    raises :class:`RevisionTooLarge`.
    """
    work_dir = tempfile.mkdtemp(prefix=_REVISION_WORK_PREFIX)
    try:
        old_fd, old_path = tempfile.mkstemp(
            dir=work_dir, prefix='old-', suffix='.plain')
        os.close(old_fd)
        new_fd, new_path = tempfile.mkstemp(
            dir=work_dir, prefix='new-', suffix='.plain')
        os.close(new_fd)

        with open(old_path, 'wb') as sink:
            _old_size, old_digest = _validate_revision_member(old, sink)
        with open(new_path, 'wb') as sink:
            new_size, new_digest = _validate_revision_member(new, sink)

        _old_order, old_index = _index_records(old_path)
        new_order, new_index = _index_records(new_path)

        payload_number = None
        with open(old_path, 'rb') as old_handle, \
                open(new_path, 'rb') as new_handle:
            for number in new_order:
                old_offset = old_index.get(number)
                if old_offset is None:
                    changed = True
                else:
                    old_handle.seek(old_offset)
                    old_record = old_handle.read(REVISION_RECORD_SIZE)
                    new_handle.seek(new_index[number])
                    changed = new_handle.read(REVISION_RECORD_SIZE) != old_record
                if not changed:
                    continue
                if payload_number is not None:
                    raise RevisionTooLarge(
                        'patch budget covers at most one added or rewritten record')
                payload_number = number

        header = bytearray(REVISION_MAGIC)
        header += struct.pack('>H', len(new_order))
        header += struct.pack(f'>{len(new_order)}I', *new_order)
        if payload_number is None:
            patch = bytes(header)
        else:
            with open(new_path, 'rb') as new_handle:
                new_handle.seek(new_index[payload_number])
                payload = new_handle.read(REVISION_RECORD_SIZE)
            header += struct.pack('>I', payload_number)
            patch = bytes(header) + payload

        if len(patch) > REVISION_PATCH_BUDGET:
            raise RevisionTooLarge(
                f'revision patch of {len(patch)} bytes exceeds the '
                f'{REVISION_PATCH_BUDGET} byte budget')

        receipt = {
            'old_sha256': old_digest,
            'new_sha256': new_digest,
            'new_size': new_size,
        }
        return patch, receipt
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)


def _parse_revision_patch(patch):
    """Strictly parse a GZR1 patch while it is fully in hand (max 128 KiB).

    Returns ``(new_order, payload_number, payload)``.  Every over-budget,
    malformed, truncated or appended patch raises :class:`InvalidRevision`.
    """
    if not isinstance(patch, (bytes, bytearray, memoryview)):
        raise InvalidRevision('patch must be a binary object')
    patch = bytes(patch)
    if len(patch) > REVISION_PATCH_BUDGET:
        raise InvalidRevision(
            f'patch exceeds the {REVISION_PATCH_BUDGET} byte budget')
    if len(patch) < 6 or patch[:4] != REVISION_MAGIC:
        raise InvalidRevision('patch has a bad or missing magic header')

    count = struct.unpack('>H', patch[4:6])[0]
    if not 1 <= count <= REVISION_MAX_RECORDS:
        raise InvalidRevision('patch record count out of range')

    order_end = 6 + 4 * count
    if len(patch) < order_end:
        raise InvalidRevision('patch is truncated before its record order')
    new_order = list(struct.unpack(f'>{count}I', patch[6:order_end]))
    if any(number == 0 for number in new_order):
        raise InvalidRevision('patch contains a zero record number')
    if len(set(new_order)) != count:
        raise InvalidRevision('patch record order contains duplicates')

    remainder = len(patch) - order_end
    if remainder == 0:
        payload_number, payload = None, b''
    elif remainder == 4 + REVISION_RECORD_SIZE:
        payload_number = struct.unpack('>I', patch[order_end:order_end + 4])[0]
        if payload_number == 0 or payload_number not in new_order:
            raise InvalidRevision('payload record number is not in the new order')
        payload = patch[order_end + 4:]
    else:
        raise InvalidRevision('patch has a truncated or appended payload section')

    return new_order, payload_number, payload


class _SelectiveRecordSpool:
    """Plaintext sink that keeps only the records a revision still needs.

    Bytes arrive in arbitrary streaming pieces.  Each record's number is read
    from its first four bytes as soon as they arrive, so an unneeded record is
    discarded in place and a needed one is written straight to its own spool
    file; at most one 64 KiB record ever sits in the buffer.  Record-level
    structural defects are recorded (not raised mid-decompression) so the
    caller can compare the digest first and prefer :class:`WrongRevisionBase`.
    """

    __slots__ = ('work_dir', 'needed', 'paths', 'seen', 'buf',
                 'current_number', 'structural_error')

    def __init__(self, work_dir, needed):
        self.work_dir = work_dir
        self.needed = needed
        self.paths = {}
        self.seen = set()
        self.buf = bytearray()
        self.current_number = None
        self.structural_error = None

    def _finish_record(self):
        number = self.current_number
        if number is None or number == 0:
            self.structural_error = \
                ValueError('record number must be a positive integer')
            return
        if number in self.seen:
            self.structural_error = ValueError(
                f'duplicate record number {number} within version')
            return
        self.seen.add(number)
        if number in self.needed:
            fd, path = tempfile.mkstemp(
                dir=self.work_dir, prefix=f'rec-{number}-', suffix='.bin')
            with os.fdopen(fd, 'wb') as handle:
                handle.write(self.buf)
            self.paths[number] = path

    def write(self, data):
        incoming = len(data)
        data = memoryview(data)
        while data:
            position = len(self.buf)
            if position < 4:
                take = min(len(data), 4 - position)
                self.buf.extend(data[:take])
                data = data[take:]
                if len(self.buf) == 4 and self.current_number is None:
                    self.current_number = struct.unpack('>I', self.buf[:4])[0]
                continue
            take = min(len(data), REVISION_RECORD_SIZE - position)
            self.buf.extend(data[:take])
            data = data[take:]
            if len(self.buf) == REVISION_RECORD_SIZE:
                self._finish_record()
                self.buf = bytearray()
                self.current_number = None
        return incoming

    def close(self):
        if self.buf:
            self.structural_error = \
                ValueError('version plaintext is not a whole number of 64 KiB records')
        if not 1 <= len(self.seen) <= REVISION_MAX_RECORDS:
            self.structural_error = \
                ValueError('each version must contain 1 to 256 records')


def _check_revision_receipt(receipt):
    """Validate the trusted receipt object's shape; return the three fields."""
    if not isinstance(receipt, dict):
        raise ValueError('receipt must be a JSON object')
    old_digest = receipt.get('old_sha256')
    new_digest = receipt.get('new_sha256')
    new_size = receipt.get('new_size')
    hex_re = re.compile(r'\A[0-9a-f]{64}\Z')
    if not isinstance(old_digest, str) or not hex_re.fullmatch(old_digest):
        raise ValueError('receipt old_sha256 must be 64 lowercase hex chars')
    if not isinstance(new_digest, str) or not hex_re.fullmatch(new_digest):
        raise ValueError('receipt new_sha256 must be 64 lowercase hex chars')
    if type(new_size) is not int \
            or not REVISION_RECORD_SIZE <= new_size <= REVISION_MAX_PLAIN \
            or new_size % REVISION_RECORD_SIZE != 0:
        raise ValueError('receipt new_size must be a valid plaintext byte size')
    return old_digest, new_digest, new_size


def install_revision(old, patch, receipt, destination):
    """Verify ``old`` plus ``patch`` and atomically publish the new plaintext.

    The offered old member's plaintext SHA-256 must equal the receipt's
    ``old_sha256`` (a different gzip encoding of the same plaintext is fine; a
    legal but different old version raises :class:`WrongRevisionBase`).  The
    patch must be in budget, intact and reconstruct exactly ``new_size`` bytes
    hashing to ``new_sha256``; every patch/reconstruction failure raises
    :class:`InvalidRevision`.  Only after both inputs verify is the new
    plaintext published to ``destination`` in one atomic replace.  A failed
    call leaves an existing destination untouched and never creates a missing
    one, so a corrected input can be retried.
    """
    expected_old, expected_new, new_size = _check_revision_receipt(receipt)
    new_order, payload_number, payload = _parse_revision_patch(patch)
    if len(new_order) * REVISION_RECORD_SIZE != new_size:
        raise InvalidRevision(
            'patch record order does not match the receipt new_size')

    destination_str = os.fsdecode(os.fspath(destination))
    parent = os.path.dirname(destination_str) or '.'
    work_dir = tempfile.mkdtemp(prefix=_REVISION_WORK_PREFIX, dir=parent)
    try:
        spool = _SelectiveRecordSpool(work_dir, set(new_order))
        try:
            plain_size, plain_digest = _validate_revision_member(old, spool)
        finally:
            spool.close()

        if plain_digest != expected_old or \
                plain_size != len(spool.seen) * REVISION_RECORD_SIZE:
            raise WrongRevisionBase(
                'offered old version does not match the receipt old_sha256')
        if spool.structural_error is not None:
            # The digest already proved this is the wrong base; the record
            # defect is a consequence of comparing against another version.
            raise WrongRevisionBase(
                'offered old version does not match the receipt old_sha256')

        # The payload record (an addition or rewrite) comes from the patch
        # itself, so it must not be required from the old version.
        missing = [number for number in new_order
                   if number != payload_number and number not in spool.paths]
        if missing:
            raise InvalidRevision(
                f'patch requires records absent from the old version: {missing}')

        # Reconstruct into a temp sibling so the final rename is atomic and
        # every byte this call creates stays under destination's parent.
        fd, tmp_path = tempfile.mkstemp(
            dir=parent, prefix=_REVISION_TMP_PREFIX, suffix='.tmp')
        os.close(fd)
        try:
            hasher = hashlib.sha256()
            written = 0
            with open(tmp_path, 'wb') as out:
                for number in new_order:
                    if number == payload_number:
                        piece = payload
                    else:
                        spool_path = spool.paths[number]
                        with open(spool_path, 'rb') as handle:
                            piece = handle.read(REVISION_RECORD_SIZE)
                        if len(piece) != REVISION_RECORD_SIZE:
                            raise InvalidRevision('stored source record is incomplete')
                        # Free the source record immediately so the shrinking
                        # spool plus the growing output never hold two full
                        # versions at once (disk stays near new_size).
                        os.unlink(spool_path)
                        del spool.paths[number]
                    if len(piece) != REVISION_RECORD_SIZE:
                        raise InvalidRevision('reconstructed record has the wrong length')
                    out.write(piece)
                    hasher.update(piece)
                    written += len(piece)

            if written != new_size or hasher.hexdigest() != expected_new:
                raise InvalidRevision(
                    'reconstructed plaintext failed its length/SHA-256 verification')
            os.replace(tmp_path, destination_str)
        except BaseException:
            _discard_temp(tmp_path)
            raise
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)


# ---------------------------------------------------------------------------
# Restart-safe capture handoff: two-route delivery with durable confirmations
# ---------------------------------------------------------------------------

HANDOFF_READ_SIZE = 16 * 1024
HANDOFF_MAX_CAPACITY = 64 * 1024 * 1024
HANDOFF_MAX_RETAINED = 64
HANDOFF_MAX_PLAIN = 16 * 1024 * 1024
HANDOFF_MAX_COMPRESSED = 17 * 1024 * 1024
HANDOFF_META_VERSION = 1
HANDOFF_META_NAME = 'meta.json'
HANDOFF_LOCK_NAME = '.lock'
HANDOFF_DATA_DIR = 'data'
HANDOFF_TMP_DIR = 'tmp'
HANDOFF_DATA_PREFIX = 'handoff-'
HANDOFF_META_PREFIX = 'meta-'
HANDOFF_RELAY_PREFIX = 'relay-'
HANDOFF_ROUTES = ('qc', 'archive')
HANDOFF_HEADER = struct.Struct('>II')
HANDOFF_SCAN_INTERVAL = 0.1

_HANDOFF_DATA_NAME_RE = re.compile(r'(\d+)\.raw\Z')


def _validate_handoff_member(stream, seq, size, plain_sink):
    """Validate exactly one gzip member, persisting its plaintext as it runs.

    The member's compressed size must stay at most 17 MiB; the plaintext is
    bounded by the caller-supplied ``size`` (1..16 MiB) while decompressing
    and must equal ``size`` exactly at the complete, checksum-verified end.
    Any trailing byte, truncation, structural/checksum defect or length
    mismatch raises :class:`InvalidMember` carrying ``seq``.  Every source
    ``read`` requests at most ``HANDOFF_READ_SIZE`` bytes and plaintext is
    written straight to ``plain_sink`` in equally bounded pieces, so a 16 MiB
    payload never materialises on the Python heap.  The caller owns and
    closes ``stream``; it is never closed here.
    """
    decoder = zlib.decompressobj(wbits=31)
    plain_len = 0
    fed = 0
    held = b''

    while True:
        if not held:
            chunk = stream.read(HANDOFF_READ_SIZE)
            if not chunk:
                break  # source reached EOF before a complete member
            held = bytes(chunk)

        room = size - plain_len
        try:
            if room <= 0:
                # Plain budget spent: one probe byte decides whether the
                # member actually expands beyond the announced length.
                piece = decoder.decompress(held, 1)
                if piece:
                    raise InvalidMember(
                        seq, fed, 'plaintext length does not match size')
            else:
                piece = decoder.decompress(
                    held, min(room, HANDOFF_READ_SIZE))
        except zlib.error as exc:
            raise InvalidMember(
                seq, fed, 'invalid gzip data or trailer') from exc

        leftover = decoder.unconsumed_tail
        eaten = len(held) - len(leftover)
        fed += eaten
        held = leftover
        if fed > HANDOFF_MAX_COMPRESSED:
            raise InvalidMember(
                seq, fed, 'compressed size limit exceeded')

        if piece:
            view = memoryview(piece)
            while view:
                written = plain_sink.write(view)
                if written is None or written <= 0:
                    raise InvalidMember(seq, fed, 'plaintext sink failure')
                view = view[written:]
            plain_len += len(piece)
            if plain_len > size:
                raise InvalidMember(
                    seq, fed, 'plaintext length does not match size')

        if decoder.eof:
            try:
                decoder.flush()  # verifies the gzip CRC32/ISIZE trailer
            except zlib.error as exc:
                raise InvalidMember(
                    seq, fed, 'invalid gzip data or trailer') from exc

            unused = bytes(decoder.unused_data)
            member_size = fed - len(unused)
            if member_size > HANDOFF_MAX_COMPRESSED:
                raise InvalidMember(
                    seq, fed, 'compressed size limit exceeded')
            if held or unused:
                raise InvalidMember(
                    seq, member_size, 'trailing bytes after gzip member')
            # One bounded probe only: any byte past the member is a violation
            # of the exactly-one-member rule without draining a blocking sink.
            if stream.read(1):
                raise InvalidMember(
                    seq, member_size, 'trailing bytes after gzip member')
            if plain_len != size:
                raise InvalidMember(
                    seq, member_size, 'plaintext length does not match size')
            return

    raise InvalidMember(seq, 0, 'truncated gzip stream or missing trailer')


class CaptureHandoff:
    """A restart-safe, locally persisted two-route capture handoff.

    Every admitted batch is retained as its *plaintext* in
    ``data/<seq>.raw`` while at least one route still owes its confirmation;
    the atomically replaced ``meta.json`` records the highest admitted seq,
    the retained batches' plaintext sizes and, per route, the seqs that have
    durably confirmed.  The capture process serialises :meth:`append`; a
    separate handoff process runs :meth:`relay`.  Both may be open at once in
    different processes over the same ``root`` and ``capacity``; an
    exclusive ``flock`` serialises every metadata read-modify-write
    transaction and every publication is a durable atomic replace, so a
    process killed at any point leaves a coherent log that reopens with the
    same capacity and replays only the batches each route has not confirmed.
    """

    def __init__(self, root, *, capacity):
        if type(capacity) is not int:
            raise ValueError(
                f'capacity must be an integer in [1, {HANDOFF_MAX_CAPACITY}]')
        if not 1 <= capacity <= HANDOFF_MAX_CAPACITY:
            raise ValueError(
                f'capacity must be an integer in [1, {HANDOFF_MAX_CAPACITY}]')
        self._root = os.path.abspath(os.fspath(root))
        os.makedirs(self._root, exist_ok=True)
        if not os.path.isdir(self._root):
            raise NotADirectoryError(
                f'handoff root is not a directory: {self._root}')
        self._capacity = capacity
        self._data_dir = os.path.join(self._root, HANDOFF_DATA_DIR)
        self._tmp_dir = os.path.join(self._root, HANDOFF_TMP_DIR)
        self._meta_path = os.path.join(self._root, HANDOFF_META_NAME)
        self._lock_path = os.path.join(self._root, HANDOFF_LOCK_NAME)
        self._call_lock = threading.Lock()
        os.makedirs(self._data_dir, exist_ok=True)
        os.makedirs(self._tmp_dir, exist_ok=True)

        try:
            with open(self._meta_path, 'rb') as handle:
                existing = json.loads(handle.read().decode('utf-8'))
        except FileNotFoundError:
            existing = None
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            existing = None
        if isinstance(existing, dict) and existing.get('capacity') is not None \
                and int(existing['capacity']) != self._capacity:
            raise ValueError(
                f'CaptureHandoff capacity {self._capacity} differs from the '
                f'persisted capacity {existing["capacity"]} of {self._root}')

    @property
    def root(self):
        return self._root

    @property
    def capacity(self):
        return self._capacity

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, traceback):
        return False

    def _data_path(self, seq):
        return os.path.join(self._data_dir, f'{seq:010d}.raw')

    def _fresh_meta(self):
        return {
            'v': HANDOFF_META_VERSION,
            'capacity': self._capacity,
            'high': 0,
            # Ordered, duplicate-free lists keyed by route name.
            'batches': [],          # [seq, ...] retained in seq order
            'sizes': {},            # seq -> plaintext byte size
            'confirmed': {route: [] for route in HANDOFF_ROUTES},
        }

    @contextmanager
    def _exclusive_lock(self):
        """Cross-process writer serialization for one metadata transaction."""
        fd = os.open(self._lock_path, os.O_RDWR | os.O_CREAT, 0o644)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
            except OSError:
                pass
            yield
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
            os.close(fd)

    def _read_meta_locked(self):
        """Read and validate metadata; the caller already holds the lock."""
        try:
            with open(self._meta_path, 'rb') as handle:
                raw = handle.read()
        except FileNotFoundError:
            return self._fresh_meta()
        meta = json.loads(raw.decode('utf-8'))
        if not isinstance(meta, dict):
            raise ValueError('handoff metadata is corrupt')
        if int(meta.get('capacity', self._capacity)) != self._capacity:
            raise ValueError(
                f'CaptureHandoff capacity {self._capacity} differs from the '
                f'persisted capacity {meta.get("capacity")} of {self._root}')
        raw_batches = meta.get('batches')
        raw_sizes = meta.get('sizes')
        confirmed = meta.get('confirmed')
        if not isinstance(raw_batches, list) \
                or not isinstance(raw_sizes, dict) \
                or not isinstance(confirmed, dict):
            raise ValueError('handoff metadata is corrupt')
        if set(confirmed) != set(HANDOFF_ROUTES):
            raise ValueError('handoff metadata has an invalid route table')
        try:
            batches = [int(seq) for seq in raw_batches]
            # JSON object keys are strings; normalise them to integer seqs.
            sizes = {int(seq): int(size) for seq, size in raw_sizes.items()}
        except (TypeError, ValueError):
            raise ValueError('handoff metadata is corrupt')
        if batches != sorted(batches) or len(set(batches)) != len(batches) \
                or any(seq < 1 for seq in batches):
            raise ValueError('handoff metadata has an invalid batch order')
        for seq in batches:
            if seq not in sizes or sizes[seq] < 1:
                raise ValueError('handoff metadata is corrupt')
        normalised_confirmed = {}
        for route in HANDOFF_ROUTES:
            seqs = confirmed[route]
            if not isinstance(seqs, list):
                raise ValueError('handoff metadata is corrupt')
            try:
                seqs = [int(seq) for seq in seqs]
            except (TypeError, ValueError):
                raise ValueError('handoff metadata is corrupt')
            if seqs != sorted(seqs) or len(set(seqs)) != len(seqs):
                raise ValueError('handoff metadata is corrupt')
            if any(seq not in batches for seq in seqs):
                raise ValueError('handoff metadata is corrupt')
            normalised_confirmed[route] = seqs
        meta['batches'] = batches
        meta['sizes'] = sizes
        meta['confirmed'] = normalised_confirmed
        return meta

    def _write_meta_locked(self, meta):
        """Durably publish metadata by atomic replace; caller holds the lock."""
        payload = json.dumps(meta, separators=(',', ':')).encode('utf-8')
        fd, stage_path = tempfile.mkstemp(
            dir=self._tmp_dir, prefix=HANDOFF_META_PREFIX, suffix='.tmp')
        try:
            with os.fdopen(fd, 'wb') as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(stage_path, self._meta_path)
            _fsync_directory(self._root)
        except BaseException:
            _unlink_quiet(stage_path)
            raise

    def _recover_locked(self):
        """Reconcile the directory with committed metadata under the lock."""
        present = set()
        for name in os.listdir(self._data_dir):
            match = _HANDOFF_DATA_NAME_RE.match(name)
            if match:
                present.add(int(match.group(1)))
        meta = self._read_meta_locked()
        retained = set(meta['batches'])
        # Objects without a committed metadata record are orphan staging from
        # an interrupted append; reclaim them.
        for seq in present - retained:
            _unlink_quiet(self._data_path(seq))
        return meta

    def _reclaim_my_staging(self, prefix):
        """Remove this process role's staging left by a killed predecessor."""
        try:
            names = os.listdir(self._tmp_dir)
        except FileNotFoundError:
            return
        for name in names:
            if name.startswith(prefix):
                _unlink_quiet(os.path.join(self._tmp_dir, name))

    def append(self, seq, size, stream):
        """Persist batch ``seq`` and admit it for two-route handoff.

        Returns ``'appended'`` once the batch is durably retained, or
        ``'seen'`` when ``seq`` is not newer than the next expected number.
        A sequence gap raises :class:`ValueError`; a batch that would exceed
        the byte capacity or the 64-batch retention ceiling returns
        ``'full'``.  The three refusals never read ``stream``.  Any malformed,
        over-limit, trailing or wrong-length member raises
        :class:`InvalidMember`, and every rejection or input failure leaves
        no batch retained and the sequence counter unadvanced.
        """
        if type(seq) is not int or not 1 <= seq <= 0xFFFFFFFF:
            raise ValueError('seq must be a positive uint32')
        if type(size) is not int or not 1 <= size <= HANDOFF_MAX_PLAIN:
            raise ValueError(
                f'size must be an integer in [1, {HANDOFF_MAX_PLAIN}]')

        # One capture process serialises append calls; the lock also makes
        # the read-modify-write transaction atomic against a relay process.
        with self._call_lock:
            self._reclaim_my_staging(HANDOFF_DATA_PREFIX)
            with self._exclusive_lock():
                meta = self._recover_locked()
                high = int(meta['high'])
                if seq <= high:
                    return 'seen'
                if seq != high + 1:
                    raise ValueError(
                        f'sequence gap: next expected seq is {high + 1}, '
                        f'got {seq}')
                retained_bytes = sum(
                    int(meta['sizes'][s]) for s in meta['batches'])
                if len(meta['batches']) >= HANDOFF_MAX_RETAINED \
                        or retained_bytes + size > self._capacity:
                    return 'full'

                fd, part_path = tempfile.mkstemp(
                    dir=self._tmp_dir,
                    prefix=f'{HANDOFF_DATA_PREFIX}{seq:010d}-',
                    suffix='.part')
                try:
                    with os.fdopen(fd, 'wb') as sink:
                        _validate_handoff_member(
                            stream, seq, size, sink)
                        sink.flush()
                        os.fsync(sink.fileno())
                    final_path = self._data_path(seq)
                    os.rename(part_path, final_path)
                    _fsync_directory(self._data_dir)

                    new_meta = {
                        'v': HANDOFF_META_VERSION,
                        'capacity': self._capacity,
                        'high': seq,
                        'batches': meta['batches'] + [seq],
                        'sizes': {**meta['sizes'], seq: size},
                        'confirmed': {
                            route: list(meta['confirmed'][route])
                            for route in HANDOFF_ROUTES},
                    }
                    self._write_meta_locked(new_meta)
                except BaseException:
                    _unlink_quiet(part_path)
                    raise
                return 'appended'

    # -- relay -------------------------------------------------------------

    class _Route:
        """Per-route non-blocking send/confirmation state."""

        __slots__ = ('name', 'send_fd', 'ack_fd', 'pending', 'queued',
                     'sent', 'cur', 'cur_size', 'cur_pos', 'header',
                     'header_sent', 'data_fd', 'send_armed', 'dead', 'ack_buf')

        def __init__(self, name, send_fd, ack_fd):
            self.name = name
            self.send_fd = send_fd
            self.ack_fd = ack_fd
            # Retained seqs this route still owes a complete message for,
            # strictly increasing; the head is the message in progress.
            self.pending = []
            self.queued = set()
            # Seqs whose full message has landed on *this* connection and so
            # are eligible for a consumer confirmation.  In-memory only: a
            # restart rebuilds it empty and resends every unconfirmed batch.
            self.sent = set()
            self.cur = None
            self.cur_size = 0
            self.cur_pos = 0
            self.header = b''
            self.header_sent = 0
            self.data_fd = None
            self.send_armed = False
            self.dead = False
            self.ack_buf = bytearray()

    def relay(self, routes, *, confirmed=None):
        """Relay retained batches to the fixed ``qc`` and ``archive`` routes.

        Each route supplies ``(send write fd, confirmation read fd)``: two
        distinct non-blocking pipe descriptors owned and closed by the
        caller.  A route sends, in increasing batch order, one message per
        retained batch it has not durably confirmed -- an 8-byte big-endian
        header of batch number and plaintext length followed by the whole
        plaintext -- and accepts 4-byte big-endian batch-number
        confirmations, possibly split across writes.  Only a batch whose
        full message has been sent on this connection is confirmable;
        early, unknown or duplicate confirmations are ignored.  Confirmations
        are persisted before ``confirmed(route, seq)`` (when supplied) is
        invoked once per newly confirmed pair; a batch's quota is released
        and its plaintext removed only after both routes confirm.

        A blocked send never stalls confirmation handling, the other route
        or capture admission.  EOF on the confirmation pipe or a broken send
        pipe retires just that route (its unconfirmed batches keep occupying
        quota); the call returns once both routes have retired.
        """
        if confirmed is not None and not callable(confirmed):
            raise TypeError('confirmed must be callable or None')
        if not isinstance(routes, dict) or set(routes) != set(HANDOFF_ROUTES):
            raise ValueError(
                f'routes must contain exactly the routes {HANDOFF_ROUTES!r}')

        state = {}
        seen_fds = set()
        for route in HANDOFF_ROUTES:
            pair = routes[route]
            if not isinstance(pair, (tuple, list)) or len(pair) != 2:
                raise ValueError(
                    f'route {route!r} needs a (send fd, ack fd) pair')
            send_fd, ack_fd = pair
            if type(send_fd) is not int or type(ack_fd) is not int \
                    or send_fd < 0 or ack_fd < 0 or send_fd == ack_fd:
                raise ValueError(
                    f'route {route!r} needs two distinct non-negative fds')
            for fd in (send_fd, ack_fd):
                if fd in seen_fds:
                    raise ValueError('the four route descriptors must be distinct')
                seen_fds.add(fd)
                flags = fcntl.fcntl(fd, fcntl.F_GETFL)
                if not (flags & os.O_NONBLOCK):
                    raise ValueError(
                        f'route fd {fd} must be non-blocking (O_NONBLOCK)')
            state[route] = self._Route(route, send_fd, ack_fd)

        self._reclaim_my_staging(HANDOFF_RELAY_PREFIX)
        selector = selectors.DefaultSelector()
        callbacks = []
        try:
            for route in state.values():
                # Both descriptors are registered for the route's whole life.
                # A send fd stays armed for writing so a broken read end is
                # noticed even while no message is actively being pumped;
                # pump() is a no-op whenever the route has no current head.
                for fd, mask, kind in (
                        (route.ack_fd, selectors.EVENT_READ, 'ack'),
                        (route.send_fd, selectors.EVENT_WRITE, 'send')):
                    try:
                        selector.register(fd, mask, data=(kind, route))
                    except OSError:
                        # The caller closed a descriptor before the loop.
                        self._retire(route, selector)
                        break
                else:
                    route.send_armed = True
            self._scan(state, selector)

            while True:
                # Re-evaluated every iteration so a route retired on an ack
                # EOF with no further selector events still ends the loop.
                if all(route.dead for route in state.values()):
                    break
                events = selector.select(timeout=HANDOFF_SCAN_INTERVAL)
                for key, _mask in events:
                    kind, route = key.data
                    if kind == 'ack':
                        if not route.dead:
                            self._read_acks(route, state, selector, callbacks)
                    else:
                        if not route.dead:
                            self._pump(route, state, selector, callbacks)
                # User-visible callbacks run outside every lock/selector path.
                while callbacks:
                    route_name, seq = callbacks.pop(0)
                    if confirmed is not None:
                        confirmed(route_name, seq)
                if not all(route.dead for route in state.values()):
                    self._scan(state, selector)
        finally:
            for route in state.values():
                if route.data_fd is not None:
                    try:
                        os.close(route.data_fd)
                    except OSError:
                        pass
                for fd in (route.send_fd, route.ack_fd):
                    try:
                        selector.unregister(fd)
                    except (KeyError, ValueError):
                        pass
            selector.close()

    def _scan(self, state, selector):
        """Enqueue batches newly admitted since the previous scan, in order.

        A batch a route has already durably confirmed is never enqueued for
        that route, so a reopened handoff resends only the batches each
        route still owes.  Confirmations are read under the same lock as the
        retained batch list for a consistent snapshot.
        """
        with self._exclusive_lock():
            meta = self._read_meta_locked()
            batches = list(meta['batches'])
            sizes = dict(meta['sizes'])
            confirmed = {
                route: set(meta['confirmed'][route])
                for route in HANDOFF_ROUTES}
        for route in state.values():
            if route.dead:
                continue
            for seq in batches:
                if seq in route.queued or seq in confirmed[route.name]:
                    continue
                route.queued.add(seq)
                route.pending.append(seq)
            if route.cur is None and route.pending:
                self._arm_head(route, sizes)

    def _arm_head(self, route, sizes):
        """Start the FIFO head message at its first byte."""
        seq = route.pending[0]
        try:
            fd = os.open(self._data_path(seq), os.O_RDONLY)
        except FileNotFoundError as exc:
            raise FileNotFoundError(
                f'retained batch {seq} is missing from {self._root}') from exc
        route.data_fd = fd
        route.cur = seq
        route.cur_size = sizes.get(seq, os.fstat(fd).st_size)
        route.cur_pos = 0
        route.header = HANDOFF_HEADER.pack(seq, route.cur_size)
        route.header_sent = 0

    def _pump(self, route, state, selector, callbacks):
        """Write as much of the current message as the non-blocking pipe takes.

        On EAGAIN the level-triggered write registration stays armed, so the
        selector re-invokes this method exactly when the pipe has room; the
        write resumes from the recorded offset without resending a byte.
        """
        if route.cur is None:
            return
        try:
            if route.header_sent < len(route.header):
                sent = os.write(
                    route.send_fd,
                    memoryview(route.header)[route.header_sent:])
                if sent:
                    route.header_sent += sent
                if route.header_sent < len(route.header):
                    return
            while True:
                chunk = os.pread(
                    route.data_fd, HANDOFF_READ_SIZE, route.cur_pos)
                if not chunk:
                    break
                sent = os.write(route.send_fd, chunk)
                if sent == 0:
                    return
                route.cur_pos += sent
                if sent < len(chunk):
                    return  # EAGAIN/short write: resume from this offset
        except BlockingIOError:
            return  # pipe temporarily full; level-triggered registration stays
        except OSError:
            # EPIPE/EBADF: the send side is gone.  Retire only this route;
            # unconfirmed batches continue to occupy their quota.
            self._retire(route, selector)
            return

        if route.cur_pos >= route.cur_size:
            self._message_done(route, state, selector, callbacks)

    def _message_done(self, route, state, selector, callbacks):
        """A complete message landed: mark it sent and advance the FIFO.

        Sending does not confirm anything: the batch becomes eligible for the
        consumer's confirmation but keeps occupying quota until both routes
        durably confirm.  The next queued message is armed immediately, so a
        route can have several batches in flight before the first ack returns.
        The send descriptor stays registered for the route's whole life.
        """
        seq = route.pending.pop(0)
        route.sent.add(seq)
        route.cur = None
        try:
            os.close(route.data_fd)
        except OSError:
            pass
        route.data_fd = None

        if route.dead:
            # The send pipe broke while this completion was being handled;
            # the route is retired and its descriptor already cleaned up.
            return
        if route.pending:
            self._arm_head(route, self._current_sizes())

    def _current_sizes(self):
        try:
            with self._exclusive_lock():
                return dict(self._read_meta_locked()['sizes'])
        except (OSError, ValueError):
            return {}

    def _release_if_both_confirmed_locked(self, meta, seq):
        """Drop a batch both routes confirmed; return released (route, seq)."""
        confirmed_sets = {
            route: set(meta['confirmed'][route]) for route in HANDOFF_ROUTES}
        if seq not in confirmed_sets['qc'] \
                or seq not in confirmed_sets['archive']:
            return []
        release = [(route, seq) for route in HANDOFF_ROUTES]
        meta['batches'] = [s for s in meta['batches'] if s != seq]
        for route in HANDOFF_ROUTES:
            meta['confirmed'][route] = \
                [s for s in meta['confirmed'][route] if s != seq]
        meta['sizes'].pop(seq, None)
        self._write_meta_locked(meta)
        return release

    def _read_acks(self, route, state, selector, callbacks):
        """Drain one route's confirmation pipe and apply each complete ack."""
        try:
            chunk = os.read(route.ack_fd, HANDOFF_READ_SIZE)
        except BlockingIOError:
            return
        except OSError:
            self._retire(route, selector)
            return
        if not chunk:
            # Confirmation pipe EOF: the consumer will never confirm again.
            self._retire(route, selector)
            return
        route.ack_buf.extend(chunk)
        while len(route.ack_buf) >= 4:
            seq = struct.unpack('>I', bytes(route.ack_buf[:4]))[0]
            del route.ack_buf[:4]
            self._apply_ack(route, seq, callbacks)

    def _apply_ack(self, route, seq, callbacks):
        """Persist one confirmation when this connection earned it.

        A batch is confirmable only once its complete message has been sent
        on this connection (it is in the in-memory ``sent`` set).  Early,
        unknown or duplicate confirmations are inert; the other route's
        confirmation can never substitute for this one.
        """
        if seq == 0 or seq not in route.sent:
            return  # unknown, never offered, or not fully sent this connection
        with self._exclusive_lock():
            meta = self._read_meta_locked()
            if seq not in meta['batches']:
                return  # already released or unknown
            if seq in meta['confirmed'][route.name]:
                return  # duplicate confirmation
            meta['confirmed'][route.name] = \
                sorted(meta['confirmed'][route.name] + [seq])
            self._write_meta_locked(meta)
            release = self._release_if_both_confirmed_locked(meta, seq)
        callbacks.append((route.name, seq))
        for _route_name, dropped in release:
            _unlink_quiet(self._data_path(dropped))
            _fsync_directory(self._data_dir)

    def _retire(self, route, selector):
        """Take one route out of service without touching the other route."""
        if route.dead:
            return
        route.dead = True
        if route.data_fd is not None:
            try:
                os.close(route.data_fd)
            except OSError:
                pass
            route.data_fd = None
        route.cur = None
        for fd in (route.send_fd, route.ack_fd):
            try:
                selector.unregister(fd)
            except (KeyError, ValueError):
                pass
        route.send_armed = False
