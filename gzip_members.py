"""Deliver validated members of a concatenated gzip capture, in stream order."""
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import json
import os
import shutil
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
