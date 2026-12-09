# Gzip member intake

A station can append a new gzip member to an existing capture on each flush. The receiver uses `gzip_members.members(binary_stream)` to commit one complete member at a time. Each result carries a 1-based member number, compressed offset and length, and the validated raw payload. Python's zlib verifies the gzip header, deflate stream and trailer. An invalid member raises `InvalidMember` at the first failed member. The consumer can retain previously yielded members. The iterator stops at the failure and requires a complete blocking binary input. Trailing bytes are interpreted as a new gzip member and must form a complete member.

Compressed and uncompressed sizes are separately capped at 4 MiB per member by default. The iterator buffers a whole member before yielding its payload. The caller controls how many results are retained. The fixtures are synthetic station readings produced by the standard `gzip` module, including a filename in the gzip header.

## Recovering a damaged capture

`restore_capture(stream, catalog, archive_dir, *, scan_limit, max_compressed, max_output, archive_budget)` recovers verifiable batches when a bad member would otherwise stop `members()` permanently. From the stream start, and again from each verified member's compressed end, it searches at most `scan_limit` bytes (the boundary offset is included) for a `1f 8b 08` candidate. A candidate counts only if it fully validates as one gzip member within the single-member `max_compressed`/`max_output` limits and its SHA-256 plaintext digest is a catalog entry positioned after the last verified batch. The first qualifying candidate wins; failed candidates still leave their bytes available for later candidates. At most eight candidates are attempted per search interval, and the ninth stops the run with `trial_limit`. Every stream `read` requests at most 16 KiB, so short reads and blocking streams are handled directly.

Verified plaintext is streamed into a spool file in `archive_dir` and hashed as it is written, so a 12–24 MiB payload never resides on the Python heap (the measured call-time heap peak stays far below 8 MiB). Each batch becomes `<batch number>.raw`, where the number is the digest's 1-based catalog position. An existing file with the same digest is `reused`; a different digest is `conflict` and the original file is kept. With no existing file, a payload that does not fit the remaining `archive_budget` is `quota`; otherwise the spool is atomically `os.replace`d into place as `archived`, the only status that spends budget. All three non-archiving statuses continue recovery; half-written or unvalidated data is never visible under a final name, and an `OSError` ends the call while keeping previously delivered files.

The return value is `(records, stop)`. `records` lists verified members in compressed-offset order as `(batch number, compressed start, compressed bytes, plaintext bytes, status)`. `stop` is `(reason, next search start)` with reason `eof` (no bytes remain at the start), `unrecovered` (bytes remain but no qualifying member lies in the window) or `trial_limit` (a ninth candidate was reached).

Python 3.11 standard library. No dependency installation is needed.

```sh
python3 -B -m unittest -v
python3 -B demo.py
```

The demo reads a temporary capture, verifies two members and prints their offsets. A shortened copy delivers the first member and reports a truncated second member.

## Redundant stripes for batch groups

A station publishes a group of 3–6 batches together with one XOR parity object so the center can still deliver any one batch's plaintext when its original object is missing or damaged and the station is offline.

`build_stripe(sources, output_dir)` validates each `sources[i]` (a blocking binary stream numbered from 1, supporting only `read(n)` with short reads) as exactly one complete standard gzip member with a full trailer and no trailing bytes. Each batch is capped at 16 MiB of compressed data and 24 MiB of plaintext; an empty plaintext is allowed. Any defect raises `InvalidMember` with `number` set to the 1-based input batch. On success the previously absent `output_dir` is published by an atomic directory rename containing the source bytes verbatim as `batch-<n>.gz` and exactly one `repair.bin` (the XOR of all batch plaintexts zero-padded to the longest, hence at most 24 MiB + 64 KiB). The returned manifest is JSON-round-trippable and stays under 64 KiB:

```python
{
  "batches": [{"plain_size": 12345, "sha256": "<lowercase hex>"}, ...],  # ordered by number
  "repair_size": 18874368,
  "repair_sha256": "<lowercase hex>"
}
```

A failed build removes its staging directory, so `output_dir` never appears. All plaintext and parity processing is streamed through local spool files in 16 KiB read chunks; the measured tracemalloc peak increment for either entry point stays well below 8 MiB even for an 18–24 MiB batch.

`deliver_batch(manifest, number, open_object, destination)` first fetches only `batch-<number>.gz` via `open_object(name)` and validates the single-member rule plus the manifest plaintext length and SHA-256 (a transport re-compression with another level or gzip header is still accepted when the plaintext matches). A good object is atomically written to `destination` and the call returns `'direct'` without opening anything else. If the object is absent (`FileNotFoundError`) or invalid, the call verifies `repair.bin` (length and SHA-256) and every other `batch-<n>.gz` (single-member rule, plaintext length and digest), XOR-recombines the requested plaintext, and only after its reconstructed length and digest verify does it atomically replace `destination` and return `'repaired'`. Any required spare object missing or failing verification raises `UnrecoverableBatch`; unrelated I/O errors propagate unchanged. Each object is opened at most once per call, at most one fetched stream is held at a time and every obtained stream is closed. A failed delivery never overwrites an existing `destination` and never creates a missing one; calls are stateless and safe to retry. Batch numbers outside `[1, len(manifest["batches"])]` raise `ValueError` before any object is fetched.

`python3 -B -m unittest test_stripe -v` runs the stripe acceptance and contract tests, including the 18 MiB direct read, a truncated target repaired from a re-compressed long witness, truncated-witness and corrupt-`repair.bin` rejection with destination preservation, and the two-member-source build atomicity check.

## Reopenable capture log

`CaptureLog(root, *, capacity)` is a local, restart-safe log of the same standard gzip members that `members()` validates. `root` is an existing local directory (empty on first use); every process opening the log passes the same positive integer `capacity` in bytes (at most 128 MiB). One writer process serialises `append` and `prune`; other processes only open snapshots. A caller holds at most two snapshots at once. Sequence numbers start at 1 and increase forever — pruning the whole visible log never resets the counter.

The log keeps each committed member's **original compressed bytes** as an immutable `data/<seq>.gz` object plus a tiny atomically replaced `meta.json` boundary record (`high` = highest committed seq, `through` = prune boundary, retained compressed byte total). All data and staging live inside `root`; validation and comparison stream in 16 KiB chunks through files, so a 16 MiB compressed / 24 MiB plain member never accumulates on the Python heap.

`append(seq, stream, *, checkpoint=None)` classifies `seq` before reading the caller's stream (the caller owns and closes the stream; every read requests at most 16 KiB and empty bytes mean EOF):

- `seq` must be a positive integer and exactly `high + 1` for a new batch; a gap raises `ValueError` without reading the stream.
- `seq <= through` returns `'retired'` without reading the stream.
- A retained `seq` (`through < seq <= high`) is fully validated as exactly one in-limits gzip member (corruption, oversize or trailing bytes raise `InvalidMember`); byte-identical compressed bytes return `'replayed'`, a legal but different member returns `'conflict'`.
- A new legal member that would push retained compressed bytes past `capacity`, or leave more than 64 retained batches, returns `'full'`.
- Otherwise the member is spooled, fsynced and atomically published; the result is `'appended'`. Every non-append result leaves the log unchanged.

`prune(through, *, checkpoint=None)` retires every seq at or below `through` (inclusive). `through` is a nonnegative integer; a value above the highest committed seq raises `ValueError`. Repeating the same or an earlier boundary is a no-op. The boundary commit is an atomic metadata replace; retired objects are then unlinked and their bytes immediately release append quota.

`snapshot(first)` returns a read-only short-read stream (also a context manager) concatenating the original gzip bytes of `first .. high` at creation, suitable for `members()`. Every covered object is opened as a descriptor at creation, so later appends, prunes, writer kills and restarts cannot change the stream's bytes or its fixed end position; unlinked-but-open inodes keep the old bytes readable. `first` at `high + 1` yields an empty stream; an already pruned `first` raises `KeyError`; values below 1 or above `high + 1` raise `ValueError`. New snapshots honour the new boundary after a prune.

Both mutating operations accept an optional blocking `checkpoint(stage)` callable: it is invoked as `checkpoint('prepared')` once the validated data and staged commit record are durable but `meta.json` still publishes the old state, and as `checkpoint('committed')` after the commit is durable and visible and before the call returns. Readers can obtain and fully read either version while the writer is paused. If the writer is killed at `prepared`, reopening sees the pre-operation state and the orphan staging is reclaimed; if killed at `committed`, reopening sees the operation committed exactly once, and retrying the same source yields `'replayed'` with the member stored once.

Disk usage stays bounded inside `root`: at a checkpoint pause or operation return the logical length of all log-owned regular files (including unlinked files still held by open snapshots, counted once per inode) is at most `4 * capacity + 256 KiB`; after all snapshots are closed, a successful `prune` returns with total usage at most the current retained compressed bytes plus 256 KiB. `append`, `prune` and a 16 KiB-chunked full snapshot read each stay under an 8 MiB tracemalloc peak increment.

## Live interleaved batch intake

`receive_live(frames, routes, notify, scratch_dir, *, capacity)` ingests gzip batches whose frames arrive interleaved from several stations over one long-lived, blocking, non-rewindable iterator. A frame is a `(kind, station, batch, value)` tuple; station and batch numbers are positive uint32. `'offer'` carries an 18-byte..24 MiB reservation, `'data'` carries 1..64 KiB of compressed bytes, and `'end'` (value `None`) closes only that batch. Each station keeps at most one batch open at a time, a batch's frames stay ordered, and stations may interleave freely.

Admission is bounded by both the byte `capacity` (1 byte..32 MiB of total granted, unreleased reservations) and a 16-batch ceiling. An offer that fits is reported via the non-blocking `notify(station, batch, 'granted')`; otherwise it gets `'full'` and no quota or slot changes, so the same batch may re-offer. Data and end frames only follow a grant. Every accepted batch must hold exactly one complete standard gzip member (empty plaintext allowed), with compressed size at most 16 MiB, plaintext at most 24 MiB, and each length within the batch's own offer. A truncated or bad trailer, an oversize member, or any trailing byte yields `'invalid'`, refunds the reservation immediately, and causes the rest of that batch's frames to be ignored while other stations keep flowing. When the uplink itself ends, unfinished batches become `'invalid'`; already verified batches still deliver.

After the full member validates and `'end'` has arrived, the batch is reported `'verified'` before any destination sees a byte. Each target pipe then receives one message: a 12-byte big-endian header of station, batch and plaintext length (three uint32), followed by the whole plaintext. `routes` maps each of 1..8 stations to one or two distinct non-blocking write descriptors; descriptors may be shared across stations, in which case messages are serialised through a strict FIFO and never interleave. A short write or an unwritable pipe pauses only that pipe — other writable pipes and the uplink keep making progress, and when the pipe recovers the write resumes from its exact offset, so no byte is lost or resent. A closed read end simply drops that pipe. Only once every target pipe has accepted the complete message (or closed) does the batch report `'released'` and return its reservation.

Validation streams compressed bytes through a throttled zlib decoder into a scratch spool, so the plaintext never accumulates on the Python heap (the tracemalloc peak increment stays under 8 MiB even for the largest payloads). Spool files are created only inside `scratch_dir` and unlinked immediately, so their open inodes still count toward disk while held; the combined logical length of the call's scratch files never exceeds `capacity + 256 KiB`, and every spool is reclaimed before the call returns. The previously described `members()` and single-member reading behavior are unchanged. `python3 -B -m unittest test_live_intake -v` covers the interleaved admission/quota ordering, slow-pipe recovery, closed-read-end and shared-pipe rules, invalid-batch isolation, EOF handling, heap peak and scratch cleanup.
