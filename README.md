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
