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
