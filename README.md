# Gzip member intake

A station can append a new gzip member to an existing capture on each flush. The receiver uses `gzip_members.members(binary_stream)` to commit one complete member at a time. Each result carries a 1-based member number, compressed offset and length, and the validated raw payload. Python's zlib verifies the gzip header, deflate stream and trailer. An invalid member raises `InvalidMember` at the first failed member. The consumer can retain previously yielded members. The iterator stops at the failure and requires a complete blocking binary input. Trailing bytes are interpreted as a new gzip member and must form a complete member.

Compressed and uncompressed sizes are separately capped at 4 MiB per member by default. The iterator buffers a whole member before yielding its payload. The caller controls how many results are retained. The fixtures are synthetic station readings produced by the standard `gzip` module, including a filename in the gzip header.

Python 3.11 standard library. No dependency installation is needed.

```sh
python3 -B -m unittest -v
python3 -B demo.py
```

The demo reads a temporary capture, verifies two members and prints their offsets. A shortened copy delivers the first member and reports a truncated second member.
