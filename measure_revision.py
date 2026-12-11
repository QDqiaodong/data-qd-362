"""Print measured tracemalloc and disk peaks for the 12 MiB acceptance case."""
import gzip
import hashlib
import io
import os
import struct
import tempfile
import threading
import time
import tracemalloc

from gzip_members import (
    REVISION_RECORD_SIZE,
    install_revision,
    make_revision,
)

REC = REVISION_RECORD_SIZE
MI = 1024 * 1024


def gz(payload, level=9, mtime=0, filename='station.csv'):
    sink = io.BytesIO()
    with gzip.GzipFile(mode='wb', fileobj=sink, compresslevel=level,
                       mtime=mtime, filename=filename) as archive:
        archive.write(payload)
    return sink.getvalue()


def hard_record(number, salt=0):
    state = (number * 2654435761 + salt * 40503) & 0xFFFFFFFF or 1
    body = bytearray()
    while len(body) < REC:
        state ^= (state << 13) & 0xFFFFFFFF
        state ^= state >> 17
        state ^= (state << 5) & 0xFFFFFFFF
        state &= 0xFFFFFFFF
        body += state.to_bytes(4, 'little')
    body[:4] = struct.pack('>I', number)
    return bytes(body[:REC])


class ShortReads:
    def __init__(self, data):
        self._buf = memoryview(data)
        self._pos = 0

    def read(self, size=-1):
        if size is None or size < 0:
            size = len(self._buf) - self._pos
        want = min(size, 4096)
        chunk = self._buf[self._pos:self._pos + want]
        self._pos += want
        return bytes(chunk)


class Poller(threading.Thread):
    def __init__(self, directory):
        super().__init__(daemon=True)
        self.directory = directory
        self.event = threading.Event()
        self.peak = 0

    def run(self):
        while not self.event.is_set():
            total = 0
            for root, _, files in os.walk(self.directory):
                for name in files:
                    try:
                        total += os.path.getsize(os.path.join(root, name))
                    except OSError:
                        pass
            self.peak = max(self.peak, total)
            time.sleep(0.0002)


def main():
    count = 192
    old_records = [(n, hard_record(n)) for n in range(1, count + 1)]
    old_plain = b''.join(d for _, d in old_records)
    cut = count - 40
    new_records = old_records[cut:] + [
        (n, hard_record(n, 999) if n == 8 else d) for n, d in old_records[:cut]
    ]
    new_plain = b''.join(d for _, d in new_records)
    old_gz, new_gz = gz(old_plain), gz(new_plain, mtime=1234)
    print(f'old plain {len(old_plain) / MI:.2f} MiB, '
          f'old gz {len(old_gz) / MI:.2f} MiB, new gz {len(new_gz) / MI:.2f} MiB')

    tracemalloc.start()
    base = tracemalloc.get_traced_memory()[1]
    patch, receipt = make_revision(ShortReads(old_gz), ShortReads(new_gz))
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    print(f'patch size {len(patch)} bytes (budget 131072)')
    print(f'make_revision heap peak increment: {(peak - base) / 1024:.1f} KiB')

    with tempfile.TemporaryDirectory() as root:
        dest_dir = os.path.join(root, 'd')
        os.makedirs(dest_dir)
        dest = os.path.join(dest_dir, 'out.bin')
        poller = Poller(dest_dir)
        poller.start()
        tracemalloc.start()
        base = tracemalloc.get_traced_memory()[1]
        install_revision(ShortReads(old_gz), patch, receipt, dest)
        peak = tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()
        poller.event.set()
        poller.join()
        ok = open(dest, 'rb').read() == new_plain
        print(f'install_revision heap peak increment: '
              f'{(peak - base) / 1024:.1f} KiB (budget 2048 KiB)')
        print(f'disk peak: {poller.peak / MI:.3f} MiB '
              f'(budget new_size + 1 MiB = '
              f'{(receipt["new_size"] + MI) / MI:.3f} MiB)')
        print(f'byte-exact new version: {ok}')
        print('leftovers:', [n for n in os.listdir(dest_dir)
                             if n.startswith('.gzip-revision')])


if __name__ == '__main__':
    main()
