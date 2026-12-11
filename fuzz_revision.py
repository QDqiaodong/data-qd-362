"""Randomized round-trip property checks for make_revision/install_revision."""
import gzip
import hashlib
import io
import os
import random
import struct
import tempfile

from gzip_members import (
    REVISION_PATCH_BUDGET,
    REVISION_RECORD_SIZE,
    InvalidRevision,
    RevisionTooLarge,
    WrongRevisionBase,
    install_revision,
    make_revision,
)

REC = REVISION_RECORD_SIZE


def gz(payload, **kwargs):
    sink = io.BytesIO()
    opts = dict(mode='wb', fileobj=sink, mtime=0, filename='f.csv')
    opts.update(kwargs)
    with gzip.GzipFile(**opts) as archive:
        archive.write(payload)
    return sink.getvalue()


def rec(number, rng):
    return struct.pack('>I', number) + os.urandom(REC - 4)


class OneByteReads:
    """Blocking stream that answers only small, varying short reads."""

    PATTERN = (1, 3, 7, 16, 4096)

    def __init__(self, data):
        self.data = data
        self.pos = 0
        self.i = 0

    def read(self, size=-1):
        if self.pos >= len(self.data):
            return b''
        want = min(size if size and size > 0 else len(self.data),
                   self.PATTERN[self.i % len(self.PATTERN)])
        self.i += 1
        chunk = self.data[self.pos:self.pos + want]
        self.pos += want
        return chunk


def main():
    rng = random.Random(20261211)
    with tempfile.TemporaryDirectory() as root:
        for trial in range(40):
            old_n = rng.randint(1, 24)
            old_numbers = rng.sample(range(1, 300), old_n)
            old_recs = {n: rec(n, rng) for n in old_numbers}
            old_plain = b''.join(old_recs[n] for n in old_numbers)

            choices = ['reorder', 'add', 'rewrite', 'multi-change', 'same']
            if old_n >= 2:
                choices.append('delete')
            mode = rng.choice(choices)
            new_numbers = list(old_numbers)
            new_recs = dict(old_recs)
            if mode == 'reorder':
                rng.shuffle(new_numbers)
            elif mode == 'delete':
                drop = rng.sample(new_numbers,
                                  rng.randint(1, len(new_numbers) - 1))
                for n in drop:
                    new_numbers.remove(n)
            elif mode == 'add':
                candidates = [n for n in range(1, 300) if n not in old_recs]
                pick = rng.choice(candidates)
                new_recs[pick] = rec(pick, rng)
                new_numbers.insert(rng.randrange(len(new_numbers) + 1), pick)
            elif mode == 'rewrite':
                pick = rng.choice(new_numbers)
                new_recs[pick] = rec(pick, rng)
            elif mode == 'multi-change':
                picks = rng.sample(old_numbers, min(2, len(old_numbers)))
                for pick in picks:
                    new_recs[pick] = rec(pick, rng)
            new_plain = b''.join(new_recs[n] for n in new_numbers)

            old_gz = gz(old_plain, compresslevel=rng.choice([1, 6, 9]),
                        mtime=rng.randrange(1000))
            new_gz = gz(new_plain, compresslevel=rng.choice([1, 6, 9]),
                        mtime=rng.randrange(1000))

            changed = sum(
                1 for n in new_numbers
                if n not in old_recs or old_recs[n] != new_recs[n])
            try:
                patch, receipt = make_revision(
                    OneByteReads(old_gz), OneByteReads(new_gz))
            except RevisionTooLarge:
                assert changed > 1, (trial, mode, changed)
                continue
            assert changed <= 1, (trial, mode, changed)
            assert len(patch) <= REVISION_PATCH_BUDGET
            assert receipt['old_sha256'] == hashlib.sha256(old_plain).hexdigest()
            assert receipt['new_sha256'] == hashlib.sha256(new_plain).hexdigest()
            assert receipt['new_size'] == len(new_plain)

            dest = os.path.join(root, f'out-{trial}.bin')
            # Alternate the old encoding on install.
            install_gz = gz(old_plain, compresslevel=rng.choice([1, 9]),
                           mtime=rng.randrange(1000),
                           filename=None if trial % 2 else 'other.csv')
            install_revision(OneByteReads(install_gz), patch, receipt, dest)
            assert open(dest, 'rb').read() == new_plain, trial
            os.unlink(dest)

            # Wrong base (a single flipped byte in one old record, still valid gz).
            wrong = bytearray(old_plain)
            wrong[10] ^= 0x01
            keep = os.path.join(root, f'keep-{trial}.bin')
            open(keep, 'wb').write(b'KEEP')
            try:
                install_revision(OneByteReads(gz(bytes(wrong))), patch,
                                 receipt, keep)
                raise AssertionError('expected WrongRevisionBase')
            except WrongRevisionBase:
                pass
            assert open(keep, 'rb').read() == b'KEEP'
            os.unlink(keep)

        print('40 randomized round trips OK')


if __name__ == '__main__':
    main()
