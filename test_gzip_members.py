import gzip
from io import BytesIO
import unittest

from gzip_members import InvalidMember, members
from sample import FIRST, SECOND, station_capture


class ShortReads(BytesIO):
    def read(self, size=-1):
        return super().read(min(size, 1))


class MembersTests(unittest.TestCase):
    def test_independent_member_content_and_offsets_under_short_reads(self):
        first = station_capture(FIRST)
        second = station_capture(SECOND)
        stream = first + second
        parsed = list(members(ShortReads(stream)))
        self.assertEqual(gzip.decompress(stream), FIRST + SECOND)
        self.assertEqual([(m.number, m.offset, m.compressed_size, m.payload) for m in parsed],
                         [(1, 0, len(first), FIRST), (2, len(first), len(second), SECOND)])

    def test_late_crc_does_not_deliver_bad_member(self):
        first = station_capture(FIRST)
        second = bytearray(station_capture(SECOND))
        second[-8] ^= 1
        parsed = members(BytesIO(first + second))
        self.assertEqual(next(parsed).payload, FIRST)
        with self.assertRaisesRegex(InvalidMember, 'invalid gzip data or trailer') as caught:
            next(parsed)
        self.assertEqual((caught.exception.number, caught.exception.offset), (2, len(first)))
        self.assertEqual(next(members(BytesIO(station_capture(SECOND)))).payload, SECOND)

    def test_empty_member_is_distinct_from_eof(self):
        self.assertEqual(list(members(BytesIO(b''))), [])
        self.assertEqual(next(members(BytesIO(station_capture(b'')), max_output=0)).payload, b'')

    def test_budget_rejects_before_yield_and_accepts_exact_limits(self):
        data = station_capture(SECOND)
        good, = members(BytesIO(data), max_compressed=len(data), max_output=len(SECOND))
        self.assertEqual(good.payload, SECOND)
        with self.assertRaisesRegex(InvalidMember, 'compressed size limit'):
            next(members(BytesIO(data), max_compressed=len(data) - 1))
        with self.assertRaisesRegex(InvalidMember, 'output size limit'):
            next(members(BytesIO(station_capture(b'R' * (1 << 19))), max_output=128))

    def test_every_nonempty_prefix_of_single_member_is_rejected(self):
        data = station_capture(SECOND)
        for prefix in range(1, len(data)):
            with self.subTest(prefix=prefix), self.assertRaises(InvalidMember):
                list(members(BytesIO(data[:prefix])))
        with self.assertRaises(InvalidMember):
            list(members(BytesIO(data + b'extra')))
