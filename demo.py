from pathlib import Path
from tempfile import TemporaryDirectory

from gzip_members import InvalidMember, members
from sample import FIRST, SECOND, station_capture

with TemporaryDirectory() as temp:
    capture = Path(temp) / 'capture.gz'
    first, second = station_capture(FIRST), station_capture(SECOND)
    capture.write_bytes(first + second)
    with capture.open('rb') as stream:
        parsed = list(members(stream))
    assert [m.payload for m in parsed] == [FIRST, SECOND]
    print(f'Validated {len(parsed)} gzip members at offsets {[m.offset for m in parsed]}')
    capture.write_bytes(first + second[:-2])
    with capture.open('rb') as stream:
        decoded = members(stream)
        assert next(decoded).payload == FIRST
        try:
            next(decoded)
        except InvalidMember as exc:
            assert exc.number == 2 and exc.offset == len(first)
            print(f'First member retained; {exc}')
        else:
            raise AssertionError('truncated member was delivered')
