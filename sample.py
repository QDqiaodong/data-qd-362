"""Synthetic station readings in separate standard gzip members."""
import gzip
from io import BytesIO

FIRST = b'alpha,18\nalpha,19\n'
SECOND = b'bravo,24\n'


def station_capture(payload):
    sink = BytesIO()
    with gzip.GzipFile(filename='station.csv', fileobj=sink, mode='wb', mtime=0) as archive:
        archive.write(payload)
    return sink.getvalue()
