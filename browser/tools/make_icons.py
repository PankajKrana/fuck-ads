#!/usr/bin/env python3
"""Deterministically generate the extension icons with the standard library."""
from pathlib import Path
import struct
import zlib

OUT = Path(__file__).resolve().parents[1] / 'common/icons'


def chunk(kind, data):
    return struct.pack('>I', len(data)) + kind + data + struct.pack('>I', zlib.crc32(kind + data))


def icon(size):
    """Red rounded square with a white diagonal bar (a 'no ads' mark)."""
    rows = []
    radius = size * 0.2
    bar = max(1.0, size * 0.09)
    for y in range(size):
        row = bytearray(b'\0')
        for x in range(size):
            cx, cy = x + 0.5, y + 0.5
            dx = max(radius - cx, 0, cx - (size - radius))
            dy = max(radius - cy, 0, cy - (size - radius))
            if dx * dx + dy * dy > radius * radius:
                row += b'\0\0\0\0'
            elif abs(cx - cy) <= bar and size * 0.2 < cx < size * 0.8:
                row += b'\xff\xff\xff\xff'
            else:
                row += b'\xd9\x2b\x2b\xff'
        rows.append(bytes(row))
    header = struct.pack('>IIBBBBB', size, size, 8, 6, 0, 0, 0)
    return (b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', header)
            + chunk(b'IDAT', zlib.compress(b''.join(rows), 9)) + chunk(b'IEND', b''))


if __name__ == '__main__':
    OUT.mkdir(exist_ok=True)
    for size in (16, 32, 48, 128):
        (OUT / f'{size}.png').write_bytes(icon(size))
    print('wrote browser/common/icons/{16,32,48,128}.png')
