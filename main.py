#!/usr/bin/env python3
"""The fridge at 3 a.m.: one picture, secret night life.

Validates the fixed entry.png beside this file (a complete
PNG, at most 1024 per side and 1 MiB) and copies it byte
for byte into the output directory. The leftovers hold
their meeting; the milk stands guard; the cake denies
everything. Deterministic, standard library, no network.
Revised after gate check: chunk CRCs and scanlines verified.
"""

import os
import struct
import zlib
from pathlib import Path

LIMIT_BYTES = 1024 * 1024
LIMIT_SIDE = 1024
SIGNATURE = b"\x89PNG\r\n\x1a\n"


def inspect_png(data):
    """Walk the chunks: CRCs, IHDR bounds, inflated scanlines."""
    if len(data) < 33 or not data.startswith(SIGNATURE):
        raise ValueError("entry.png is not a PNG file")
    if struct.unpack(">I", data[8:12])[0] != 13 or data[12:16] != b"IHDR":
        raise ValueError("entry.png does not open with a 13-byte IHDR")
    width, height = struct.unpack(">II", data[16:24])
    if not (1 <= width <= LIMIT_SIDE and 1 <= height <= LIMIT_SIDE):
        raise ValueError(f"entry.png is {width}x{height}, side limit {LIMIT_SIDE}")
    bit_depth, color_type = data[24], data[25]
    channels = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}.get(color_type)
    if channels is None or bit_depth not in (1, 2, 4, 8, 16):
        raise ValueError(f"odd PNG layout: depth {bit_depth}, type {color_type}")
    offset, idat = 8, []
    while True:
        if offset + 12 > len(data):
            raise ValueError("entry.png ends inside a chunk header")
        length = struct.unpack(">I", data[offset:offset + 4])[0]
        kind = data[offset + 4:offset + 8]
        end = offset + 12 + length
        if end > len(data):
            raise ValueError("entry.png ends inside a chunk body")
        stored_crc = struct.unpack(">I", data[end - 4:end])[0]
        if stored_crc != zlib.crc32(data[offset + 4:end - 4]) & 0xFFFFFFFF:
            raise ValueError(f"chunk {kind!r} fails its CRC32 check")
        if kind == b"IDAT":
            idat.append(data[offset + 8:end - 4])
        offset = end
        if kind == b"IEND":
            break
    if offset != len(data):
        raise ValueError("entry.png carries trailing bytes after IEND")
    if not idat:
        raise ValueError("entry.png contains no IDAT image data")
    row_bytes = 1 + (width * channels * bit_depth + 7) // 8
    raw = zlib.decompress(b"".join(idat))
    if len(raw) != row_bytes * height:
        raise ValueError(f"inflated {len(raw)} bytes, expected {row_bytes * height}")
    return width, height


def main():
    picture = (Path(__file__).parent / "entry.png").read_bytes()
    if len(picture) > LIMIT_BYTES:
        raise ValueError(f"entry.png is {len(picture)} bytes, over 1 MiB")
    width, height = inspect_png(picture)
    out = Path(os.environ.get("MAKEFUN_OUTPUT_DIR", "/output"))
    out.mkdir(parents=True, exist_ok=True)
    target = out / "entry.png"
    target.write_bytes(picture)
    if target.read_bytes() != picture:
        raise ValueError("the written entry.png differs from the source")
    print(f"fridge door opened: {target} ({width}x{height}, {len(picture)} bytes)")


if __name__ == "__main__":
    main()
