"""CRC-64/XZ (ECMA-182) used by Tencent COS as ``x-cos-hash-crc64ecma``.

The reflected polynomial is 0xC96C5795D7870F42 (the bit-reversed form of
0x42F0E1EBA9EA3693), initial value 0xFFFFFFFFFFFFFFFF and final XOR
0xFFFFFFFFFFFFFFFF (CRC-64/XZ).  This matches Go's ``hash/crc64`` ECMA table
used by the official COS SDKs.  The check value for ``b"123456789"`` is
``0x995DC9BBDF1939FA``.
"""

from __future__ import annotations

import struct

_POLY = 0xC96C5795D7870F42
_MASK = 0xFFFFFFFFFFFFFFFF
_XOR_OUT = 0xFFFFFFFFFFFFFFFF


def _make_tables():
    base = []
    for index in range(256):
        crc = index
        for _ in range(8):
            if crc & 1:
                crc = (crc >> 1) ^ _POLY
            else:
                crc >>= 1
        base.append(crc & _MASK)
    tables = [base]
    for _ in range(7):
        previous = tables[-1]
        tables.append([(value >> 8) ^ base[value & 0xFF] for value in previous])
    return tables


_TABLES = _make_tables()
_T0, _T1, _T2, _T3, _T4, _T5, _T6, _T7 = _TABLES
_UNPACK_Q = struct.Struct("<Q").unpack_from


class Crc64:
    """Incremental CRC-64/XZ calculator."""

    __slots__ = ("_crc",)

    def __init__(self):
        self._crc = _MASK

    def update(self, data):
        """Feed ``data`` (bytes-like). Returns self for chaining."""
        view = memoryview(data)
        if not view:
            return self
        crc = self._crc
        size = len(view)
        offset = 0
        # Slicing-by-8: eight input bytes per iteration, low byte first.
        limit = size - (size % 8)
        if limit:
            raw = view.cast("B")
            while offset < limit:
                word = _UNPACK_Q(raw, offset)[0] ^ crc
                crc = (
                    _T7[word & 0xFF]
                    ^ _T6[(word >> 8) & 0xFF]
                    ^ _T5[(word >> 16) & 0xFF]
                    ^ _T4[(word >> 24) & 0xFF]
                    ^ _T3[(word >> 32) & 0xFF]
                    ^ _T2[(word >> 40) & 0xFF]
                    ^ _T1[(word >> 48) & 0xFF]
                    ^ _T0[(word >> 56) & 0xFF]
                )
                offset += 8
        for byte in view[offset:]:
            crc = _T0[(crc ^ byte) & 0xFF] ^ (crc >> 8)
        self._crc = crc & _MASK
        return self

    def digest(self):
        """Return the unsigned 64-bit checksum as an int."""
        return (self._crc ^ _XOR_OUT) & _MASK

    def value(self):
        return self.digest()

    def hexdigest(self):
        """Return the decimal string COS uses in its CRC64 header."""
        return str(self.digest())


def crc64(data):
    """Return the CRC-64/XZ checksum of ``data`` as an int."""
    return Crc64().update(data).digest()
