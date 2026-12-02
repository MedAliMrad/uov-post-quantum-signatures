"""Byte (de)serialisation of field-element vectors, so sizes are *measured*."""
from __future__ import annotations

from typing import List, Sequence

from .field import GF


def pack(gf: GF, elems: Sequence[int]) -> bytes:
    if any(not 0 <= e < gf.q for e in elems):
        raise ValueError("element out of range")
    if gf.q == 31:
        return bytes(elems)
    padded = list(elems) + [0] * (len(elems) % 2)  # GF(16): two nibbles per byte
    return bytes((padded[i] << 4) | padded[i + 1] for i in range(0, len(padded), 2))


def unpack(gf: GF, data: bytes, count: int) -> List[int]:
    if gf.q == 31:
        if len(data) != count:
            raise ValueError("bad length")
        out = list(data)
    else:
        if len(data) != (count + 1) // 2:
            raise ValueError("bad length")
        out = [n for b in data for n in (b >> 4, b & 15)]
        if any(out[count:]):
            raise ValueError("non-zero padding")  # reject malleable encodings
        out = out[:count]
    if any(e >= gf.q for e in out):
        raise ValueError("element out of range")
    return out