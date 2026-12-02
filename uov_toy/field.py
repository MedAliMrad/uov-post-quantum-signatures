"""Finite fields GF(16) and GF(31) implemented with lookup tables (Task 1)."""
from __future__ import annotations

from functools import lru_cache
from typing import Sequence

_GF16_MODULUS = 0x13  # x^4 + x + 1, irreducible over GF(2)


class GF:
    """GF(q) for q in {16, 31}. Elements are ints in range(q).

    All operations are table lookups: add[a][b], mul[a][b], neg[a], inv[a].
    NOTE: table lookups are data-dependent memory accesses, so this is NOT
    constant-time. Fine for a teaching tool, unacceptable in production.
    """

    SUPPORTED = (16, 31)

    def __init__(self, q: int) -> None:
        if q not in self.SUPPORTED:
            raise ValueError(f"q must be one of {self.SUPPORTED}, got {q}")
        self.q = q
        self.add = [[0] * q for _ in range(q)]
        self.mul = [[0] * q for _ in range(q)]
        self.neg = [0] * q
        self.inv = [0] * q
        self._build_tables()

    def _build_tables(self) -> None:
        q = self.q
        if q == 16:
            for a in range(q):
                self.neg[a] = a  # characteristic 2: -a == a
                for b in range(q):
                    self.add[a][b] = a ^ b
                    self.mul[a][b] = self._gf16_mul(a, b)
        else:
            for a in range(q):
                self.neg[a] = (-a) % q
                for b in range(q):
                    self.add[a][b] = (a + b) % q
                    self.mul[a][b] = (a * b) % q
        for a in range(1, q):
            for b in range(1, q):
                if self.mul[a][b] == 1:
                    self.inv[a] = b
                    break
        assert all(self.inv[a] for a in range(1, q)), "not a field"

    @staticmethod
    def _gf16_mul(a: int, b: int) -> int:
        """Shift-and-add multiplication modulo x^4 + x + 1 (used once, to fill the table)."""
        r = 0
        while b:
            if b & 1:
                r ^= a
            a <<= 1
            if a & 0x10:
                a ^= _GF16_MODULUS
            b >>= 1
        return r

    def sub(self, a: int, b: int) -> int:
        return self.add[a][self.neg[b]]

    def div(self, a: int, b: int) -> int:
        if b == 0:
            raise ZeroDivisionError("division by zero in GF(q)")
        return self.mul[a][self.inv[b]]


@lru_cache(maxsize=None)
def get_field(q: int) -> GF:
    """Tables are immutable after construction, so one instance per q is shared."""
    return GF(q)


def dot(gf: GF, u: Sequence[int], w: Sequence[int]) -> int:
    s, add, mul = 0, gf.add, gf.mul
    for a, b in zip(u, w):
        s = add[s][mul[a][b]]
    return s