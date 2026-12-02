"""Linear algebra over GF(q) (Task 1)."""
from __future__ import annotations

from typing import List, Optional, Sequence

from .field import GF, dot

Matrix = List[List[int]]


def mat_vec(gf: GF, A: Sequence[Sequence[int]], x: Sequence[int]) -> List[int]:
    return [dot(gf, row, x) for row in A]


def mat_mul(gf: GF, A: Sequence[Sequence[int]], B: Sequence[Sequence[int]]) -> Matrix:
    cols = list(zip(*B))
    return [[dot(gf, row, col) for col in cols] for row in A]


def transpose(A: Sequence[Sequence[int]]) -> Matrix:
    return [list(r) for r in zip(*A)]


def identity(n: int) -> Matrix:
    return [[1 if i == j else 0 for j in range(n)] for i in range(n)]


def solve(gf: GF, A: Sequence[Sequence[int]], b: Sequence[int]) -> Optional[List[int]]:
    """Solve A x = b for square A by Gauss-Jordan elimination.

    Returns None if A is singular (the signer then retries with new vinegar).
    Inputs are not modified.
    """
    n = len(A)
    if any(len(r) != n for r in A) or len(b) != n:
        raise ValueError("solve() needs a square system")
    M = [list(A[i]) + [b[i]] for i in range(n)]
    for c in range(n):
        pivot = next((r for r in range(c, n) if M[r][c]), None)
        if pivot is None:
            return None
        M[c], M[pivot] = M[pivot], M[c]
        inv = gf.inv[M[c][c]]
        M[c] = [gf.mul[inv][e] for e in M[c]]
        for r in range(n):
            if r != c and M[r][c]:
                f = M[r][c]
                M[r] = [gf.sub(M[r][j], gf.mul[f][M[c][j]]) for j in range(n + 1)]
    return [M[i][n] for i in range(n)]