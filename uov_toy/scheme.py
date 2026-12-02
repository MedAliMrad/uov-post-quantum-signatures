"""Simplified UOV signature scheme (Tasks 2-4).  EDUCATIONAL ONLY.

Notation: v vinegar vars, o oil vars, m = o equations, n = v + o variables.

Secret central map F_k(x) = x^T F_k x with F_k = [[F1_k, F2_k], [0, 0]]
    (no oil*oil monomials  =>  linear in the oil variables once vinegar is fixed).
Secret change of variables T = [[I, O], [0, I]],  O a random v x o matrix.
    The oil subspace is O_sub = T^{-1}({0} x GF(q)^o) = {(-O y, y)}.
Public map P(s) = F(T s)   (coefficients: P_k = T^T F_k T, folded to upper-triangular).
Signature s = T^{-1} x where F(x) = H(salt || message).
"""
from __future__ import annotations

import hashlib
import hmac
import random
from dataclasses import dataclass
from typing import List, Optional, Sequence, Tuple

from . import linalg
from .encoding import pack, unpack
from .field import GF, dot, get_field

SALT_LEN = 16
DOMAIN = b"UOV-TOY-v1"
MAX_SIGN_ATTEMPTS = 1000


class SigningError(RuntimeError):
    """Raised if no non-singular vinegar assignment is found."""


@dataclass(frozen=True)
class Params:
    q: int = 16
    v: int = 12
    o: int = 6
    strict: bool = True  # enforce the assignment's ranges (disable only for unit tests)

    def __post_init__(self) -> None:
        if self.q not in GF.SUPPORTED:
            raise ValueError("q must be 16 or 31")
        if self.strict and not (6 <= self.o <= 10 and 12 <= self.v <= 20):
            raise ValueError("assignment requires 6<=o<=10 and 12<=v<=20")
        if self.o < 1 or self.v < 1:
            raise ValueError("v and o must be positive")

    @property
    def m(self) -> int:
        return self.o

    @property
    def n(self) -> int:
        return self.v + self.o

    @property
    def gf(self) -> GF:
        return get_field(self.q)


def _tri_indices(n: int) -> List[Tuple[int, int]]:
    return [(i, j) for i in range(n) for j in range(i, n)]


def hash_to_field(params: Params, salt: bytes, msg: bytes) -> List[int]:
    """Hash to m field elements (domain-separated SHAKE256, rejection sampling => unbiased)."""
    gf, need = params.gf, params.m
    length = 4 * need + 16
    while True:
        raw = hashlib.shake_256(DOMAIN + salt + msg).digest(length)
        if gf.q == 16:
            out = [x for b in raw for x in (b >> 4, b & 15)]
        else:
            out = [b % 31 for b in raw if b < 248]  # 248 = 8*31: no modulo bias
        if len(out) >= need:
            return out[:need]
        length *= 2


@dataclass(frozen=True)
class PublicKey:
    params: Params
    coeffs: Tuple[Tuple[int, ...], ...]  # m rows, each n(n+1)/2 coefficients (i<=j order)

    def evaluate(self, s: Sequence[int]) -> List[int]:
        gf = self.params.gf
        monomials = [gf.mul[s[i]][s[j]] for i, j in _tri_indices(self.params.n)]
        return [dot(gf, c, monomials) for c in self.coeffs]

    def to_bytes(self) -> bytes:
        return pack(self.params.gf, [c for row in self.coeffs for c in row])


@dataclass(frozen=True)
class SecretKey:
    params: Params
    F1: Tuple[Tuple[Tuple[int, ...], ...], ...]  # m x (v x v), upper-triangular (vv terms)
    F2: Tuple[Tuple[Tuple[int, ...], ...], ...]  # m x (v x o)                 (vo terms)
    O: Tuple[Tuple[int, ...], ...]               # v x o

    def central(self, x: Sequence[int]) -> List[int]:
        """Evaluate the secret central map F at x (used for testing)."""
        p, gf = self.params, self.params.gf
        xv, xo = x[:p.v], x[p.v:]
        out = []
        for k in range(p.m):
            acc = 0
            for i in range(p.v):
                acc = gf.add[acc][gf.mul[xv[i]][dot(gf, self.F1[k][i], xv)]]
                acc = gf.add[acc][gf.mul[xv[i]][dot(gf, self.F2[k][i], xo)]]
            out.append(acc)
        return out

    def T(self, s: Sequence[int]) -> List[int]:
        """x = T s : x_v = s_v + O s_o,  x_o = s_o."""
        p, gf = self.params, self.params.gf
        sv, so = s[:p.v], s[p.v:]
        return [gf.add[sv[i]][dot(gf, self.O[i], so)] for i in range(p.v)] + list(so)

    def T_inv(self, x: Sequence[int]) -> List[int]:
        """s = T^{-1} x : s_v = x_v - O x_o,  s_o = x_o."""
        p, gf = self.params, self.params.gf
        xv, xo = x[:p.v], x[p.v:]
        return [gf.sub(xv[i], dot(gf, self.O[i], xo)) for i in range(p.v)] + list(xo)

    def oil_subspace(self) -> List[List[int]]:
        """Basis of the secret oil subspace: the vectors (-O e_j, e_j)."""
        p, gf = self.params, self.params.gf
        return [[gf.neg[self.O[i][j]] for i in range(p.v)]
                + [int(k == j) for k in range(p.o)] for j in range(p.o)]

    def to_bytes(self) -> bytes:
        flat = [e for k in range(self.params.m) for row in self.F1[k] for e in row]
        flat += [e for k in range(self.params.m) for row in self.F2[k] for e in row]
        flat += [e for row in self.O for e in row]
        return pack(self.params.gf, flat)


@dataclass(frozen=True)
class Signature:
    s: Tuple[int, ...]
    salt: bytes
    attempts: int = 1  # diagnostic only, not serialised

    def to_bytes(self, params: Params) -> bytes:
        return self.salt + pack(params.gf, self.s)

    @classmethod
    def from_bytes(cls, params: Params, data: bytes) -> "Signature":
        salt, body = data[:SALT_LEN], data[SALT_LEN:]
        return cls(tuple(unpack(params.gf, body, params.n)), salt)


def keygen(params: Params, rng: Optional[random.Random] = None) -> Tuple[PublicKey, SecretKey]:
    """Task 2. Pass a seeded random.Random only for reproducible tests."""
    rng = rng or random.SystemRandom()
    gf, v, o, m, n = params.gf, params.v, params.o, params.m, params.n
    r = lambda: rng.randrange(gf.q)

    F1 = tuple(tuple(tuple(r() if j >= i else 0 for j in range(v)) for i in range(v))
               for _ in range(m))
    F2 = tuple(tuple(tuple(r() for _ in range(o)) for _ in range(v)) for _ in range(m))
    O = tuple(tuple(r() for _ in range(o)) for _ in range(v))
    sk = SecretKey(params, F1, F2, O)

    T = linalg.identity(n)
    for i in range(v):
        for j in range(o):
            T[i][v + j] = O[i][j]
    Tt = linalg.transpose(T)

    coeffs = []
    for k in range(m):
        Fk = [[0] * n for _ in range(n)]            # assemble full upper-triangular F_k
        for i in range(v):
            for j in range(v):
                Fk[i][j] = F1[k][i][j]
            for j in range(o):
                Fk[i][v + j] = F2[k][i][j]
        Q = linalg.mat_mul(gf, linalg.mat_mul(gf, Tt, Fk), T)   # P_k = T^T F_k T
        coeffs.append(tuple(Q[i][i] if i == j else gf.add[Q[i][j]][Q[j][i]]
                            for i, j in _tri_indices(n)))        # fold to upper-tri
    return PublicKey(params, tuple(coeffs)), sk


def sign(sk: SecretKey, msg: bytes, rng: Optional[random.Random] = None) -> Signature:
    """Task 3."""
    rng = rng or random.SystemRandom()
    p = sk.params
    gf, v, o, m = p.gf, p.v, p.o, p.m
    salt = rng.randbytes(SALT_LEN)          # fresh salt per signature
    target = hash_to_field(p, salt, msg)

    for attempt in range(1, MAX_SIGN_ATTEMPTS + 1):
        xv = [rng.randrange(gf.q) for _ in range(v)]           # random vinegar values
        L, rhs = [], []
        for k in range(m):
            const = 0                                           # vinegar*vinegar part
            for i in range(v):
                const = gf.add[const][gf.mul[xv[i]][dot(gf, sk.F1[k][i], xv)]]
            # coefficient of oil variable j: sum_i F2[k][i][j] * xv[i]
            L.append([dot(gf, [sk.F2[k][i][j] for i in range(v)], xv) for j in range(o)])
            rhs.append(gf.sub(target[k], const))
        xo = linalg.solve(gf, L, rhs)
        if xo is None:
            continue                                            # singular: new vinegar
        x = xv + xo
        return Signature(tuple(sk.T_inv(x)), salt, attempt)
    raise SigningError("no invertible vinegar assignment found")


def verify(pk: PublicKey, msg: bytes, sig: Signature) -> bool:
    """Task 4. Never raises on malformed input; returns False."""
    p = pk.params
    if len(sig.s) != p.n or len(sig.salt) != SALT_LEN:
        return False
    if any(not isinstance(e, int) or not 0 <= e < p.q for e in sig.s):
        return False
    got = bytes(pk.evaluate(sig.s))
    want = bytes(hash_to_field(p, sig.salt, msg))
    return hmac.compare_digest(got, want)