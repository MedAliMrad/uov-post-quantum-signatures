import random
import unittest

from uov_toy import Params, keygen, sign, verify
from uov_toy import linalg
from uov_toy.encoding import pack, unpack
from uov_toy.field import GF
from uov_toy.scheme import Signature


class FieldTests(unittest.TestCase):
    def test_field_axioms(self):
        for q in (16, 31):
            f = GF(q)
            for a in range(1, q):
                self.assertEqual(f.mul[a][f.inv[a]], 1)
            for a in range(q):
                self.assertEqual(f.add[a][f.neg[a]], 0)
                for b in range(q):
                    self.assertEqual(f.mul[a][b], f.mul[b][a])
                    for c in range(q):
                        self.assertEqual(f.mul[a][f.add[b][c]],
                                         f.add[f.mul[a][b]][f.mul[a][c]])
                        self.assertEqual(f.mul[f.mul[a][b]][c], f.mul[a][f.mul[b][c]])

    def test_known_values(self):
        self.assertEqual(GF(16).mul[3][7], 9)    # (x+1)(x^2+x+1) = x^3+1 -> 0b1001
        self.assertEqual(GF(16).add[5][3], 6)
        self.assertEqual(GF(31).mul[7][9], 1)
        self.assertEqual(GF(31).inv[7], 9)
        with self.assertRaises(ZeroDivisionError):
            GF(31).div(1, 0)


class LinalgTests(unittest.TestCase):
    def test_solve_random_systems(self):
        rng = random.Random(1)
        for q in (16, 31):
            gf = GF(q)
            solved = 0
            for _ in range(50):
                A = [[rng.randrange(q) for _ in range(5)] for _ in range(5)]
                x = [rng.randrange(q) for _ in range(5)]
                b = linalg.mat_vec(gf, A, x)
                got = linalg.solve(gf, A, b)
                if got is not None:
                    self.assertEqual(linalg.mat_vec(gf, A, got), b)
                    solved += 1
            self.assertGreater(solved, 25)

    def test_singular(self):
        self.assertIsNone(linalg.solve(GF(31), [[1, 2], [2, 4]], [1, 2]))


class EncodingTests(unittest.TestCase):
    def test_roundtrip_and_rejects(self):
        for q in (16, 31):
            gf = GF(q)
            v = [i % q for i in range(7)]
            self.assertEqual(unpack(gf, pack(gf, v), 7), v)
        with self.assertRaises(ValueError):
            unpack(GF(31), bytes([31]), 1)
        with self.assertRaises(ValueError):
            unpack(GF(16), bytes([0x1F]), 1)     # non-zero padding nibble


class SchemeTests(unittest.TestCase):
    CASES = [Params(16, 12, 6), Params(16, 20, 10), Params(31, 14, 8)]

    def test_public_private_consistency(self):
        rng = random.Random(7)
        for p in self.CASES:
            pk, sk = keygen(p, rng)
            for _ in range(10):
                x = [rng.randrange(p.q) for _ in range(p.n)]
                self.assertEqual(pk.evaluate(sk.T_inv(x)), sk.central(x))   # P(T^-1 x)=F(x)
                self.assertEqual(sk.T(sk.T_inv(x)), x)

    def test_oil_subspace_is_totally_isotropic(self):
        rng = random.Random(8)
        p = Params(16, 12, 6)
        pk, sk = keygen(p, rng)
        for vec in sk.oil_subspace():
            self.assertEqual(pk.evaluate(vec), [0] * p.m)

    def test_sign_verify_and_tamper(self):
        rng = random.Random(9)
        for p in self.CASES:
            pk, sk = keygen(p, rng)
            for i in range(10):
                msg = f"msg {i}".encode()
                sig = sign(sk, msg, rng)
                self.assertTrue(verify(pk, msg, sig))
                self.assertFalse(verify(pk, msg + b"x", sig))
                s = list(sig.s)
                s[i % p.n] = (s[i % p.n] + 1) % p.q
                self.assertFalse(verify(pk, msg, Signature(tuple(s), sig.salt)))
                self.assertFalse(verify(pk, msg, Signature(sig.s, b"\0" * 16)))

    def test_wrong_key_rejects(self):
        rng = random.Random(10)
        p = Params(16, 12, 6)
        pk1, sk1 = keygen(p, rng)
        pk2, _ = keygen(p, rng)
        self.assertFalse(verify(pk2, b"m", sign(sk1, b"m", rng)))

    def test_malformed_signature_returns_false(self):
        pk, sk = keygen(Params(16, 12, 6), random.Random(11))
        self.assertFalse(verify(pk, b"m", Signature((1, 2, 3), b"\0" * 16)))
        self.assertFalse(verify(pk, b"m", Signature(tuple([99] * 18), b"\0" * 16)))

    def test_serialisation_roundtrip(self):
        rng = random.Random(12)
        p = Params(31, 14, 8)
        pk, sk = keygen(p, rng)
        sig = sign(sk, b"hello", rng)
        sig2 = Signature.from_bytes(p, sig.to_bytes(p))
        self.assertTrue(verify(pk, b"hello", sig2))

    def test_param_validation(self):
        with self.assertRaises(ValueError):
            Params(17, 12, 6)
        with self.assertRaises(ValueError):
            Params(16, 5, 3)             # outside assignment ranges
        Params(16, 5, 3, strict=False)   # allowed for experiments


if __name__ == "__main__":
    unittest.main()