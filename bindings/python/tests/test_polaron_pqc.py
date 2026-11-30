"""Comprehensive KAT, security, buffer-protocol, and concurrency tests for polaron-pqc."""

from __future__ import annotations

import json
import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import polaron_pqc
from polaron_pqc import Hybrid128f, Hybrid128s, Polaron128f, Polaron128s

REPO_ROOT = Path(__file__).resolve().parents[3]
KAT_DIR = REPO_ROOT / "test_vectors"
REF_PY_DIR = REPO_ROOT / "reference_py"


class TestPolaronPqcKats(unittest.TestCase):
    def _check_vectors(self, scheme, vectors, check_hybrid_split: bool = False):
        self.assertEqual(len(vectors), 3)
        for v in vectors:
            seed = bytes.fromhex(v["sk_seed_hex"])
            opt_rand = bytes.fromhex(v["opt_rand_hex"])
            expected_pk = bytes.fromhex(v["pk_hex"])
            msg = bytes.fromhex(v["msg_hex"])
            expected_sig = bytes.fromhex(v["sig_hex"])

            pk, sk = scheme.keygen(seed=seed)
            self.assertEqual(sk, seed)
            self.assertEqual(len(pk), scheme.PK_BYTES)
            self.assertEqual(pk, expected_pk)

            sig = scheme.sign(sk, msg, opt_rand=opt_rand)
            self.assertEqual(len(sig), scheme.SIG_BYTES)
            self.assertEqual(sig, expected_sig)
            self.assertTrue(scheme.verify(pk, msg, sig))

            # Tampered signature must fail
            bad_sig = bytearray(sig)
            bad_sig[len(bad_sig) // 2] ^= 0x01
            self.assertFalse(scheme.verify(pk, msg, bytes(bad_sig)))

            # Wrong message must fail
            self.assertFalse(scheme.verify(pk, msg + b"\x00", sig))

            # Truncated / wrong-length PK or Sig must return False cleanly
            self.assertFalse(scheme.verify(pk[:-1], msg, sig))
            self.assertFalse(scheme.verify(pk, msg, sig[:-1]))

            if check_hybrid_split:
                # Corrupt Ed25519 signature half only
                ed_bad = bytearray(sig)
                ed_bad[5] ^= 0x01
                self.assertFalse(scheme.verify(pk, msg, bytes(ed_bad)))

                # Corrupt Polaron signature half only
                pq_bad = bytearray(sig)
                pq_bad[64 + 17] ^= 0x01
                self.assertFalse(scheme.verify(pk, msg, bytes(pq_bad)))

                # Corrupt Ed25519 PK half only
                pk_bad = bytearray(pk)
                pk_bad[0] ^= 0x01
                self.assertFalse(scheme.verify(bytes(pk_bad), msg, sig))

    def test_polaron128f_kats(self):
        data = json.loads((KAT_DIR / "polaron128f_kat.json").read_text())
        self._check_vectors(Polaron128f, data["vectors"])

    def test_polaron128s_kats(self):
        data = json.loads((KAT_DIR / "polaron128s_kat.json").read_text())
        self._check_vectors(Polaron128s, data["vectors"])

    def test_hybrid_kats(self):
        data = json.loads((KAT_DIR / "polaron_hybrid_kat.json").read_text())
        self._check_vectors(Hybrid128f, data["ed25519_polaron128f"], check_hybrid_split=True)
        self._check_vectors(Hybrid128s, data["ed25519_polaron128s"], check_hybrid_split=True)

    def test_reference_py_cross_check(self):
        if str(REF_PY_DIR) not in sys.path:
            sys.path.insert(0, str(REF_PY_DIR))
        import polaron_128s
        import polaron_hybrid

        seed = bytes(range(32))
        opt_rand = bytes(range(32, 64))
        msg = b"native C extension == pure Python reference"

        pk_c, sk_c = Polaron128s.keygen(seed=seed)
        pk_py, sk_py = polaron_128s.keygen_seed(seed)
        self.assertEqual(pk_c, pk_py)
        self.assertEqual(sk_c, sk_py)
        self.assertEqual(
            Polaron128s.sign(sk_c, msg, opt_rand=opt_rand),
            polaron_128s.sign_hedged(sk_py, msg, opt_rand),
        )

        pk_hc, sk_hc = Hybrid128s.keygen(seed=seed)
        pk_hpy, sk_hpy = polaron_hybrid.hybrid_128s_keygen_seed(seed)
        self.assertEqual(pk_hc, pk_hpy)
        self.assertEqual(
            Hybrid128s.sign(sk_hc, msg, opt_rand=opt_rand),
            polaron_hybrid.hybrid_128s_sign_hedged(sk_hpy, msg, opt_rand),
        )

    def test_hedged_defaults_buffers_and_errors(self):
        pk, sk = polaron_pqc.keygen()
        self.assertEqual(len(pk), Hybrid128s.PK_BYTES)
        self.assertEqual(len(sk), Hybrid128s.SK_BYTES)

        # Hedged signing uses OS CSPRNG -> two signatures over same msg differ and both verify
        sig1 = polaron_pqc.sign(sk, b"hedged default")
        sig2 = polaron_pqc.sign(sk, b"hedged default")
        self.assertNotEqual(sig1, sig2)
        self.assertTrue(polaron_pqc.verify(pk, b"hedged default", sig1))
        self.assertTrue(polaron_pqc.verify(pk, b"hedged default", sig2))

        # Deterministic mode
        d1 = Hybrid128s.sign(sk, b"det", deterministic=True)
        d2 = Hybrid128s.sign(sk, b"det", deterministic=True)
        self.assertEqual(d1, d2)
        self.assertTrue(Hybrid128s.verify(pk, b"det", d1))

        # Buffer protocol (bytearray / memoryview) + empty message
        sig_empty = Polaron128s.sign(bytearray(sk), memoryview(b""), deterministic=True)
        pk_s, _ = Polaron128s.keygen(seed=memoryview(sk))
        self.assertTrue(Polaron128s.verify(memoryview(pk_s), bytearray(b""), memoryview(sig_empty)))

        # Strict length / argument validation
        with self.assertRaises(ValueError):
            Polaron128s.keygen(seed=b"short")
        with self.assertRaises(ValueError):
            Polaron128s.sign(b"short", b"msg")
        with self.assertRaises(ValueError):
            Polaron128s.sign(sk, b"msg", opt_rand=b"short")
        with self.assertRaises(ValueError):
            Polaron128s.sign(sk, b"msg", opt_rand=b"\x00" * 32, deterministic=True)

    def test_multithreaded_gil_release(self):
        schemes = [Polaron128f, Polaron128s, Hybrid128f, Hybrid128s]

        def worker(idx: int) -> bool:
            sch = schemes[idx % len(schemes)]
            seed = bytes([(idx * 17 + j) & 0xFF for j in range(32)])
            msg = f"concurrent worker {idx}".encode()
            pk, sk = sch.keygen(seed=seed)
            sig = sch.sign(sk, msg)
            return sch.verify(pk, msg, sig)

        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(worker, range(8)))
        self.assertEqual(results, [True] * 8)


if __name__ == "__main__":
    unittest.main(verbosity=2)
