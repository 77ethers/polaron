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


RE_ED25519_L = bytes([
    0xED, 0xD3, 0xF5, 0x5C, 0x1A, 0x63, 0x12, 0x58,
    0xD6, 0x9C, 0xF7, 0xA2, 0xDE, 0xF9, 0xDE, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
])
ALL_SCHEMES = (Polaron128f, Polaron128s, Hybrid128f, Hybrid128s)


def _add_ed25519_l_to_s(sig: bytes) -> bytes:
    buf = bytearray(sig)
    carry = 0
    for i in range(32):
        total = buf[32 + i] + RE_ED25519_L[i] + carry
        buf[32 + i] = total & 0xFF
        carry = total >> 8
    return bytes(buf)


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

                # Corrupt Polaron PK half only
                pk_pq_bad = bytearray(pk)
                pk_pq_bad[40] ^= 0x01
                self.assertFalse(scheme.verify(bytes(pk_pq_bad), msg, sig))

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

    def test_invalid_lengths_and_types_all_schemes(self):
        msg = b"length and type boundary checks"
        bad_types = ("not-bytes", 12345, [1, 2, 3], object())

        for scheme in ALL_SCHEMES:
            pk, sk = scheme.keygen(seed=bytes(range(32)))
            sig = scheme.sign(sk, msg, deterministic=True)
            self.assertTrue(scheme.verify(pk, msg, sig))

            # seed: empty, len-1, len+1 -> ValueError; bad types -> TypeError
            for bad_seed in (b"", b"\x00" * (scheme.SK_BYTES - 1), b"\x00" * (scheme.SK_BYTES + 1)):
                with self.assertRaises(ValueError):
                    scheme.keygen(seed=bad_seed)
            for bad in bad_types:
                with self.assertRaises(TypeError):
                    scheme.keygen(seed=bad)

            # sk: empty, len-1, len+1 -> ValueError; bad types -> TypeError
            for bad_sk in (b"", b"\x00" * (scheme.SK_BYTES - 1), b"\x00" * (scheme.SK_BYTES + 1)):
                with self.assertRaises(ValueError):
                    scheme.sign(bad_sk, msg)
            for bad in (*bad_types, None):
                with self.assertRaises(TypeError):
                    scheme.sign(bad, msg)
                with self.assertRaises(TypeError):
                    scheme.sign(sk, bad)

            # opt_rand: empty, len-1, len+1 -> ValueError; bad types -> TypeError
            for bad_rand in (b"", b"\x00" * 31, b"\x00" * 33):
                with self.assertRaises(ValueError):
                    scheme.sign(sk, msg, opt_rand=bad_rand)
            for bad in bad_types:
                with self.assertRaises(TypeError):
                    scheme.sign(sk, msg, opt_rand=bad)
            with self.assertRaises(ValueError):
                scheme.sign(sk, msg, opt_rand=b"\x00" * 32, deterministic=True)

            # verify: pk & sig empty, len-1, len+1 -> False cleanly
            for bad_pk in (b"", pk[:-1], pk + b"\x00"):
                self.assertFalse(scheme.verify(bad_pk, msg, sig))
            for bad_sig in (b"", sig[:-1], sig + b"\x00"):
                self.assertFalse(scheme.verify(pk, msg, bad_sig))

            # verify: bad types -> TypeError
            for bad in (*bad_types, None):
                with self.assertRaises(TypeError):
                    scheme.verify(bad, msg, sig)
                with self.assertRaises(TypeError):
                    scheme.verify(pk, bad, sig)
                with self.assertRaises(TypeError):
                    scheme.verify(pk, msg, bad)

            # Non-zero-offset memoryview slices across all buffer arguments
            padded_seed = b"SEED" + sk + b"TAIL"
            padded_msg = b"MSG" + msg + b"END"
            padded_rand = b"RND" + bytes(range(32, 64)) + b"XYZ"
            mv_pk, mv_sk = scheme.keygen(seed=memoryview(padded_seed)[4 : 4 + scheme.SK_BYTES])
            self.assertEqual(mv_pk, pk)
            mv_sig = scheme.sign(
                memoryview(padded_seed)[4 : 4 + scheme.SK_BYTES],
                memoryview(padded_msg)[3 : 3 + len(msg)],
                opt_rand=memoryview(padded_rand)[3:35],
            )
            padded_pk = b"PK" + mv_pk + b"!"
            padded_sig = b"SG" + mv_sig + b"!"
            self.assertTrue(
                scheme.verify(
                    memoryview(padded_pk)[2 : 2 + scheme.PK_BYTES],
                    memoryview(padded_msg)[3 : 3 + len(msg)],
                    memoryview(padded_sig)[2 : 2 + scheme.SIG_BYTES],
                )
            )

    def test_64kib_large_message_all_schemes(self):
        large = bytes(((i * 37 + 13) & 0xFF) for i in range(65536))
        tampered = bytearray(large)
        tampered[32768] ^= 0x01
        tampered_bytes = bytes(tampered)

        for scheme in ALL_SCHEMES:
            pk, sk = scheme.keygen()
            sig = scheme.sign(sk, large)
            self.assertTrue(scheme.verify(pk, large, sig))
            self.assertFalse(scheme.verify(pk, tampered_bytes, sig))

    def test_malleability_stripping_and_hybrid_adversarial(self):
        seed = bytes([0x6B] * 32)
        msg = b"malleability, canonical encoding, and stripping resistance"

        # Standalone Polaron-128f: non-canonical F_251 byte (253, 251, 255) in sig & PK
        pk_f, sk_f = Polaron128f.keygen(seed=seed)
        sig_f = Polaron128f.sign(sk_f, msg, deterministic=True)
        self.assertTrue(Polaron128f.verify(pk_f, msg, sig_f))
        for off, val in ((96, 253), (1608, 251), (1626, 255)):
            bad = bytearray(sig_f)
            bad[off] = val
            self.assertFalse(Polaron128f.verify(pk_f, msg, bytes(bad)))
        bad_pk_f = bytearray(pk_f)
        bad_pk_f[32] = 253
        self.assertFalse(Polaron128f.verify(bytes(bad_pk_f), msg, sig_f))

        # Hybrid128f and Hybrid128s adversarial suite
        for hybrid, standalone, is_128f in (
            (Hybrid128f, Polaron128f, True),
            (Hybrid128s, Polaron128s, False),
        ):
            pk, sk = hybrid.keygen(seed=seed)
            sig = hybrid.sign(sk, msg, deterministic=True)
            self.assertTrue(hybrid.verify(pk, msg, sig))

            # Hybrid PQ PK half tamper (pk[40] ^= 1) & Ed25519 PK half tamper (pk[0] ^= 1)
            pk_pq_bad = bytearray(pk)
            pk_pq_bad[40] ^= 0x01
            self.assertFalse(hybrid.verify(bytes(pk_pq_bad), msg, sig))
            pk_ed_bad = bytearray(pk)
            pk_ed_bad[0] ^= 0x01
            self.assertFalse(hybrid.verify(bytes(pk_ed_bad), msg, sig))

            # Length-stripped signatures rejected
            self.assertFalse(hybrid.verify(pk, msg, sig[:64]))
            self.assertFalse(hybrid.verify(pk, msg, sig[64:]))

            # Cryptographic stripping: PQ half must NOT verify under standalone scheme
            self.assertFalse(standalone.verify(pk[32:], msg, sig[64:]))

            # Standalone signature padded into hybrid slot must NOT verify
            _, st_sk = standalone.keygen(seed=seed)
            st_sig = standalone.sign(st_sk, msg, deterministic=True)
            self.assertFalse(hybrid.verify(pk, msg, b"\x00" * 64 + st_sig))

            # Non-canonical Ed25519 scalar S + L must be rejected
            self.assertFalse(hybrid.verify(pk, msg, _add_ed25519_l_to_s(sig)))

            # Non-canonical F_251 byte in Hybrid128f PQ sig half & PK half
            if is_128f:
                for off, val in ((64 + 96, 253), (64 + 1608, 251), (64 + 1626, 255)):
                    bad = bytearray(sig)
                    bad[off] = val
                    self.assertFalse(hybrid.verify(pk, msg, bytes(bad)))
                bad_hpk = bytearray(pk)
                bad_hpk[64] = 253
                self.assertFalse(hybrid.verify(bytes(bad_hpk), msg, sig))

    def test_multithreaded_gil_release(self):
        shared_keys = [sch.keygen(seed=bytes([(i + 1) & 0xFF] * 32)) for i, sch in enumerate(ALL_SCHEMES)]

        def worker(idx: int) -> bool:
            s_idx = idx % len(ALL_SCHEMES)
            sch = ALL_SCHEMES[s_idx]
            shared_pk, shared_sk = shared_keys[s_idx]
            msg = f"concurrent worker {idx} on {sch.name}".encode()

            # 1. Shared keypair concurrent sign & verify (+ tamper rejection)
            shared_sig = sch.sign(shared_sk, msg)
            if not sch.verify(shared_pk, msg, shared_sig):
                return False
            bad = bytearray(shared_sig)
            bad[-1] ^= 0x01
            if sch.verify(shared_pk, msg, bytes(bad)):
                return False

            # 2. Per-worker fresh keygen + sign + verify
            seed = bytes([(idx * 17 + j) & 0xFF for j in range(32)])
            pk, sk = sch.keygen(seed=seed)
            sig = sch.sign(sk, msg)
            return sch.verify(pk, msg, sig)

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(worker, range(32)))
        self.assertEqual(results, [True] * 32)


if __name__ == "__main__":
    unittest.main(verbosity=2)
