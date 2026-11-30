"""Generate deterministic Known Answer Tests (KATs) for Polaron-128f."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from polaron_128f import PK_BYTES, SIG_BYTES, SK_BYTES, keygen_seed, sign_hedged, verify


def main() -> None:
    vectors = []
    messages = [
        b"",
        b"Polaron: Post-Quantum Cryptography inspired by Anisotropic Crystals",
        b"Transfer 1.25 BTC to pq1qpolaron128f_0xdeadbeef",
    ]
    for idx, msg in enumerate(messages):
        sk_seed = hashlib.sha3_256(f"POLARON-KAT-SK-{idx}".encode()).digest()
        opt_rand = bytes(32) if idx < 2 else hashlib.sha3_256(b"POLARON-KAT-HEDGED").digest()
        pk, sk = keygen_seed(sk_seed)
        sig = sign_hedged(sk, msg, opt_rand)
        assert len(pk) == PK_BYTES and len(sk) == SK_BYTES and len(sig) == SIG_BYTES
        assert verify(pk, msg, sig), f"KAT {idx} failed verification!"

        vectors.append(
            {
                "id": idx,
                "sk_seed_hex": sk.hex(),
                "opt_rand_hex": opt_rand.hex(),
                "pk_hex": pk.hex(),
                "msg_hex": msg.hex(),
                "sig_sha3_256_hex": hashlib.sha3_256(sig).hexdigest(),
                "sig_hex": sig.hex(),
            }
        )

    out_path = Path(__file__).resolve().parent.parent / "test_vectors" / "polaron128f_kat.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps({"algorithm": "Polaron-128f-v0.1", "vectors": vectors}, indent=2) + "\n")
    print(f"Wrote {len(vectors)} verified KAT vectors to {out_path}")
    for v in vectors:
        print(f"  KAT[{v['id']}]: pk={v['pk_hex'][:24]}... sig_sha3={v['sig_sha3_256_hex'][:24]}...")


if __name__ == "__main__":
    main()
