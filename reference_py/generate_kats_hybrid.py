"""Generate deterministic Known Answer Tests (KATs) for Ed25519 + Polaron Hybrids."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from polaron_hybrid import (
    HYBRID_128F_PK_BYTES,
    HYBRID_128F_SIG_BYTES,
    HYBRID_128F_SK_BYTES,
    HYBRID_128S_PK_BYTES,
    HYBRID_128S_SIG_BYTES,
    HYBRID_128S_SK_BYTES,
    _self_test_rfc8032,
    hybrid_128f_keygen_seed,
    hybrid_128f_sign_hedged,
    hybrid_128f_verify,
    hybrid_128s_keygen_seed,
    hybrid_128s_sign_hedged,
    hybrid_128s_verify,
)


def main() -> None:
    _self_test_rfc8032()

    vectors_128f = []
    vectors_128s = []
    messages = [
        b"",
        b"Ed25519 + Polaron Hybrid Composite: Classical + Post-Quantum Security",
        b"Transfer 2.50 ETH to hybrid:ed25519+polaron_0xcafebabe",
    ]

    for idx, msg in enumerate(messages):
        sk_seed_f = hashlib.sha3_256(f"POLARON-HYBRID-128F-KAT-SK-{idx}".encode()).digest()
        opt_rand_f = (
            bytes(32) if idx < 2 else hashlib.sha3_256(b"POLARON-HYBRID-128F-KAT-HEDGED").digest()
        )
        pk_f, sk_f = hybrid_128f_keygen_seed(sk_seed_f)
        sig_f = hybrid_128f_sign_hedged(sk_f, msg, opt_rand_f)
        assert (
            len(pk_f) == HYBRID_128F_PK_BYTES
            and len(sk_f) == HYBRID_128F_SK_BYTES
            and len(sig_f) == HYBRID_128F_SIG_BYTES
        )
        assert hybrid_128f_verify(pk_f, msg, sig_f), f"Hybrid-128f KAT {idx} verify failed!"
        vectors_128f.append(
            {
                "id": idx,
                "scheme": "Ed25519+Polaron-128f",
                "sk_seed_hex": sk_f.hex(),
                "opt_rand_hex": opt_rand_f.hex(),
                "pk_hex": pk_f.hex(),
                "msg_hex": msg.hex(),
                "sig_sha3_256_hex": hashlib.sha3_256(sig_f).hexdigest(),
                "sig_hex": sig_f.hex(),
            }
        )

        sk_seed_s = hashlib.sha3_256(f"POLARON-HYBRID-128S-KAT-SK-{idx}".encode()).digest()
        opt_rand_s = (
            bytes(32) if idx < 2 else hashlib.sha3_256(b"POLARON-HYBRID-128S-KAT-HEDGED").digest()
        )
        pk_s, sk_s = hybrid_128s_keygen_seed(sk_seed_s)
        sig_s = hybrid_128s_sign_hedged(sk_s, msg, opt_rand_s)
        assert (
            len(pk_s) == HYBRID_128S_PK_BYTES
            and len(sk_s) == HYBRID_128S_SK_BYTES
            and len(sig_s) == HYBRID_128S_SIG_BYTES
        )
        assert hybrid_128s_verify(pk_s, msg, sig_s), f"Hybrid-128s KAT {idx} verify failed!"
        vectors_128s.append(
            {
                "id": idx,
                "scheme": "Ed25519+Polaron-128s",
                "sk_seed_hex": sk_s.hex(),
                "opt_rand_hex": opt_rand_s.hex(),
                "pk_hex": pk_s.hex(),
                "msg_hex": msg.hex(),
                "sig_sha3_256_hex": hashlib.sha3_256(sig_s).hexdigest(),
                "sig_hex": sig_s.hex(),
            }
        )

    out_path = Path(__file__).resolve().parent.parent / "test_vectors" / "polaron_hybrid_kat.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "algorithm": "Polaron-Hybrid-Ed25519-v1",
        "ed25519_polaron128f": vectors_128f,
        "ed25519_polaron128s": vectors_128s,
    }
    out_path.write_text(json.dumps(payload, indent=2) + "\n")
    print(
        f"Wrote {len(vectors_128f)} Ed25519+Polaron-128f and "
        f"{len(vectors_128s)} Ed25519+Polaron-128s KAT vectors to {out_path}"
    )
    for v in vectors_128f + vectors_128s:
        print(
            f"  [{v['scheme']}] KAT[{v['id']}]: "
            f"pk={v['pk_hex'][:24]}... sig_sha3={v['sig_sha3_256_hex'][:24]}..."
        )


if __name__ == "__main__":
    main()
