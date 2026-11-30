#!/usr/bin/env python3
"""
Export self-contained PQClean-style clean C99 directories for Polaron-128f and Polaron-128s.

Produces standard NIST / PQClean layout under `--out <dir>`:
  <out>/crypto_sign/polaron-128f/clean/{api.h, sign.c, Makefile, ...}
  <out>/crypto_sign/polaron-128s/clean/{api.h, sign.c, Makefile, ...}

Run with `--verify` to compile both exported clean implementations with
strict `-std=c99 -O3 -Wall -Wextra -Werror -Wpedantic` and verify exact KAT
reproducibility + attached `crypto_sign` / `crypto_sign_open` roundtrips.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
C_ROOT = REPO_ROOT / "c"
KAT_DIR = REPO_ROOT / "test_vectors"

SCHEMES = {
    "polaron-128f": {
        "algname": "Polaron-128f",
        "prefix": "PQCLEAN_POLARON128F_CLEAN",
        "sk_bytes": 32,
        "pk_bytes": 88,
        "sig_bytes": 4363,
        "c_prefix": "polaron128f",
        "srcs": [
            "cpu_features.c",
            "keccak.c",
            "keccak_x4.c",
            "polaron_arith.c",
            "polaron128f.c",
        ],
        "hdrs": [
            "cpu_features.h",
            "ct_verify.h",
            "keccak.h",
            "keccak_x4.h",
            "polaron_arith.h",
        ],
        "kat_file": "polaron128f_kat.json",
    },
    "polaron-128s": {
        "algname": "Polaron-128s",
        "prefix": "PQCLEAN_POLARON128S_CLEAN",
        "sk_bytes": 32,
        "pk_bytes": 64,
        "sig_bytes": 3955,
        "c_prefix": "polaron128s",
        "srcs": [
            "cpu_features.c",
            "keccak.c",
            "keccak_x4.c",
            "aes128.c",
            "gf2_136.c",
            "polaron128s.c",
        ],
        "hdrs": [
            "cpu_features.h",
            "ct_verify.h",
            "keccak.h",
            "keccak_x4.h",
            "aes128.h",
            "gf2_136.h",
        ],
        "kat_file": "polaron128s_kat.json",
    },
}


def render_api_h(cfg: dict) -> str:
    p = cfg["prefix"]
    return f"""#ifndef {p}_API_H
#define {p}_API_H

#include <stddef.h>
#include <stdint.h>

#define {p}_CRYPTO_SECRETKEYBYTES {cfg['sk_bytes']}
#define {p}_CRYPTO_PUBLICKEYBYTES {cfg['pk_bytes']}
#define {p}_CRYPTO_BYTES {cfg['sig_bytes']}
#define {p}_CRYPTO_ALGNAME "{cfg['algname']}"

int {p}_crypto_sign_keypair(uint8_t *pk, uint8_t *sk);

int {p}_crypto_sign_signature(
    uint8_t *sig, size_t *siglen,
    const uint8_t *m, size_t mlen,
    const uint8_t *sk
);

int {p}_crypto_sign_verify(
    const uint8_t *sig, size_t siglen,
    const uint8_t *m, size_t mlen,
    const uint8_t *pk
);

int {p}_crypto_sign(
    uint8_t *sm, size_t *smlen,
    const uint8_t *m, size_t mlen,
    const uint8_t *sk
);

int {p}_crypto_sign_open(
    uint8_t *m, size_t *mlen,
    const uint8_t *sm, size_t smlen,
    const uint8_t *pk
);

#endif /* {p}_API_H */
"""


def render_sign_c(cfg: dict) -> str:
    p = cfg["prefix"]
    cp = cfg["c_prefix"]
    # polaron_zeroize is defined in polaron128f.c; for standalone polaron-128s clean
    # export, provide a local polaron_zeroize definition so polaron-128s compiles standalone.
    zeroize_impl = ""
    if cp == "polaron128s":
        zeroize_impl = """
void polaron_zeroize(void *ptr, size_t len) {
    volatile uint8_t *vp = (volatile uint8_t *)ptr;
    while (len--) {
        *vp++ = 0;
    }
}
"""
    return f"""/* PQClean-compatible clean C99 wrapper for {cfg['algname']}. */

#include "api.h"
#include "polaron.h"
#include "randombytes.h"
#include <string.h>
{zeroize_impl}
int {p}_crypto_sign_keypair(uint8_t *pk, uint8_t *sk) {{
    uint8_t seed[{cfg['sk_bytes']}];
    randombytes(seed, sizeof(seed));
    int rc = {cp}_keygen_seed(pk, sk, seed);
    polaron_zeroize(seed, sizeof(seed));
    return rc;
}}

int {p}_crypto_sign_signature(
    uint8_t *sig, size_t *siglen,
    const uint8_t *m, size_t mlen,
    const uint8_t *sk
) {{
    uint8_t opt_rand[32];
    randombytes(opt_rand, sizeof(opt_rand));
    int rc = {cp}_sign_hedged(sig, m, mlen, sk, opt_rand);
    polaron_zeroize(opt_rand, sizeof(opt_rand));
    if (rc == 0 && siglen != NULL) {{
        *siglen = {p}_CRYPTO_BYTES;
    }}
    return rc;
}}

int {p}_crypto_sign_verify(
    const uint8_t *sig, size_t siglen,
    const uint8_t *m, size_t mlen,
    const uint8_t *pk
) {{
    if (siglen != {p}_CRYPTO_BYTES) {{
        return -1;
    }}
    return {cp}_verify(sig, m, mlen, pk);
}}

int {p}_crypto_sign(
    uint8_t *sm, size_t *smlen,
    const uint8_t *m, size_t mlen,
    const uint8_t *sk
) {{
    size_t siglen = 0;
    int rc = {p}_crypto_sign_signature(sm, &siglen, m, mlen, sk);
    if (rc != 0) {{
        return rc;
    }}
    if (mlen > 0) {{
        memmove(sm + siglen, m, mlen);
    }}
    if (smlen != NULL) {{
        *smlen = siglen + mlen;
    }}
    return 0;
}}

int {p}_crypto_sign_open(
    uint8_t *m, size_t *mlen,
    const uint8_t *sm, size_t smlen,
    const uint8_t *pk
) {{
    if (smlen < {p}_CRYPTO_BYTES) {{
        return -1;
    }}
    size_t msg_len = smlen - {p}_CRYPTO_BYTES;
    if ({p}_crypto_sign_verify(sm, {p}_CRYPTO_BYTES, sm + {p}_CRYPTO_BYTES, msg_len, pk) != 0) {{
        return -1;
    }}
    if (msg_len > 0) {{
        memmove(m, sm + {p}_CRYPTO_BYTES, msg_len);
    }}
    if (mlen != NULL) {{
        *mlen = msg_len;
    }}
    return 0;
}}
"""


def render_makefile(slug: str, cfg: dict) -> str:
    sources = " ".join(cfg["srcs"] + ["sign.c"])
    headers = " ".join(["api.h", "polaron.h", "randombytes.h"] + cfg["hdrs"])
    lib = f"lib{slug}_clean.a"
    return f"""CC ?= cc
AR ?= ar
CFLAGS ?= -std=c99 -O3 -Wall -Wextra -Werror -Wpedantic
CPPFLAGS += -DPOLARON_NO_SIMD -I.

LIB = {lib}
SOURCES = {sources}
HEADERS = {headers}
OBJECTS = $(SOURCES:.c=.o)

.PHONY: all clean

all: $(LIB)

%.o: %.c $(HEADERS)
\t$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

$(LIB): $(OBJECTS)
\t$(AR) rcs $@ $^

clean:
\trm -f $(OBJECTS) $(LIB)
"""


def export_scheme(out_root: Path, slug: str, cfg: dict) -> Path:
    dest = out_root / "crypto_sign" / slug / "clean"
    dest.mkdir(parents=True, exist_ok=True)

    shutil.copy2(C_ROOT / "include" / "polaron.h", dest / "polaron.h")
    for fn in cfg["srcs"] + cfg["hdrs"]:
        shutil.copy2(C_ROOT / "src" / fn, dest / fn)

    (dest / "randombytes.h").write_text(
        "#ifndef PQCLEAN_RANDOMBYTES_H\n"
        "#define PQCLEAN_RANDOMBYTES_H\n"
        "#include <stddef.h>\n"
        "#include <stdint.h>\n"
        "int randombytes(uint8_t *out, size_t outlen);\n"
        "#endif\n"
    )
    (dest / "api.h").write_text(render_api_h(cfg))
    (dest / "sign.c").write_text(render_sign_c(cfg))
    (dest / "Makefile").write_text(render_makefile(slug, cfg))
    return dest


def verify_export(dest: Path, slug: str, cfg: dict) -> None:
    p = cfg["prefix"]
    kat = json.loads((KAT_DIR / cfg["kat_file"]).read_text())["vectors"][0]
    seed_hex = kat["sk_seed_hex"]
    rand_hex = kat["opt_rand_hex"]
    pk_hex = kat["pk_hex"]
    msg_hex = kat["msg_hex"]
    sig_hex = kat["sig_hex"]

    def to_c_arr(hx: str) -> str:
        bs = bytes.fromhex(hx)
        return ", ".join(f"0x{b:02x}" for b in bs) if bs else "0x00"

    msg_len = len(bytes.fromhex(msg_hex))

    harness = f"""#include "api.h"
#include "randombytes.h"
#include <stdio.h>
#include <string.h>

static const uint8_t SEED[32] = {{ {to_c_arr(seed_hex)} }};
static const uint8_t RAND[32] = {{ {to_c_arr(rand_hex)} }};
static const uint8_t EXP_PK[{cfg['pk_bytes']}] = {{ {to_c_arr(pk_hex)} }};
static const uint8_t MSG[{max(1, msg_len)}] = {{ {to_c_arr(msg_hex)} }};
static const uint8_t EXP_SIG[{cfg['sig_bytes']}] = {{ {to_c_arr(sig_hex)} }};
static int call_no = 0;

int randombytes(uint8_t *out, size_t outlen) {{
    if (outlen != 32) return -1;
    memcpy(out, (call_no++ == 0) ? SEED : RAND, 32);
    return 0;
}}

int main(void) {{
    uint8_t pk[{p}_CRYPTO_PUBLICKEYBYTES];
    uint8_t sk[{p}_CRYPTO_SECRETKEYBYTES];
    uint8_t sm[{p}_CRYPTO_BYTES + {max(1, msg_len)}];
    uint8_t opened[{max(1, msg_len)}];
    size_t smlen = 0, mlen = 0;

    if ({p}_crypto_sign_keypair(pk, sk) != 0) return 1;
    if (memcmp(pk, EXP_PK, sizeof(pk)) != 0) return 2;

    if ({p}_crypto_sign(sm, &smlen, MSG, {msg_len}, sk) != 0) return 3;
    if (smlen != {p}_CRYPTO_BYTES + {msg_len}) return 4;
    if (memcmp(sm, EXP_SIG, {p}_CRYPTO_BYTES) != 0) return 5;

    if ({p}_crypto_sign_open(opened, &mlen, sm, smlen, pk) != 0) return 6;
    if (mlen != {msg_len}) return 7;
    if ({msg_len} > 0 && memcmp(opened, MSG, {msg_len}) != 0) return 8;

    sm[10] ^= 0x01;
    if ({p}_crypto_sign_open(opened, &mlen, sm, smlen, pk) == 0) return 9;

    printf("[PASS] PQClean clean export %s: KAT[0] + crypto_sign/open + tamper OK\\n",
           {p}_CRYPTO_ALGNAME);
    return 0;
}}
"""
    subprocess.run(["make", "-C", str(dest), "all"], check=True)
    test_c = dest / "_test_pqclean.c"
    test_bin = dest / "_test_pqclean"
    test_c.write_text(harness)
    subprocess.run(
        [
            "cc",
            "-std=c99",
            "-O3",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-Wpedantic",
            f"-I{dest}",
            str(test_c),
            str(dest / f"lib{slug}_clean.a"),
            "-o",
            str(test_bin),
        ],
        check=True,
    )
    subprocess.run([str(test_bin)], check=True)


def main() -> None:
    parser = argparse.ArgumentParser(description="Export and optionally verify PQClean clean directories.")
    parser.add_argument("--out", type=Path, default=None, help="Output directory (temp dir if omitted with --verify)")
    parser.add_argument("--verify", action="store_true", help="Compile and verify exported PQClean packages against KATs")
    args = parser.parse_args()

    if args.out is not None:
        out_root = args.out.resolve()
        for slug, cfg in SCHEMES.items():
            dest = export_scheme(out_root, slug, cfg)
            print(f"Exported {slug} -> {dest}")
            if args.verify:
                verify_export(dest, slug, cfg)
    else:
        with tempfile.TemporaryDirectory(prefix="polaron_pqclean_") as td:
            out_root = Path(td)
            for slug, cfg in SCHEMES.items():
                dest = export_scheme(out_root, slug, cfg)
                if args.verify:
                    verify_export(dest, slug, cfg)


if __name__ == "__main__":
    main()
