/*
 * End-to-end OpenSSL 3.0 EVP_PKEY integration, full KAT (3 vectors x 4 profiles),
 * and adversarial security test suite for polaron_provider.so.
 */

#include "polaron.h"

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/provider.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* RFC 8032 Ed25519 group order L (256-bit little-endian) */
static const uint8_t ED25519_L[32] = {
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
    0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10
};

static void add_ed25519_L_to_s(uint8_t sig[64]) {
    uint32_t carry = 0;
    for (size_t i = 0; i < 32U; i++) {
        uint32_t sum = (uint32_t)sig[32U + i] + (uint32_t)ED25519_L[i] + carry;
        sig[32U + i] = (uint8_t)(sum & 0xFFU);
        carry = sum >> 8;
    }
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static size_t hex_decode(uint8_t *out, const char *hex) {
    size_t n = strlen(hex) / 2U;
    for (size_t i = 0; i < n; i++) {
        out[i] = (uint8_t)((hex_val(hex[2U * i]) << 4) | hex_val(hex[2U * i + 1U]));
    }
    return n;
}

static int extract_field_in_range(
    const char *start, const char *end, const char *field_key, char *out, size_t out_cap
) {
    size_t klen = strlen(field_key);
    const char *p = start;
    while (p < end) {
        const char *fld = strstr(p, field_key);
        if (!fld || fld + klen > end) return -1;
        const char *colon = strchr(fld + klen, ':');
        if (!colon || colon >= end) return -1;
        const char *q1 = strchr(colon + 1, '"');
        if (!q1 || q1 >= end) return -1;
        const char *q2 = strchr(q1 + 1, '"');
        if (!q2 || q2 >= end) return -1;
        size_t len = (size_t)(q2 - (q1 + 1));
        if (len >= out_cap) return -1;
        memcpy(out, q1 + 1, len);
        out[len] = '\0';
        return 0;
    }
    return -1;
}

static char *read_entire_file(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return NULL;
    }
    long sz = ftell(f);
    if (sz < 0 || fseek(f, 0, SEEK_SET) != 0) {
        fclose(f);
        return NULL;
    }
    char *buf = (char *)malloc((size_t)sz + 1U);
    if (!buf) {
        fclose(f);
        return NULL;
    }
    if (fread(buf, 1U, (size_t)sz, f) != (size_t)sz) {
        free(buf);
        fclose(f);
        return NULL;
    }
    buf[sz] = '\0';
    fclose(f);
    return buf;
}

static EVP_PKEY *import_keypair_seed(
    OSSL_LIB_CTX *libctx, const char *alg_name, uint8_t *seed, size_t seed_len
) {
    EVP_PKEY_CTX *fctx = EVP_PKEY_CTX_new_from_name(libctx, alg_name, "provider=polaron");
    if (!fctx) return NULL;
    OSSL_PARAM params[] = {
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, seed, seed_len),
        OSSL_PARAM_END
    };
    EVP_PKEY *pkey = NULL;
    if (EVP_PKEY_fromdata_init(fctx) <= 0 ||
        EVP_PKEY_fromdata(fctx, &pkey, EVP_PKEY_KEYPAIR, params) <= 0) {
        EVP_PKEY_free(pkey);
        pkey = NULL;
    }
    EVP_PKEY_CTX_free(fctx);
    return pkey;
}

static EVP_PKEY *import_public_key(
    OSSL_LIB_CTX *libctx, const char *alg_name, uint8_t *pk, size_t pk_len
) {
    EVP_PKEY_CTX *fctx = EVP_PKEY_CTX_new_from_name(libctx, alg_name, "provider=polaron");
    if (!fctx) return NULL;
    OSSL_PARAM params[] = {
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, pk, pk_len),
        OSSL_PARAM_END
    };
    EVP_PKEY *pkey = NULL;
    if (EVP_PKEY_fromdata_init(fctx) <= 0 ||
        EVP_PKEY_fromdata(fctx, &pkey, EVP_PKEY_PUBLIC_KEY, params) <= 0) {
        EVP_PKEY_free(pkey);
        pkey = NULL;
    }
    EVP_PKEY_CTX_free(fctx);
    return pkey;
}

static int evp_verify_once(
    OSSL_LIB_CTX *libctx, EVP_PKEY *pkey,
    const uint8_t *sig, size_t sig_len,
    const uint8_t *msg, size_t msg_len
) {
    EVP_MD_CTX *vctx = EVP_MD_CTX_new();
    if (!vctx) return -1;
    int rc = -1;
    if (EVP_DigestVerifyInit_ex(vctx, NULL, NULL, libctx, "provider=polaron", pkey, NULL) > 0) {
        rc = EVP_DigestVerify(vctx, sig, sig_len, msg, msg_len);
    }
    EVP_MD_CTX_free(vctx);
    return rc;
}

static int verify_evp_profile(
    OSSL_LIB_CTX *libctx,
    const char *alg_name,
    size_t pk_bytes,
    size_t sig_bytes,
    int is_128f,
    int is_hybrid,
    const char *kat_path,
    const char *section_key
) {
    char *json = read_entire_file(kat_path);
    if (!json) {
        fprintf(stderr, "FAIL: cannot read %s\n", kat_path);
        return -1;
    }

    const char *sec = strstr(json, section_key);
    if (!sec) {
        fprintf(stderr, "FAIL: missing section %s in %s\n", section_key, kat_path);
        free(json);
        return -1;
    }
    const char *arr_start = strchr(sec + strlen(section_key), '[');
    if (!arr_start) {
        fprintf(stderr, "FAIL: missing '[' for %s\n", alg_name);
        free(json);
        return -1;
    }
    int bdepth = 0;
    const char *arr_end = NULL;
    for (const char *p = arr_start; *p != '\0'; p++) {
        if (*p == '[') {
            bdepth++;
        } else if (*p == ']') {
            bdepth--;
            if (bdepth == 0) {
                arr_end = p;
                break;
            }
        }
    }
    if (!arr_end) {
        fprintf(stderr, "FAIL: unclosed '[' for %s\n", alg_name);
        free(json);
        return -1;
    }

    int kat_count = 0;
    const char *cur = arr_start + 1;
    while (cur < arr_end) {
        const char *obj_start = strchr(cur, '{');
        if (!obj_start || obj_start >= arr_end) break;
        const char *obj_end = strchr(obj_start + 1, '}');
        if (!obj_end || obj_end >= arr_end) {
            fprintf(stderr, "FAIL: unclosed '{' in %s\n", alg_name);
            free(json);
            return -1;
        }

        char seed_hex[128], rand_hex[128], pk_hex[512], msg_hex[512], sig_hex[16384];
        if (extract_field_in_range(obj_start, obj_end, "\"sk_seed_hex\"", seed_hex, sizeof(seed_hex)) != 0 ||
            extract_field_in_range(obj_start, obj_end, "\"opt_rand_hex\"", rand_hex, sizeof(rand_hex)) != 0 ||
            extract_field_in_range(obj_start, obj_end, "\"pk_hex\"", pk_hex, sizeof(pk_hex)) != 0 ||
            extract_field_in_range(obj_start, obj_end, "\"msg_hex\"", msg_hex, sizeof(msg_hex)) != 0 ||
            extract_field_in_range(obj_start, obj_end, "\"sig_hex\"", sig_hex, sizeof(sig_hex)) != 0) {
            fprintf(stderr, "FAIL: parse KAT[%d] for %s\n", kat_count, alg_name);
            free(json);
            return -1;
        }

        uint8_t seed[32], opt_rand[32], exp_pk[128], msg[256], exp_sig[5000];
        if (hex_decode(seed, seed_hex) != 32U ||
            hex_decode(opt_rand, rand_hex) != 32U ||
            hex_decode(exp_pk, pk_hex) != pk_bytes ||
            hex_decode(exp_sig, sig_hex) != sig_bytes) {
            fprintf(stderr, "FAIL: KAT[%d] hex length mismatch for %s\n", kat_count, alg_name);
            free(json);
            return -1;
        }
        size_t msg_len = hex_decode(msg, msg_hex);

        /* 1. Import seed via EVP_PKEY_fromdata -> derives PK bit-for-bit */
        EVP_PKEY *pkey = import_keypair_seed(libctx, alg_name, seed, sizeof(seed));
        if (!pkey) {
            fprintf(stderr, "FAIL: %s KAT[%d] EVP_PKEY_fromdata\n", alg_name, kat_count);
            free(json);
            return -1;
        }

        uint8_t got_pk[128];
        size_t got_pk_len = 0;
        if (EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY, got_pk, sizeof(got_pk), &got_pk_len) <= 0 ||
            got_pk_len != pk_bytes || memcmp(got_pk, exp_pk, pk_bytes) != 0) {
            fprintf(stderr, "FAIL: %s KAT[%d] PK mismatch\n", alg_name, kat_count);
            EVP_PKEY_free(pkey);
            free(json);
            return -1;
        }

        /* 2. Sign via EVP_DigestSign with KAT opt-rand -> bit-for-bit match */
        EVP_MD_CTX *sctx = EVP_MD_CTX_new();
        OSSL_PARAM sign_params[] = {
            OSSL_PARAM_octet_string("opt-rand", opt_rand, sizeof(opt_rand)),
            OSSL_PARAM_END
        };
        uint8_t got_sig[5000];
        size_t got_sig_len = sizeof(got_sig);
        if (!sctx ||
            EVP_DigestSignInit_ex(sctx, NULL, NULL, libctx, "provider=polaron", pkey, sign_params) <= 0 ||
            EVP_DigestSign(sctx, got_sig, &got_sig_len, msg, msg_len) <= 0) {
            fprintf(stderr, "FAIL: %s KAT[%d] EVP_DigestSign\n", alg_name, kat_count);
            EVP_MD_CTX_free(sctx);
            EVP_PKEY_free(pkey);
            free(json);
            return -1;
        }
        EVP_MD_CTX_free(sctx);

        if (got_sig_len != sig_bytes || memcmp(got_sig, exp_sig, sig_bytes) != 0) {
            fprintf(stderr, "FAIL: %s KAT[%d] signature mismatch vs KAT\n", alg_name, kat_count);
            EVP_PKEY_free(pkey);
            free(json);
            return -1;
        }

        /* 3. Verify valid KAT via both keypair and public-only key */
        if (evp_verify_once(libctx, pkey, got_sig, got_sig_len, msg, msg_len) != 1) {
            fprintf(stderr, "FAIL: %s KAT[%d] verify rejected valid sig\n", alg_name, kat_count);
            EVP_PKEY_free(pkey);
            free(json);
            return -1;
        }

        EVP_PKEY *pub_only = import_public_key(libctx, alg_name, exp_pk, pk_bytes);
        if (!pub_only || evp_verify_once(libctx, pub_only, got_sig, got_sig_len, msg, msg_len) != 1) {
            fprintf(stderr, "FAIL: %s KAT[%d] public-only verify failed\n", alg_name, kat_count);
            EVP_PKEY_free(pub_only);
            EVP_PKEY_free(pkey);
            free(json);
            return -1;
        }
        EVP_PKEY_free(pub_only);

        /* 4. Wrong message must reject */
        uint8_t wrong_msg[260];
        if (msg_len > 0) memcpy(wrong_msg, msg, msg_len);
        wrong_msg[msg_len] = 0xFF;
        if (evp_verify_once(libctx, pkey, got_sig, got_sig_len, wrong_msg, msg_len + 1U) == 1) {
            fprintf(stderr, "FAIL: %s KAT[%d] accepted wrong message\n", alg_name, kat_count);
            EVP_PKEY_free(pkey);
            free(json);
            return -1;
        }

        /* 5. Signature tamper (both Ed25519 half and PQ half for hybrids) */
        uint8_t bad_sig[5000];
        memcpy(bad_sig, got_sig, sig_bytes);
        bad_sig[10] ^= 0x01;
        if (evp_verify_once(libctx, pkey, bad_sig, sig_bytes, msg, msg_len) == 1) {
            fprintf(stderr, "FAIL: %s KAT[%d] accepted sig tamper at byte 10\n", alg_name, kat_count);
            EVP_PKEY_free(pkey);
            free(json);
            return -1;
        }

        memcpy(bad_sig, got_sig, sig_bytes);
        bad_sig[(is_hybrid ? 64U : 0U) + 20U] ^= 0x01;
        if (evp_verify_once(libctx, pkey, bad_sig, sig_bytes, msg, msg_len) == 1) {
            fprintf(stderr, "FAIL: %s KAT[%d] accepted PQ half sig tamper\n", alg_name, kat_count);
            EVP_PKEY_free(pkey);
            free(json);
            return -1;
        }

        memcpy(bad_sig, got_sig, sig_bytes);
        bad_sig[sig_bytes - 1U] ^= 0x80;
        if (evp_verify_once(libctx, pkey, bad_sig, sig_bytes, msg, msg_len) == 1) {
            fprintf(stderr, "FAIL: %s KAT[%d] accepted tail sig tamper\n", alg_name, kat_count);
            EVP_PKEY_free(pkey);
            free(json);
            return -1;
        }

        /* 6. Wrong public key (both Ed25519 half and PQ half) */
        {
            uint8_t bad_pk[128];
            memcpy(bad_pk, exp_pk, pk_bytes);
            bad_pk[0] ^= 0x01;
            EVP_PKEY *bad_pkey = import_public_key(libctx, alg_name, bad_pk, pk_bytes);
            if (!bad_pkey || evp_verify_once(libctx, bad_pkey, got_sig, sig_bytes, msg, msg_len) == 1) {
                fprintf(stderr, "FAIL: %s KAT[%d] accepted tampered PK[0]\n", alg_name, kat_count);
                EVP_PKEY_free(bad_pkey);
                EVP_PKEY_free(pkey);
                free(json);
                return -1;
            }
            EVP_PKEY_free(bad_pkey);

            memcpy(bad_pk, exp_pk, pk_bytes);
            bad_pk[40] ^= 0x01; /* PQ half for hybrids (offset 32+8) & conductivity half for standalone */
            bad_pkey = import_public_key(libctx, alg_name, bad_pk, pk_bytes);
            if (!bad_pkey || evp_verify_once(libctx, bad_pkey, got_sig, sig_bytes, msg, msg_len) == 1) {
                fprintf(stderr, "FAIL: %s KAT[%d] accepted tampered PK[40] (PQ half)\n", alg_name, kat_count);
                EVP_PKEY_free(bad_pkey);
                EVP_PKEY_free(pkey);
                free(json);
                return -1;
            }
            EVP_PKEY_free(bad_pkey);
        }

        /* 7. Non-canonical F_251 bytes in 128f signatures (delta_0, u_tilde, A1_tilde) */
        if (is_128f) {
            size_t pq_off = is_hybrid ? 64U : 0U;
            const size_t offsets[3] = { 96U, 1608U, 1626U };
            const uint8_t bad_vals[3] = { 253U, 251U, 255U };
            for (size_t i = 0; i < 3U; i++) {
                memcpy(bad_sig, got_sig, sig_bytes);
                bad_sig[pq_off + offsets[i]] = bad_vals[i];
                if (evp_verify_once(libctx, pkey, bad_sig, sig_bytes, msg, msg_len) == 1) {
                    fprintf(stderr, "FAIL: %s KAT[%d] accepted non-canonical F_251 byte %u at +%zu\n",
                            alg_name, kat_count, bad_vals[i], pq_off + offsets[i]);
                    EVP_PKEY_free(pkey);
                    free(json);
                    return -1;
                }
            }
        }

        /* 8. Non-canonical Ed25519 scalar S + L in hybrid signatures */
        if (is_hybrid) {
            memcpy(bad_sig, got_sig, sig_bytes);
            add_ed25519_L_to_s(bad_sig);
            if (evp_verify_once(libctx, pkey, bad_sig, sig_bytes, msg, msg_len) == 1) {
                fprintf(stderr, "FAIL: %s KAT[%d] accepted non-canonical Ed25519 S+L\n", alg_name, kat_count);
                EVP_PKEY_free(pkey);
                free(json);
                return -1;
            }
        }

        EVP_PKEY_free(pkey);
        kat_count++;
        cur = obj_end + 1;
    }
    free(json);

    if (kat_count != 3) {
        fprintf(stderr, "FAIL: %s expected 3 KAT vectors, parsed %d\n", alg_name, kat_count);
        return -1;
    }

    /* =====================================================================
     * Profile-level adversarial & API misuse tests
     * ===================================================================== */

    /* A. Fresh random EVP_PKEY_generate + hedged signing (two sigs must differ) */
    EVP_PKEY_CTX *gctx = EVP_PKEY_CTX_new_from_name(libctx, alg_name, "provider=polaron");
    EVP_PKEY *rkey = NULL;
    if (!gctx || EVP_PKEY_keygen_init(gctx) <= 0 || EVP_PKEY_generate(gctx, &rkey) <= 0 || !rkey) {
        fprintf(stderr, "FAIL: EVP_PKEY_generate(%s)\n", alg_name);
        EVP_PKEY_CTX_free(gctx);
        return -1;
    }
    EVP_PKEY_CTX_free(gctx);

    const uint8_t rmsg[] = "OpenSSL 3.0 Provider random keygen + hedged sign";
    uint8_t sig1[5000], sig2[5000];
    size_t qlen1 = 0, qlen2 = 0;

    EVP_MD_CTX *sctx = EVP_MD_CTX_new();
    if (!sctx ||
        EVP_DigestSignInit_ex(sctx, NULL, NULL, libctx, "provider=polaron", rkey, NULL) <= 0 ||
        EVP_DigestSign(sctx, NULL, &qlen1, rmsg, sizeof(rmsg) - 1U) <= 0 ||
        qlen1 != sig_bytes ||
        EVP_DigestSign(sctx, sig1, &qlen1, rmsg, sizeof(rmsg) - 1U) <= 0) {
        fprintf(stderr, "FAIL: %s hedged sign #1 failed\n", alg_name);
        EVP_MD_CTX_free(sctx);
        EVP_PKEY_free(rkey);
        return -1;
    }
    EVP_MD_CTX_free(sctx);

    sctx = EVP_MD_CTX_new();
    if (!sctx ||
        EVP_DigestSignInit_ex(sctx, NULL, NULL, libctx, "provider=polaron", rkey, NULL) <= 0 ||
        EVP_DigestSign(sctx, NULL, &qlen2, rmsg, sizeof(rmsg) - 1U) <= 0 ||
        qlen2 != sig_bytes ||
        EVP_DigestSign(sctx, sig2, &qlen2, rmsg, sizeof(rmsg) - 1U) <= 0) {
        fprintf(stderr, "FAIL: %s hedged sign #2 failed\n", alg_name);
        EVP_MD_CTX_free(sctx);
        EVP_PKEY_free(rkey);
        return -1;
    }
    EVP_MD_CTX_free(sctx);

    if (memcmp(sig1, sig2, sig_bytes) == 0) {
        fprintf(stderr, "FAIL: %s hedged signatures unexpectedly identical\n", alg_name);
        EVP_PKEY_free(rkey);
        return -1;
    }
    if (evp_verify_once(libctx, rkey, sig1, qlen1, rmsg, sizeof(rmsg) - 1U) != 1 ||
        evp_verify_once(libctx, rkey, sig2, qlen2, rmsg, sizeof(rmsg) - 1U) != 1) {
        fprintf(stderr, "FAIL: %s hedged verify failed\n", alg_name);
        EVP_PKEY_free(rkey);
        return -1;
    }

    /* B. 64 KiB large message sign & verify (+ tamper rejection) */
    uint8_t *large_msg = (uint8_t *)malloc(65536U);
    if (!large_msg) {
        EVP_PKEY_free(rkey);
        return -1;
    }
    for (size_t i = 0; i < 65536U; i++) {
        large_msg[i] = (uint8_t)((i * 37U + 13U) & 0xFFU);
    }
    sctx = EVP_MD_CTX_new();
    size_t large_sig_len = sizeof(sig1);
    if (!sctx ||
        EVP_DigestSignInit_ex(sctx, NULL, NULL, libctx, "provider=polaron", rkey, NULL) <= 0 ||
        EVP_DigestSign(sctx, sig1, &large_sig_len, large_msg, 65536U) <= 0 ||
        large_sig_len != sig_bytes) {
        fprintf(stderr, "FAIL: %s 64 KiB sign failed\n", alg_name);
        free(large_msg);
        EVP_MD_CTX_free(sctx);
        EVP_PKEY_free(rkey);
        return -1;
    }
    EVP_MD_CTX_free(sctx);

    if (evp_verify_once(libctx, rkey, sig1, large_sig_len, large_msg, 65536U) != 1) {
        fprintf(stderr, "FAIL: %s 64 KiB verify failed\n", alg_name);
        free(large_msg);
        EVP_PKEY_free(rkey);
        return -1;
    }
    large_msg[32768] ^= 0x01;
    if (evp_verify_once(libctx, rkey, sig1, large_sig_len, large_msg, 65536U) == 1) {
        fprintf(stderr, "FAIL: %s accepted tampered 64 KiB message\n", alg_name);
        free(large_msg);
        EVP_PKEY_free(rkey);
        return -1;
    }
    free(large_msg);

    /* C. Wrong-length PRIV_KEY / PUB_KEY / opt-rand rejection */
    {
        uint8_t dummy[256];
        memset(dummy, 0xA5, sizeof(dummy));
        const size_t bad_sk_lens[3] = { 0U, 31U, 33U };
        for (size_t i = 0; i < 3U; i++) {
            EVP_PKEY *bad = import_keypair_seed(libctx, alg_name, dummy, bad_sk_lens[i]);
            if (bad != NULL) {
                fprintf(stderr, "FAIL: %s accepted wrong-length PRIV_KEY (%zu)\n", alg_name, bad_sk_lens[i]);
                EVP_PKEY_free(bad);
                EVP_PKEY_free(rkey);
                return -1;
            }
        }

        const size_t bad_pk_lens[3] = { 0U, pk_bytes - 1U, pk_bytes + 1U };
        for (size_t i = 0; i < 3U; i++) {
            EVP_PKEY *bad = import_public_key(libctx, alg_name, dummy, bad_pk_lens[i]);
            if (bad != NULL) {
                fprintf(stderr, "FAIL: %s accepted wrong-length PUB_KEY (%zu)\n", alg_name, bad_pk_lens[i]);
                EVP_PKEY_free(bad);
                EVP_PKEY_free(rkey);
                return -1;
            }
        }

        /* Mismatched PRIV_KEY + PUB_KEY pair in fromdata(KEYPAIR) must reject */
        {
            uint8_t rpk[128];
            size_t rpk_len = 0;
            if (EVP_PKEY_get_octet_string_param(rkey, OSSL_PKEY_PARAM_PUB_KEY, rpk, sizeof(rpk), &rpk_len) <= 0) {
                fprintf(stderr, "FAIL: %s get_octet_string_param(PUB_KEY)\n", alg_name);
                EVP_PKEY_free(rkey);
                return -1;
            }
            uint8_t wrong_pk[128];
            memcpy(wrong_pk, rpk, pk_bytes);
            wrong_pk[0] ^= 0x01;
            uint8_t rsk[32];
            size_t rsk_len = 0;
            if (EVP_PKEY_get_octet_string_param(rkey, OSSL_PKEY_PARAM_PRIV_KEY, rsk, sizeof(rsk), &rsk_len) <= 0) {
                fprintf(stderr, "FAIL: %s get_octet_string_param(PRIV_KEY)\n", alg_name);
                EVP_PKEY_free(rkey);
                return -1;
            }
            EVP_PKEY_CTX *mctx = EVP_PKEY_CTX_new_from_name(libctx, alg_name, "provider=polaron");
            OSSL_PARAM mis_params[] = {
                OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, rsk, sizeof(rsk)),
                OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, wrong_pk, pk_bytes),
                OSSL_PARAM_END
            };
            EVP_PKEY *mis_key = NULL;
            if (!mctx || EVP_PKEY_fromdata_init(mctx) <= 0 ||
                EVP_PKEY_fromdata(mctx, &mis_key, EVP_PKEY_KEYPAIR, mis_params) > 0) {
                fprintf(stderr, "FAIL: %s accepted mismatched PRIV_KEY + PUB_KEY\n", alg_name);
                EVP_PKEY_free(mis_key);
                EVP_PKEY_CTX_free(mctx);
                EVP_PKEY_free(rkey);
                return -1;
            }
            EVP_PKEY_free(mis_key);
            EVP_PKEY_CTX_free(mctx);

            /* D. Public-only key signing rejection */
            EVP_PKEY *pub_only = import_public_key(libctx, alg_name, rpk, pk_bytes);
            if (!pub_only) {
                fprintf(stderr, "FAIL: %s import_public_key\n", alg_name);
                EVP_PKEY_free(rkey);
                return -1;
            }
            sctx = EVP_MD_CTX_new();
            if (!sctx ||
                EVP_DigestSignInit_ex(sctx, NULL, NULL, libctx, "provider=polaron", pub_only, NULL) > 0) {
                fprintf(stderr, "FAIL: %s allowed signing with public-only key\n", alg_name);
                EVP_MD_CTX_free(sctx);
                EVP_PKEY_free(pub_only);
                EVP_PKEY_free(rkey);
                return -1;
            }
            EVP_MD_CTX_free(sctx);
            EVP_PKEY_free(pub_only);
        }

        /* Wrong-length opt-rand rejection */
        const size_t bad_rand_lens[3] = { 0U, 31U, 33U };
        for (size_t i = 0; i < 3U; i++) {
            OSSL_PARAM bad_opt[] = {
                OSSL_PARAM_octet_string("opt-rand", dummy, bad_rand_lens[i]),
                OSSL_PARAM_END
            };
            sctx = EVP_MD_CTX_new();
            if (!sctx ||
                EVP_DigestSignInit_ex(sctx, NULL, NULL, libctx, "provider=polaron", rkey, bad_opt) > 0) {
                fprintf(stderr, "FAIL: %s accepted wrong-length opt-rand (%zu)\n", alg_name, bad_rand_lens[i]);
                EVP_MD_CTX_free(sctx);
                EVP_PKEY_free(rkey);
                return -1;
            }
            EVP_MD_CTX_free(sctx);
        }

        /* Wrong-length seed on keygen_init + set_params rejection */
        for (size_t i = 0; i < 3U; i++) {
            EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_from_name(libctx, alg_name, "provider=polaron");
            OSSL_PARAM bad_seed[] = {
                OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, dummy, bad_sk_lens[i]),
                OSSL_PARAM_END
            };
            if (!kctx || EVP_PKEY_keygen_init(kctx) <= 0 ||
                EVP_PKEY_CTX_set_params(kctx, bad_seed) > 0) {
                fprintf(stderr, "FAIL: %s keygen accepted wrong-length seed (%zu)\n", alg_name, bad_sk_lens[i]);
                EVP_PKEY_CTX_free(kctx);
                EVP_PKEY_free(rkey);
                return -1;
            }
            EVP_PKEY_CTX_free(kctx);
        }
    }

    /* E. Non-empty digest name (mdname="SHA256") rejection on sign & verify */
    {
        sctx = EVP_MD_CTX_new();
        if (!sctx ||
            EVP_DigestSignInit_ex(sctx, NULL, "SHA256", libctx, "provider=polaron", rkey, NULL) > 0) {
            fprintf(stderr, "FAIL: %s accepted mdname=SHA256 for DigestSign\n", alg_name);
            EVP_MD_CTX_free(sctx);
            EVP_PKEY_free(rkey);
            return -1;
        }
        EVP_MD_CTX_free(sctx);

        EVP_MD_CTX *vctx = EVP_MD_CTX_new();
        if (!vctx ||
            EVP_DigestVerifyInit_ex(vctx, NULL, "SHA256", libctx, "provider=polaron", rkey, NULL) > 0) {
            fprintf(stderr, "FAIL: %s accepted mdname=SHA256 for DigestVerify\n", alg_name);
            EVP_MD_CTX_free(vctx);
            EVP_PKEY_free(rkey);
            return -1;
        }
        EVP_MD_CTX_free(vctx);
    }

    /* F. Short sigsize buffer rejection in EVP_DigestSign */
    {
        const size_t short_caps[3] = { 0U, 1U, sig_bytes - 1U };
        for (size_t i = 0; i < 3U; i++) {
            size_t cap = short_caps[i];
            sctx = EVP_MD_CTX_new();
            if (!sctx ||
                EVP_DigestSignInit_ex(sctx, NULL, NULL, libctx, "provider=polaron", rkey, NULL) <= 0 ||
                EVP_DigestSign(sctx, sig1, &cap, rmsg, sizeof(rmsg) - 1U) > 0) {
                fprintf(stderr, "FAIL: %s accepted short sigsize (%zu)\n", alg_name, short_caps[i]);
                EVP_MD_CTX_free(sctx);
                EVP_PKEY_free(rkey);
                return -1;
            }
            EVP_MD_CTX_free(sctx);
        }
    }

    /* G. Wrong-length siglen verify rejection (0, len-1, len+1, and hybrid stripped) */
    {
        uint8_t over_sig[5008];
        memcpy(over_sig, sig2, sig_bytes);
        over_sig[sig_bytes] = 0x00;

        if (evp_verify_once(libctx, rkey, sig2, 0U, rmsg, sizeof(rmsg) - 1U) == 1 ||
            evp_verify_once(libctx, rkey, sig2, sig_bytes - 1U, rmsg, sizeof(rmsg) - 1U) == 1 ||
            evp_verify_once(libctx, rkey, over_sig, sig_bytes + 1U, rmsg, sizeof(rmsg) - 1U) == 1) {
            fprintf(stderr, "FAIL: %s accepted wrong-length siglen in verify\n", alg_name);
            EVP_PKEY_free(rkey);
            return -1;
        }

        if (is_hybrid) {
            if (evp_verify_once(libctx, rkey, sig2, 64U, rmsg, sizeof(rmsg) - 1U) == 1 ||
                evp_verify_once(libctx, rkey, sig2 + 64U, sig_bytes - 64U, rmsg, sizeof(rmsg) - 1U) == 1) {
                fprintf(stderr, "FAIL: %s accepted stripped hybrid sig\n", alg_name);
                EVP_PKEY_free(rkey);
                return -1;
            }
        }
    }

    EVP_PKEY_free(rkey);

    printf("  [PASS] OpenSSL 3 EVP %-20s | 3/3 KATs + adversarial + API misuse + 64 KiB OK\n",
           alg_name);
    return 0;
}

int main(void) {
    OSSL_LIB_CTX *libctx = OSSL_LIB_CTX_new();
    if (!libctx) return 1;

    if (!OSSL_PROVIDER_set_default_search_path(libctx, ".")) {
        fprintf(stderr, "FAIL: OSSL_PROVIDER_set_default_search_path\n");
        OSSL_LIB_CTX_free(libctx);
        return 1;
    }

    OSSL_PROVIDER *def = OSSL_PROVIDER_load(libctx, "default");
    OSSL_PROVIDER *pol = OSSL_PROVIDER_load(libctx, "polaron_provider");
    if (!def || !pol) {
        fprintf(stderr, "FAIL: failed to load default / polaron_provider\n");
        OSSL_PROVIDER_unload(pol);
        OSSL_PROVIDER_unload(def);
        OSSL_LIB_CTX_free(libctx);
        return 1;
    }

    printf("==========================================================================\n");
    printf("OpenSSL 3.0 Dynamic Provider Verification (polaron_provider.so)\n");
    printf("==========================================================================\n");

    int fail = 0;
    fail += verify_evp_profile(libctx, "POLARON-128F",
                               POLARON128F_PK_BYTES, POLARON128F_SIG_BYTES,
                               1, 0,
                               "../../test_vectors/polaron128f_kat.json", "\"vectors\"") != 0;
    fail += verify_evp_profile(libctx, "POLARON-128S",
                               POLARON128S_PK_BYTES, POLARON128S_SIG_BYTES,
                               0, 0,
                               "../../test_vectors/polaron128s_kat.json", "\"vectors\"") != 0;
    fail += verify_evp_profile(libctx, "ED25519-POLARON-128F",
                               POLARON_HYBRID_128F_PK_BYTES, POLARON_HYBRID_128F_SIG_BYTES,
                               1, 1,
                               "../../test_vectors/polaron_hybrid_kat.json", "\"ed25519_polaron128f\"") != 0;
    fail += verify_evp_profile(libctx, "ED25519-POLARON-128S",
                               POLARON_HYBRID_128S_PK_BYTES, POLARON_HYBRID_128S_SIG_BYTES,
                               0, 1,
                               "../../test_vectors/polaron_hybrid_kat.json", "\"ed25519_polaron128s\"") != 0;

    OSSL_PROVIDER_unload(pol);
    OSSL_PROVIDER_unload(def);
    OSSL_LIB_CTX_free(libctx);

    printf("==========================================================================\n");
    if (fail == 0) {
        printf("ALL OPENSSL 3.0 PROVIDER EVP_PKEY CHECKS PASSED!\n");
    } else {
        printf("FAIL: %d OpenSSL 3.0 provider check(s) failed!\n", fail);
    }
    printf("==========================================================================\n");
    return fail ? 1 : 0;
}
