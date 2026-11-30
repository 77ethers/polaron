/*
 * End-to-end OpenSSL 3.0 EVP_PKEY integration & KAT verification test
 * for polaron_provider.so.
 */

#include "polaron.h"

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/provider.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

static int extract_first_field(
    const char *json, const char *section_key, const char *field_key, char *out, size_t out_cap
) {
    const char *sec = strstr(json, section_key);
    if (!sec) return -1;
    const char *fld = strstr(sec, field_key);
    if (!fld) return -1;
    const char *colon = strchr(fld + strlen(field_key), ':');
    if (!colon) return -1;
    const char *q1 = strchr(colon + 1, '"');
    if (!q1) return -1;
    const char *q2 = strchr(q1 + 1, '"');
    if (!q2) return -1;
    size_t len = (size_t)(q2 - (q1 + 1));
    if (len >= out_cap) return -1;
    memcpy(out, q1 + 1, len);
    out[len] = '\0';
    return 0;
}

static char *read_entire_file(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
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

static int verify_evp_kat(
    OSSL_LIB_CTX *libctx,
    const char *alg_name,
    size_t pk_bytes,
    size_t sig_bytes,
    const char *kat_path,
    const char *section_key
) {
    char *json = read_entire_file(kat_path);
    if (!json) {
        fprintf(stderr, "FAIL: cannot read %s\n", kat_path);
        return -1;
    }

    char seed_hex[128], rand_hex[128], pk_hex[512], msg_hex[512], sig_hex[16384];
    if (extract_first_field(json, section_key, "\"sk_seed_hex\"", seed_hex, sizeof(seed_hex)) != 0 ||
        extract_first_field(json, section_key, "\"opt_rand_hex\"", rand_hex, sizeof(rand_hex)) != 0 ||
        extract_first_field(json, section_key, "\"pk_hex\"", pk_hex, sizeof(pk_hex)) != 0 ||
        extract_first_field(json, section_key, "\"msg_hex\"", msg_hex, sizeof(msg_hex)) != 0 ||
        extract_first_field(json, section_key, "\"sig_hex\"", sig_hex, sizeof(sig_hex)) != 0) {
        fprintf(stderr, "FAIL: parse KAT for %s\n", alg_name);
        free(json);
        return -1;
    }
    free(json);

    uint8_t seed[32], opt_rand[32], exp_pk[128], msg[256], exp_sig[5000];
    hex_decode(seed, seed_hex);
    hex_decode(opt_rand, rand_hex);
    hex_decode(exp_pk, pk_hex);
    size_t msg_len = hex_decode(msg, msg_hex);
    hex_decode(exp_sig, sig_hex);

    /* 1. Import deterministic seed via EVP_PKEY_fromdata -> derives PK */
    EVP_PKEY_CTX *fctx = EVP_PKEY_CTX_new_from_name(libctx, alg_name, "provider=polaron");
    if (!fctx) {
        fprintf(stderr, "FAIL: EVP_PKEY_CTX_new_from_name(%s)\n", alg_name);
        return -1;
    }
    OSSL_PARAM from_params[] = {
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, seed, sizeof(seed)),
        OSSL_PARAM_END
    };
    EVP_PKEY *pkey = NULL;
    if (EVP_PKEY_fromdata_init(fctx) <= 0 ||
        EVP_PKEY_fromdata(fctx, &pkey, EVP_PKEY_KEYPAIR, from_params) <= 0 || !pkey) {
        fprintf(stderr, "FAIL: EVP_PKEY_fromdata(%s)\n", alg_name);
        EVP_PKEY_CTX_free(fctx);
        return -1;
    }
    EVP_PKEY_CTX_free(fctx);

    uint8_t got_pk[128];
    size_t got_pk_len = 0;
    if (EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY, got_pk, sizeof(got_pk), &got_pk_len) <= 0 ||
        got_pk_len != pk_bytes || memcmp(got_pk, exp_pk, pk_bytes) != 0) {
        fprintf(stderr, "FAIL: %s EVP_PKEY PK mismatch vs KAT!\n", alg_name);
        EVP_PKEY_free(pkey);
        return -1;
    }

    /* 2. Sign via EVP_DigestSign with KAT opt-rand -> must match KAT bit-for-bit */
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
        fprintf(stderr, "FAIL: %s EVP_DigestSign failed!\n", alg_name);
        EVP_MD_CTX_free(sctx);
        EVP_PKEY_free(pkey);
        return -1;
    }
    EVP_MD_CTX_free(sctx);

    if (got_sig_len != sig_bytes || memcmp(got_sig, exp_sig, sig_bytes) != 0) {
        fprintf(stderr, "FAIL: %s EVP_DigestSign output mismatch vs KAT!\n", alg_name);
        EVP_PKEY_free(pkey);
        return -1;
    }

    /* 3. Verify via EVP_DigestVerify (valid + tampered must reject) */
    EVP_MD_CTX *vctx = EVP_MD_CTX_new();
    if (!vctx ||
        EVP_DigestVerifyInit_ex(vctx, NULL, NULL, libctx, "provider=polaron", pkey, NULL) <= 0 ||
        EVP_DigestVerify(vctx, got_sig, got_sig_len, msg, msg_len) != 1) {
        fprintf(stderr, "FAIL: %s EVP_DigestVerify rejected valid KAT!\n", alg_name);
        EVP_MD_CTX_free(vctx);
        EVP_PKEY_free(pkey);
        return -1;
    }
    EVP_MD_CTX_free(vctx);

    got_sig[20] ^= 0x01;
    vctx = EVP_MD_CTX_new();
    if (!vctx ||
        EVP_DigestVerifyInit_ex(vctx, NULL, NULL, libctx, "provider=polaron", pkey, NULL) <= 0 ||
        EVP_DigestVerify(vctx, got_sig, got_sig_len, msg, msg_len) == 1) {
        fprintf(stderr, "FAIL: %s EVP_DigestVerify accepted tampered sig!\n", alg_name);
        EVP_MD_CTX_free(vctx);
        EVP_PKEY_free(pkey);
        return -1;
    }
    EVP_MD_CTX_free(vctx);
    EVP_PKEY_free(pkey);

    /* 4. Fresh random EVP_PKEY_generate + hedged EVP_DigestSign + EVP_DigestVerify */
    EVP_PKEY_CTX *gctx = EVP_PKEY_CTX_new_from_name(libctx, alg_name, "provider=polaron");
    EVP_PKEY *rkey = NULL;
    if (!gctx || EVP_PKEY_keygen_init(gctx) <= 0 || EVP_PKEY_generate(gctx, &rkey) <= 0 || !rkey) {
        fprintf(stderr, "FAIL: EVP_PKEY_generate(%s)\n", alg_name);
        EVP_PKEY_CTX_free(gctx);
        return -1;
    }
    EVP_PKEY_CTX_free(gctx);
    const uint8_t rmsg[] = "OpenSSL 3.0 Provider random keygen + hedged sign";
    sctx = EVP_MD_CTX_new();
    size_t qlen = 0;
    if (!sctx ||
        EVP_DigestSignInit_ex(sctx, NULL, NULL, libctx, "provider=polaron", rkey, NULL) <= 0 ||
        EVP_DigestSign(sctx, NULL, &qlen, rmsg, sizeof(rmsg) - 1U) <= 0 ||
        qlen != sig_bytes ||
        EVP_DigestSign(sctx, got_sig, &qlen, rmsg, sizeof(rmsg) - 1U) <= 0) {
        fprintf(stderr, "FAIL: %s hedged EVP_DigestSign failed!\n", alg_name);
        EVP_MD_CTX_free(sctx);
        EVP_PKEY_free(rkey);
        return -1;
    }
    EVP_MD_CTX_free(sctx);

    vctx = EVP_MD_CTX_new();
    if (!vctx ||
        EVP_DigestVerifyInit_ex(vctx, NULL, NULL, libctx, "provider=polaron", rkey, NULL) <= 0 ||
        EVP_DigestVerify(vctx, got_sig, qlen, rmsg, sizeof(rmsg) - 1U) != 1) {
        fprintf(stderr, "FAIL: %s hedged EVP_DigestVerify failed!\n", alg_name);
        EVP_MD_CTX_free(vctx);
        EVP_PKEY_free(rkey);
        return -1;
    }
    EVP_MD_CTX_free(vctx);
    EVP_PKEY_free(rkey);

    printf("  [PASS] OpenSSL 3 EVP %-20s | KAT bit-for-bit + EVP_PKEY_generate + DigestSign/Verify + tamper OK\n",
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
    fail += verify_evp_kat(libctx, "POLARON-128F", POLARON128F_PK_BYTES, POLARON128F_SIG_BYTES,
                           "../../test_vectors/polaron128f_kat.json", "\"vectors\"") != 0;
    fail += verify_evp_kat(libctx, "POLARON-128S", POLARON128S_PK_BYTES, POLARON128S_SIG_BYTES,
                           "../../test_vectors/polaron128s_kat.json", "\"vectors\"") != 0;
    fail += verify_evp_kat(libctx, "ED25519-POLARON-128F", POLARON_HYBRID_128F_PK_BYTES, POLARON_HYBRID_128F_SIG_BYTES,
                           "../../test_vectors/polaron_hybrid_kat.json", "\"ed25519_polaron128f\"") != 0;
    fail += verify_evp_kat(libctx, "ED25519-POLARON-128S", POLARON_HYBRID_128S_PK_BYTES, POLARON_HYBRID_128S_SIG_BYTES,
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
