/*
 * OpenSSL 3.0 Dynamically Loadable Provider for Polaron (polaron_provider.so).
 *
 * Exposes all four constant-time Polaron parameter sets through standard
 * OpenSSL 3 EVP_PKEY / EVP_DigestSign / EVP_DigestVerify APIs:
 *   - POLARON-128F         (32 B SK,  88 B PK, 4,363 B Sig)
 *   - POLARON-128S         (32 B SK,  64 B PK, 3,955 B Sig)
 *   - ED25519-POLARON-128F (32 B SK, 120 B PK, 4,427 B Sig)
 *   - ED25519-POLARON-128S (32 B SK,  96 B PK, 4,019 B Sig)
 */

#include "polaron.h"

#include <openssl/core.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/params.h>
#include <openssl/rand.h>

#include <stdint.h>
#include <string.h>

#define POLARON_MAX_PK_BYTES  POLARON_HYBRID_128F_PK_BYTES
#define POLARON_MAX_SK_BYTES  32U
#define POLARON_PARAM_OPTRAND "opt-rand"

typedef int (*polaron_keygen_fn)(uint8_t *pk, uint8_t *sk, const uint8_t *seed);
typedef int (*polaron_sign_fn)(
    uint8_t *sig, const uint8_t *msg, size_t msg_len,
    const uint8_t *sk, const uint8_t *opt_rand
);
typedef int (*polaron_verify_fn)(
    const uint8_t *sig, const uint8_t *msg, size_t msg_len, const uint8_t *pk
);

typedef struct {
    const char       *name;
    size_t            sk_bytes;
    size_t            pk_bytes;
    size_t            sig_bytes;
    int               bits;
    int               security_bits;
    polaron_keygen_fn keygen;
    polaron_sign_fn   sign;
    polaron_verify_fn verify;
} polaron_alg_desc;

static const polaron_alg_desc ALG_128F = {
    "POLARON-128F",
    POLARON128F_SK_BYTES,
    POLARON128F_PK_BYTES,
    POLARON128F_SIG_BYTES,
    256,
    128,
    polaron128f_keygen_seed,
    polaron128f_sign_hedged,
    polaron128f_verify
};

static const polaron_alg_desc ALG_128S = {
    "POLARON-128S",
    POLARON128S_SK_BYTES,
    POLARON128S_PK_BYTES,
    POLARON128S_SIG_BYTES,
    256,
    128,
    polaron128s_keygen_seed,
    polaron128s_sign_hedged,
    polaron128s_verify
};

static const polaron_alg_desc ALG_HYBRID_128F = {
    "ED25519-POLARON-128F",
    POLARON_HYBRID_128F_SK_BYTES,
    POLARON_HYBRID_128F_PK_BYTES,
    POLARON_HYBRID_128F_SIG_BYTES,
    256,
    128,
    polaron_hybrid_128f_keygen_seed,
    polaron_hybrid_128f_sign_hedged,
    polaron_hybrid_128f_verify
};

static const polaron_alg_desc ALG_HYBRID_128S = {
    "ED25519-POLARON-128S",
    POLARON_HYBRID_128S_SK_BYTES,
    POLARON_HYBRID_128S_PK_BYTES,
    POLARON_HYBRID_128S_SIG_BYTES,
    256,
    128,
    polaron_hybrid_128s_keygen_seed,
    polaron_hybrid_128s_sign_hedged,
    polaron_hybrid_128s_verify
};

typedef struct {
    const OSSL_CORE_HANDLE *handle;
    OSSL_LIB_CTX           *libctx;
} POLARON_PROV_CTX;

typedef struct {
    const polaron_alg_desc *alg;
    OSSL_LIB_CTX           *libctx;
    uint8_t                 pk[POLARON_MAX_PK_BYTES];
    uint8_t                 sk[POLARON_MAX_SK_BYTES];
    int                     has_pub;
    int                     has_priv;
} POLARON_KEY;

typedef struct {
    const polaron_alg_desc *alg;
    OSSL_LIB_CTX           *libctx;
    int                     selection;
    uint8_t                 seed[32];
    int                     has_seed;
} POLARON_GEN_CTX;

typedef struct {
    OSSL_LIB_CTX *libctx;
    POLARON_KEY  *key;
    uint8_t       opt_rand[32];
    int           has_opt_rand;
} POLARON_SIG_CTX;

/* =========================================================================
 * KEYMGMT Implementation
 * ========================================================================= */

static POLARON_KEY *key_new_for_alg(void *provctx, const polaron_alg_desc *alg) {
    POLARON_PROV_CTX *pctx = (POLARON_PROV_CTX *)provctx;
    POLARON_KEY *k = (POLARON_KEY *)OPENSSL_zalloc(sizeof(*k));
    if (!k) return NULL;
    k->alg = alg;
    k->libctx = pctx ? pctx->libctx : NULL;
    return k;
}

static void keymgmt_free(void *vkey) {
    POLARON_KEY *k = (POLARON_KEY *)vkey;
    if (!k) return;
    polaron_zeroize(k->sk, sizeof(k->sk));
    OPENSSL_free(k);
}

static void *keymgmt_dup(const void *vkey, int selection) {
    const POLARON_KEY *src = (const POLARON_KEY *)vkey;
    if (!src) return NULL;
    POLARON_KEY *dst = (POLARON_KEY *)OPENSSL_zalloc(sizeof(*dst));
    if (!dst) return NULL;
    dst->alg = src->alg;
    dst->libctx = src->libctx;
    if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) && src->has_pub) {
        memcpy(dst->pk, src->pk, src->alg->pk_bytes);
        dst->has_pub = 1;
    }
    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) && src->has_priv) {
        memcpy(dst->sk, src->sk, src->alg->sk_bytes);
        dst->has_priv = 1;
    }
    return dst;
}

static int keymgmt_has(const void *vkey, int selection) {
    const POLARON_KEY *k = (const POLARON_KEY *)vkey;
    if (!k) return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) && !k->has_pub) return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) && !k->has_priv) return 0;
    return 1;
}

static int keymgmt_validate(const void *vkey, int selection, int checktype) {
    (void)checktype;
    return keymgmt_has(vkey, selection);
}

static int keymgmt_match(const void *vkey1, const void *vkey2, int selection) {
    const POLARON_KEY *k1 = (const POLARON_KEY *)vkey1;
    const POLARON_KEY *k2 = (const POLARON_KEY *)vkey2;
    if (!k1 || !k2 || k1->alg != k2->alg) return 0;
    int checked = 0;
    if (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) {
        if (!k1->has_pub || !k2->has_pub) return 0;
        if (CRYPTO_memcmp(k1->pk, k2->pk, k1->alg->pk_bytes) != 0) return 0;
        checked = 1;
    }
    if (!checked && (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY)) {
        if (!k1->has_priv || !k2->has_priv) return 0;
        if (CRYPTO_memcmp(k1->sk, k2->sk, k1->alg->sk_bytes) != 0) return 0;
        checked = 1;
    }
    return checked ? 1 : 1;
}

static int keymgmt_get_params(void *vkey, OSSL_PARAM params[]) {
    POLARON_KEY *k = (POLARON_KEY *)vkey;
    if (!k) return 0;
    OSSL_PARAM *p;

    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_BITS)) != NULL &&
        !OSSL_PARAM_set_int(p, k->alg->bits)) {
        return 0;
    }
    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_SECURITY_BITS)) != NULL &&
        !OSSL_PARAM_set_int(p, k->alg->security_bits)) {
        return 0;
    }
    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_MAX_SIZE)) != NULL &&
        !OSSL_PARAM_set_size_t(p, k->alg->sig_bytes)) {
        return 0;
    }
    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_MANDATORY_DIGEST)) != NULL &&
        !OSSL_PARAM_set_utf8_string(p, "")) {
        return 0;
    }
    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_PUB_KEY)) != NULL) {
        if (!k->has_pub || !OSSL_PARAM_set_octet_string(p, k->pk, k->alg->pk_bytes)) {
            return 0;
        }
    }
    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_PRIV_KEY)) != NULL) {
        if (!k->has_priv || !OSSL_PARAM_set_octet_string(p, k->sk, k->alg->sk_bytes)) {
            return 0;
        }
    }
    return 1;
}

static const OSSL_PARAM keymgmt_gettable_param_list[] = {
    OSSL_PARAM_int(OSSL_PKEY_PARAM_BITS, NULL),
    OSSL_PARAM_int(OSSL_PKEY_PARAM_SECURITY_BITS, NULL),
    OSSL_PARAM_size_t(OSSL_PKEY_PARAM_MAX_SIZE, NULL),
    OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_MANDATORY_DIGEST, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, NULL, 0),
    OSSL_PARAM_END
};

static const OSSL_PARAM *keymgmt_gettable_params(void *provctx) {
    (void)provctx;
    return keymgmt_gettable_param_list;
}

static const OSSL_PARAM keymgmt_pub_types[] = {
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
    OSSL_PARAM_END
};

static const OSSL_PARAM keymgmt_priv_types[] = {
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, NULL, 0),
    OSSL_PARAM_END
};

static const OSSL_PARAM keymgmt_keypair_types[] = {
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, NULL, 0),
    OSSL_PARAM_END
};

static const OSSL_PARAM *keymgmt_imexport_types(int selection) {
    int want_pub = (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0;
    int want_priv = (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0;
    if (want_pub && want_priv) return keymgmt_keypair_types;
    if (want_pub) return keymgmt_pub_types;
    if (want_priv) return keymgmt_priv_types;
    return NULL;
}

static int keymgmt_import(void *vkey, int selection, const OSSL_PARAM params[]) {
    POLARON_KEY *k = (POLARON_KEY *)vkey;
    if (!k) return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0) return 0;

    const OSSL_PARAM *p_pub = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_PUB_KEY);
    const OSSL_PARAM *p_priv = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_PRIV_KEY);

    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) && p_priv != NULL) {
        const void *buf = NULL;
        size_t len = 0;
        if (!OSSL_PARAM_get_octet_string_ptr(p_priv, &buf, &len) || len != k->alg->sk_bytes) {
            return 0;
        }
        uint8_t derived_pk[POLARON_MAX_PK_BYTES];
        if (k->alg->keygen(derived_pk, k->sk, (const uint8_t *)buf) != 0) {
            return 0;
        }
        k->has_priv = 1;
        memcpy(k->pk, derived_pk, k->alg->pk_bytes);
        k->has_pub = 1;
    }

    if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) && p_pub != NULL) {
        const void *buf = NULL;
        size_t len = 0;
        if (!OSSL_PARAM_get_octet_string_ptr(p_pub, &buf, &len) || len != k->alg->pk_bytes) {
            return 0;
        }
        if (k->has_priv && CRYPTO_memcmp(k->pk, buf, k->alg->pk_bytes) != 0) {
            return 0;
        }
        memcpy(k->pk, buf, k->alg->pk_bytes);
        k->has_pub = 1;
    }

    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) && !k->has_priv) return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) && !k->has_pub) return 0;
    return 1;
}

static int keymgmt_export(void *vkey, int selection, OSSL_CALLBACK *cb, void *cbarg) {
    POLARON_KEY *k = (POLARON_KEY *)vkey;
    if (!k || !cb) return 0;
    OSSL_PARAM params[3];
    size_t n = 0;

    if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) && k->has_pub) {
        params[n++] = OSSL_PARAM_construct_octet_string(
            OSSL_PKEY_PARAM_PUB_KEY, k->pk, k->alg->pk_bytes
        );
    }
    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) && k->has_priv) {
        params[n++] = OSSL_PARAM_construct_octet_string(
            OSSL_PKEY_PARAM_PRIV_KEY, k->sk, k->alg->sk_bytes
        );
    }
    if (n == 0) return 0;
    params[n] = OSSL_PARAM_construct_end();
    return cb(params, cbarg);
}

static int keymgmt_gen_set_params(void *vgen, const OSSL_PARAM params[]) {
    POLARON_GEN_CTX *g = (POLARON_GEN_CTX *)vgen;
    if (!g || !params) return 1;
    const OSSL_PARAM *p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_PRIV_KEY);
    if (p != NULL) {
        const void *buf = NULL;
        size_t len = 0;
        if (!OSSL_PARAM_get_octet_string_ptr(p, &buf, &len) || len != 32U) {
            return 0;
        }
        memcpy(g->seed, buf, 32U);
        g->has_seed = 1;
    }
    return 1;
}

static const OSSL_PARAM *keymgmt_gen_settable_params(void *vgen, void *provctx) {
    (void)vgen;
    (void)provctx;
    return keymgmt_priv_types;
}

static void *keymgmt_gen_init_for_alg(
    void *provctx, int selection, const OSSL_PARAM params[], const polaron_alg_desc *alg
) {
    POLARON_PROV_CTX *pctx = (POLARON_PROV_CTX *)provctx;
    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0) return NULL;
    POLARON_GEN_CTX *g = (POLARON_GEN_CTX *)OPENSSL_zalloc(sizeof(*g));
    if (!g) return NULL;
    g->alg = alg;
    g->libctx = pctx ? pctx->libctx : NULL;
    g->selection = selection;
    if (params && !keymgmt_gen_set_params(g, params)) {
        polaron_zeroize(g->seed, sizeof(g->seed));
        OPENSSL_free(g);
        return NULL;
    }
    return g;
}

static void *keymgmt_gen(void *vgen, OSSL_CALLBACK *osslcb, void *cbarg) {
    (void)osslcb;
    (void)cbarg;
    POLARON_GEN_CTX *g = (POLARON_GEN_CTX *)vgen;
    if (!g) return NULL;

    uint8_t seed[32];
    if (g->has_seed) {
        memcpy(seed, g->seed, 32U);
    } else if (RAND_bytes_ex(g->libctx, seed, 32U, 0) <= 0) {
        return NULL;
    }

    POLARON_KEY *k = (POLARON_KEY *)OPENSSL_zalloc(sizeof(*k));
    if (!k) {
        polaron_zeroize(seed, sizeof(seed));
        return NULL;
    }
    k->alg = g->alg;
    k->libctx = g->libctx;
    int rc = g->alg->keygen(k->pk, k->sk, seed);
    polaron_zeroize(seed, sizeof(seed));
    if (rc != 0) {
        keymgmt_free(k);
        return NULL;
    }
    k->has_pub = 1;
    k->has_priv = 1;
    return k;
}

static void keymgmt_gen_cleanup(void *vgen) {
    POLARON_GEN_CTX *g = (POLARON_GEN_CTX *)vgen;
    if (!g) return;
    polaron_zeroize(g->seed, sizeof(g->seed));
    OPENSSL_free(g);
}

#define DEFINE_KEYMGMT_DISPATCH(ID, ALG_SYM)                                             \
static void *ID##_new(void *provctx) {                                                   \
    return key_new_for_alg(provctx, &(ALG_SYM));                                         \
}                                                                                        \
static void *ID##_gen_init(void *provctx, int selection, const OSSL_PARAM params[]) {    \
    return keymgmt_gen_init_for_alg(provctx, selection, params, &(ALG_SYM));             \
}                                                                                        \
static const char *ID##_query_op_name(int operation_id) {                                \
    (void)operation_id;                                                                  \
    return (ALG_SYM).name;                                                               \
}                                                                                        \
static const OSSL_DISPATCH ID##_keymgmt_functions[] = {                                  \
    { OSSL_FUNC_KEYMGMT_NEW,                 (void (*)(void))ID##_new },                 \
    { OSSL_FUNC_KEYMGMT_FREE,                (void (*)(void))keymgmt_free },             \
    { OSSL_FUNC_KEYMGMT_DUP,                 (void (*)(void))keymgmt_dup },              \
    { OSSL_FUNC_KEYMGMT_GEN_INIT,            (void (*)(void))ID##_gen_init },            \
    { OSSL_FUNC_KEYMGMT_GEN_SET_PARAMS,      (void (*)(void))keymgmt_gen_set_params },   \
    { OSSL_FUNC_KEYMGMT_GEN_SETTABLE_PARAMS, (void (*)(void))keymgmt_gen_settable_params }, \
    { OSSL_FUNC_KEYMGMT_GEN,                 (void (*)(void))keymgmt_gen },              \
    { OSSL_FUNC_KEYMGMT_GEN_CLEANUP,         (void (*)(void))keymgmt_gen_cleanup },      \
    { OSSL_FUNC_KEYMGMT_HAS,                 (void (*)(void))keymgmt_has },              \
    { OSSL_FUNC_KEYMGMT_VALIDATE,            (void (*)(void))keymgmt_validate },         \
    { OSSL_FUNC_KEYMGMT_MATCH,               (void (*)(void))keymgmt_match },            \
    { OSSL_FUNC_KEYMGMT_GET_PARAMS,          (void (*)(void))keymgmt_get_params },       \
    { OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS,     (void (*)(void))keymgmt_gettable_params },  \
    { OSSL_FUNC_KEYMGMT_IMPORT,              (void (*)(void))keymgmt_import },           \
    { OSSL_FUNC_KEYMGMT_IMPORT_TYPES,        (void (*)(void))keymgmt_imexport_types },   \
    { OSSL_FUNC_KEYMGMT_EXPORT,              (void (*)(void))keymgmt_export },           \
    { OSSL_FUNC_KEYMGMT_EXPORT_TYPES,        (void (*)(void))keymgmt_imexport_types },   \
    { OSSL_FUNC_KEYMGMT_QUERY_OPERATION_NAME,(void (*)(void))ID##_query_op_name },       \
    { 0, NULL }                                                                          \
};

DEFINE_KEYMGMT_DISPATCH(pol128f, ALG_128F)
DEFINE_KEYMGMT_DISPATCH(pol128s, ALG_128S)
DEFINE_KEYMGMT_DISPATCH(hyb128f, ALG_HYBRID_128F)
DEFINE_KEYMGMT_DISPATCH(hyb128s, ALG_HYBRID_128S)

/* =========================================================================
 * SIGNATURE Implementation (Shared Across All 4 Profiles)
 * ========================================================================= */

static void *sig_newctx(void *provctx, const char *propq) {
    (void)propq;
    POLARON_PROV_CTX *pctx = (POLARON_PROV_CTX *)provctx;
    POLARON_SIG_CTX *ctx = (POLARON_SIG_CTX *)OPENSSL_zalloc(sizeof(*ctx));
    if (!ctx) return NULL;
    ctx->libctx = pctx ? pctx->libctx : NULL;
    return ctx;
}

static void sig_freectx(void *vctx) {
    POLARON_SIG_CTX *ctx = (POLARON_SIG_CTX *)vctx;
    if (!ctx) return;
    polaron_zeroize(ctx->opt_rand, sizeof(ctx->opt_rand));
    OPENSSL_free(ctx);
}

static void *sig_dupctx(void *vctx) {
    POLARON_SIG_CTX *src = (POLARON_SIG_CTX *)vctx;
    if (!src) return NULL;
    POLARON_SIG_CTX *dst = (POLARON_SIG_CTX *)OPENSSL_zalloc(sizeof(*dst));
    if (!dst) return NULL;
    *dst = *src;
    return dst;
}

static int sig_set_ctx_params(void *vctx, const OSSL_PARAM params[]) {
    POLARON_SIG_CTX *ctx = (POLARON_SIG_CTX *)vctx;
    if (!ctx || !params) return 1;
    const OSSL_PARAM *p = OSSL_PARAM_locate_const(params, POLARON_PARAM_OPTRAND);
    if (p != NULL) {
        const void *buf = NULL;
        size_t len = 0;
        if (!OSSL_PARAM_get_octet_string_ptr(p, &buf, &len) || len != 32U) {
            return 0;
        }
        memcpy(ctx->opt_rand, buf, 32U);
        ctx->has_opt_rand = 1;
    }
    return 1;
}

static const OSSL_PARAM sig_settable_param_list[] = {
    OSSL_PARAM_octet_string(POLARON_PARAM_OPTRAND, NULL, 0),
    OSSL_PARAM_END
};

static const OSSL_PARAM *sig_settable_ctx_params(void *vctx, void *provctx) {
    (void)vctx;
    (void)provctx;
    return sig_settable_param_list;
}

static int sig_sign_init(void *vctx, void *vkey, const OSSL_PARAM params[]) {
    POLARON_SIG_CTX *ctx = (POLARON_SIG_CTX *)vctx;
    POLARON_KEY *k = (POLARON_KEY *)vkey;
    if (!ctx || !k || !k->has_priv) return 0;
    ctx->key = k;
    return sig_set_ctx_params(ctx, params);
}

static int sig_verify_init(void *vctx, void *vkey, const OSSL_PARAM params[]) {
    POLARON_SIG_CTX *ctx = (POLARON_SIG_CTX *)vctx;
    POLARON_KEY *k = (POLARON_KEY *)vkey;
    if (!ctx || !k || !k->has_pub) return 0;
    ctx->key = k;
    return sig_set_ctx_params(ctx, params);
}

static int sig_digest_sign_init(
    void *vctx, const char *mdname, void *vkey, const OSSL_PARAM params[]
) {
    if (mdname != NULL && mdname[0] != '\0') {
        /* Polaron signs full messages directly (pure mode, like Ed25519). */
        return 0;
    }
    return sig_sign_init(vctx, vkey, params);
}

static int sig_digest_verify_init(
    void *vctx, const char *mdname, void *vkey, const OSSL_PARAM params[]
) {
    if (mdname != NULL && mdname[0] != '\0') {
        return 0;
    }
    return sig_verify_init(vctx, vkey, params);
}

static int sig_sign_oneshot(
    void *vctx,
    unsigned char *sig, size_t *siglen, size_t sigsize,
    const unsigned char *tbs, size_t tbslen
) {
    POLARON_SIG_CTX *ctx = (POLARON_SIG_CTX *)vctx;
    if (!ctx || !ctx->key || !ctx->key->has_priv) return 0;
    if (siglen == NULL) return 0;
    const polaron_alg_desc *alg = ctx->key->alg;

    if (sig == NULL) {
        *siglen = alg->sig_bytes;
        return 1;
    }
    if (sigsize < alg->sig_bytes) {
        return 0;
    }

    uint8_t opt_rand[32];
    if (ctx->has_opt_rand) {
        memcpy(opt_rand, ctx->opt_rand, 32U);
    } else if (RAND_bytes_ex(ctx->libctx, opt_rand, 32U, 0) <= 0) {
        return 0;
    }

    int rc = alg->sign(sig, tbs, tbslen, ctx->key->sk, opt_rand);
    polaron_zeroize(opt_rand, sizeof(opt_rand));
    if (rc != 0) return 0;
    *siglen = alg->sig_bytes;
    return 1;
}

static int sig_verify_oneshot(
    void *vctx,
    const unsigned char *sig, size_t siglen,
    const unsigned char *tbs, size_t tbslen
) {
    POLARON_SIG_CTX *ctx = (POLARON_SIG_CTX *)vctx;
    if (!ctx || !ctx->key || !ctx->key->has_pub) return 0;
    const polaron_alg_desc *alg = ctx->key->alg;
    if (sig == NULL || siglen != alg->sig_bytes) return 0;
    return alg->verify(sig, tbs, tbslen, ctx->key->pk) == 0 ? 1 : 0;
}

static const OSSL_DISPATCH polaron_sig_functions[] = {
    { OSSL_FUNC_SIGNATURE_NEWCTX,              (void (*)(void))sig_newctx },
    { OSSL_FUNC_SIGNATURE_FREECTX,             (void (*)(void))sig_freectx },
    { OSSL_FUNC_SIGNATURE_DUPCTX,              (void (*)(void))sig_dupctx },
    { OSSL_FUNC_SIGNATURE_SIGN_INIT,           (void (*)(void))sig_sign_init },
    { OSSL_FUNC_SIGNATURE_SIGN,                (void (*)(void))sig_sign_oneshot },
    { OSSL_FUNC_SIGNATURE_VERIFY_INIT,         (void (*)(void))sig_verify_init },
    { OSSL_FUNC_SIGNATURE_VERIFY,              (void (*)(void))sig_verify_oneshot },
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_INIT,    (void (*)(void))sig_digest_sign_init },
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN,         (void (*)(void))sig_sign_oneshot },
    { OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_INIT,  (void (*)(void))sig_digest_verify_init },
    { OSSL_FUNC_SIGNATURE_DIGEST_VERIFY,       (void (*)(void))sig_verify_oneshot },
    { OSSL_FUNC_SIGNATURE_SET_CTX_PARAMS,      (void (*)(void))sig_set_ctx_params },
    { OSSL_FUNC_SIGNATURE_SETTABLE_CTX_PARAMS, (void (*)(void))sig_settable_ctx_params },
    { 0, NULL }
};

/* =========================================================================
 * Provider Entrypoint & Algorithm Query Tables
 * ========================================================================= */

static const OSSL_ALGORITHM polaron_keymgmt_algs[] = {
    { "POLARON-128F",         "provider=polaron", pol128f_keymgmt_functions, "Polaron-128f post-quantum key management" },
    { "POLARON-128S",         "provider=polaron", pol128s_keymgmt_functions, "Polaron-128s post-quantum key management" },
    { "ED25519-POLARON-128F", "provider=polaron", hyb128f_keymgmt_functions, "Ed25519+Polaron-128f hybrid key management" },
    { "ED25519-POLARON-128S", "provider=polaron", hyb128s_keymgmt_functions, "Ed25519+Polaron-128s hybrid key management" },
    { NULL, NULL, NULL, NULL }
};

static const OSSL_ALGORITHM polaron_sig_algs[] = {
    { "POLARON-128F",         "provider=polaron", polaron_sig_functions, "Polaron-128f VOLEitH signature" },
    { "POLARON-128S",         "provider=polaron", polaron_sig_functions, "Polaron-128s Pauli F_2 VOLEitH signature" },
    { "ED25519-POLARON-128F", "provider=polaron", polaron_sig_functions, "Ed25519+Polaron-128f hybrid signature" },
    { "ED25519-POLARON-128S", "provider=polaron", polaron_sig_functions, "Ed25519+Polaron-128s hybrid signature" },
    { NULL, NULL, NULL, NULL }
};

static const OSSL_ALGORITHM *prov_query(void *provctx, int operation_id, int *no_cache) {
    (void)provctx;
    *no_cache = 0;
    switch (operation_id) {
    case OSSL_OP_KEYMGMT:
        return polaron_keymgmt_algs;
    case OSSL_OP_SIGNATURE:
        return polaron_sig_algs;
    default:
        return NULL;
    }
}

static const OSSL_PARAM prov_param_types[] = {
    OSSL_PARAM_DEFN(OSSL_PROV_PARAM_NAME,      OSSL_PARAM_UTF8_PTR, NULL, 0),
    OSSL_PARAM_DEFN(OSSL_PROV_PARAM_VERSION,   OSSL_PARAM_UTF8_PTR, NULL, 0),
    OSSL_PARAM_DEFN(OSSL_PROV_PARAM_BUILDINFO, OSSL_PARAM_UTF8_PTR, NULL, 0),
    OSSL_PARAM_DEFN(OSSL_PROV_PARAM_STATUS,    OSSL_PARAM_INTEGER,  NULL, 0),
    OSSL_PARAM_END
};

static const OSSL_PARAM *prov_gettable_params(void *provctx) {
    (void)provctx;
    return prov_param_types;
}

static int prov_get_params(void *provctx, OSSL_PARAM params[]) {
    (void)provctx;
    OSSL_PARAM *p;
    if ((p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_NAME)) != NULL &&
        !OSSL_PARAM_set_utf8_ptr(p, "Polaron Post-Quantum Provider")) {
        return 0;
    }
    if ((p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_VERSION)) != NULL &&
        !OSSL_PARAM_set_utf8_ptr(p, "0.3.0")) {
        return 0;
    }
    if ((p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_BUILDINFO)) != NULL &&
        !OSSL_PARAM_set_utf8_ptr(p, "libpolaron 0.3.0-experimental")) {
        return 0;
    }
    if ((p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_STATUS)) != NULL &&
        !OSSL_PARAM_set_int(p, 1)) {
        return 0;
    }
    return 1;
}

static void prov_teardown(void *provctx) {
    POLARON_PROV_CTX *pctx = (POLARON_PROV_CTX *)provctx;
    if (!pctx) return;
    OSSL_LIB_CTX_free(pctx->libctx);
    OPENSSL_free(pctx);
}

static const OSSL_DISPATCH polaron_prov_dispatch[] = {
    { OSSL_FUNC_PROVIDER_TEARDOWN,        (void (*)(void))prov_teardown },
    { OSSL_FUNC_PROVIDER_GETTABLE_PARAMS, (void (*)(void))prov_gettable_params },
    { OSSL_FUNC_PROVIDER_GET_PARAMS,      (void (*)(void))prov_get_params },
    { OSSL_FUNC_PROVIDER_QUERY_OPERATION, (void (*)(void))prov_query },
    { 0, NULL }
};

int OSSL_provider_init(
    const OSSL_CORE_HANDLE *handle,
    const OSSL_DISPATCH    *in,
    const OSSL_DISPATCH   **out,
    void                  **provctx
) {
    POLARON_PROV_CTX *pctx = (POLARON_PROV_CTX *)OPENSSL_zalloc(sizeof(*pctx));
    if (!pctx) return 0;
    pctx->handle = handle;
    pctx->libctx = OSSL_LIB_CTX_new_child(handle, in);
    if (!pctx->libctx) {
        OPENSSL_free(pctx);
        return 0;
    }
    *out = polaron_prov_dispatch;
    *provctx = pctx;
    return 1;
}
