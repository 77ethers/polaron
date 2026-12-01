/*
 * Standalone FIPS-202 Keccak-f[1600] (SHA3-256 and SHAKE256) in portable C99.
 * Unrolled 2-round-per-step register-allocated permutation + 64-bit word
 * absorb/squeeze fast paths. Zero external dependencies, constant-time.
 */

#include "keccak.h"
#include <string.h>

static inline uint64_t rotl64(uint64_t x, unsigned int s) {
    return (x << s) | (x >> (64U - s));
}

static inline uint64_t load64_le(const uint8_t *p) {
    return ((uint64_t)p[0])       | ((uint64_t)p[1] << 8)  |
           ((uint64_t)p[2] << 16) | ((uint64_t)p[3] << 24) |
           ((uint64_t)p[4] << 32) | ((uint64_t)p[5] << 40) |
           ((uint64_t)p[6] << 48) | ((uint64_t)p[7] << 56);
}

static inline void store64_le(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)(v);
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
    p[4] = (uint8_t)(v >> 32);
    p[5] = (uint8_t)(v >> 40);
    p[6] = (uint8_t)(v >> 48);
    p[7] = (uint8_t)(v >> 56);
}

static const uint64_t KECCAKF_RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
    0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
    0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
    0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
};

void keccak_f1600(uint64_t st[25]) {
    uint64_t Aba = st[0],  Abe = st[1],  Abi = st[2],  Abo = st[3],  Abu = st[4];
    uint64_t Aga = st[5],  Age = st[6],  Agi = st[7],  Ago = st[8],  Agu = st[9];
    uint64_t Aka = st[10], Ake = st[11], Aki = st[12], Ako = st[13], Aku = st[14];
    uint64_t Ama = st[15], Ame = st[16], Ami = st[17], Amo = st[18], Amu = st[19];
    uint64_t Asa = st[20], Ase = st[21], Asi = st[22], Aso = st[23], Asu = st[24];

    uint64_t Eba, Ebe, Ebi, Ebo, Ebu;
    uint64_t Ega, Ege, Egi, Ego, Egu;
    uint64_t Eka, Eke, Eki, Eko, Eku;
    uint64_t Ema, Eme, Emi, Emo, Emu;
    uint64_t Esa, Ese, Esi, Eso, Esu;

    uint64_t BCa, BCe, BCi, BCo, BCu;
    uint64_t Da, De, Di, Do, Du;

    for (int round = 0; round < 24; round += 2) {
        /* Round 0 (A -> E) */
        BCa = Aba ^ Aga ^ Aka ^ Ama ^ Asa;
        BCe = Abe ^ Age ^ Ake ^ Ame ^ Ase;
        BCi = Abi ^ Agi ^ Aki ^ Ami ^ Asi;
        BCo = Abo ^ Ago ^ Ako ^ Amo ^ Aso;
        BCu = Abu ^ Agu ^ Aku ^ Amu ^ Asu;

        Da = BCu ^ rotl64(BCe, 1);
        De = BCa ^ rotl64(BCi, 1);
        Di = BCe ^ rotl64(BCo, 1);
        Do = BCi ^ rotl64(BCu, 1);
        Du = BCo ^ rotl64(BCa, 1);

        Aba ^= Da; BCa = Aba;
        Age ^= De; BCe = rotl64(Age, 44);
        Aki ^= Di; BCi = rotl64(Aki, 43);
        Amo ^= Do; BCo = rotl64(Amo, 21);
        Asu ^= Du; BCu = rotl64(Asu, 14);
        Eba = BCa ^ ((~BCe) & BCi) ^ KECCAKF_RC[round];
        Ebe = BCe ^ ((~BCi) & BCo);
        Ebi = BCi ^ ((~BCo) & BCu);
        Ebo = BCo ^ ((~BCu) & BCa);
        Ebu = BCu ^ ((~BCa) & BCe);

        Abo ^= Do; BCa = rotl64(Abo, 28);
        Agu ^= Du; BCe = rotl64(Agu, 20);
        Aka ^= Da; BCi = rotl64(Aka, 3);
        Ame ^= De; BCo = rotl64(Ame, 45);
        Asi ^= Di; BCu = rotl64(Asi, 61);
        Ega = BCa ^ ((~BCe) & BCi);
        Ege = BCe ^ ((~BCi) & BCo);
        Egi = BCi ^ ((~BCo) & BCu);
        Ego = BCo ^ ((~BCu) & BCa);
        Egu = BCu ^ ((~BCa) & BCe);

        Abe ^= De; BCa = rotl64(Abe, 1);
        Agi ^= Di; BCe = rotl64(Agi, 6);
        Ako ^= Do; BCi = rotl64(Ako, 25);
        Amu ^= Du; BCo = rotl64(Amu, 8);
        Asa ^= Da; BCu = rotl64(Asa, 18);
        Eka = BCa ^ ((~BCe) & BCi);
        Eke = BCe ^ ((~BCi) & BCo);
        Eki = BCi ^ ((~BCo) & BCu);
        Eko = BCo ^ ((~BCu) & BCa);
        Eku = BCu ^ ((~BCa) & BCe);

        Abu ^= Du; BCa = rotl64(Abu, 27);
        Aga ^= Da; BCe = rotl64(Aga, 36);
        Ake ^= De; BCi = rotl64(Ake, 10);
        Ami ^= Di; BCo = rotl64(Ami, 15);
        Aso ^= Do; BCu = rotl64(Aso, 56);
        Ema = BCa ^ ((~BCe) & BCi);
        Eme = BCe ^ ((~BCi) & BCo);
        Emi = BCi ^ ((~BCo) & BCu);
        Emo = BCo ^ ((~BCu) & BCa);
        Emu = BCu ^ ((~BCa) & BCe);

        Abi ^= Di; BCa = rotl64(Abi, 62);
        Ago ^= Do; BCe = rotl64(Ago, 55);
        Aku ^= Du; BCi = rotl64(Aku, 39);
        Ama ^= Da; BCo = rotl64(Ama, 41);
        Ase ^= De; BCu = rotl64(Ase, 2);
        Esa = BCa ^ ((~BCe) & BCi);
        Ese = BCe ^ ((~BCi) & BCo);
        Esi = BCi ^ ((~BCo) & BCu);
        Eso = BCo ^ ((~BCu) & BCa);
        Esu = BCu ^ ((~BCa) & BCe);

        /* Round 1 (E -> A) */
        BCa = Eba ^ Ega ^ Eka ^ Ema ^ Esa;
        BCe = Ebe ^ Ege ^ Eke ^ Eme ^ Ese;
        BCi = Ebi ^ Egi ^ Eki ^ Emi ^ Esi;
        BCo = Ebo ^ Ego ^ Eko ^ Emo ^ Eso;
        BCu = Ebu ^ Egu ^ Eku ^ Emu ^ Esu;

        Da = BCu ^ rotl64(BCe, 1);
        De = BCa ^ rotl64(BCi, 1);
        Di = BCe ^ rotl64(BCo, 1);
        Do = BCi ^ rotl64(BCu, 1);
        Du = BCo ^ rotl64(BCa, 1);

        Eba ^= Da; BCa = Eba;
        Ege ^= De; BCe = rotl64(Ege, 44);
        Eki ^= Di; BCi = rotl64(Eki, 43);
        Emo ^= Do; BCo = rotl64(Emo, 21);
        Esu ^= Du; BCu = rotl64(Esu, 14);
        Aba = BCa ^ ((~BCe) & BCi) ^ KECCAKF_RC[round + 1];
        Abe = BCe ^ ((~BCi) & BCo);
        Abi = BCi ^ ((~BCo) & BCu);
        Abo = BCo ^ ((~BCu) & BCa);
        Abu = BCu ^ ((~BCa) & BCe);

        Ebo ^= Do; BCa = rotl64(Ebo, 28);
        Egu ^= Du; BCe = rotl64(Egu, 20);
        Eka ^= Da; BCi = rotl64(Eka, 3);
        Eme ^= De; BCo = rotl64(Eme, 45);
        Esi ^= Di; BCu = rotl64(Esi, 61);
        Aga = BCa ^ ((~BCe) & BCi);
        Age = BCe ^ ((~BCi) & BCo);
        Agi = BCi ^ ((~BCo) & BCu);
        Ago = BCo ^ ((~BCu) & BCa);
        Agu = BCu ^ ((~BCa) & BCe);

        Ebe ^= De; BCa = rotl64(Ebe, 1);
        Egi ^= Di; BCe = rotl64(Egi, 6);
        Eko ^= Do; BCi = rotl64(Eko, 25);
        Emu ^= Du; BCo = rotl64(Emu, 8);
        Esa ^= Da; BCu = rotl64(Esa, 18);
        Aka = BCa ^ ((~BCe) & BCi);
        Ake = BCe ^ ((~BCi) & BCo);
        Aki = BCi ^ ((~BCo) & BCu);
        Ako = BCo ^ ((~BCu) & BCa);
        Aku = BCu ^ ((~BCa) & BCe);

        Ebu ^= Du; BCa = rotl64(Ebu, 27);
        Ega ^= Da; BCe = rotl64(Ega, 36);
        Eke ^= De; BCi = rotl64(Eke, 10);
        Emi ^= Di; BCo = rotl64(Emi, 15);
        Eso ^= Do; BCu = rotl64(Eso, 56);
        Ama = BCa ^ ((~BCe) & BCi);
        Ame = BCe ^ ((~BCi) & BCo);
        Ami = BCi ^ ((~BCo) & BCu);
        Amo = BCo ^ ((~BCu) & BCa);
        Amu = BCu ^ ((~BCa) & BCe);

        Ebi ^= Di; BCa = rotl64(Ebi, 62);
        Ego ^= Do; BCe = rotl64(Ego, 55);
        Eku ^= Du; BCi = rotl64(Eku, 39);
        Ema ^= Da; BCo = rotl64(Ema, 41);
        Ese ^= De; BCu = rotl64(Ese, 2);
        Asa = BCa ^ ((~BCe) & BCi);
        Ase = BCe ^ ((~BCi) & BCo);
        Asi = BCi ^ ((~BCo) & BCu);
        Aso = BCo ^ ((~BCu) & BCa);
        Asu = BCu ^ ((~BCa) & BCe);
    }

    st[0]  = Aba; st[1]  = Abe; st[2]  = Abi; st[3]  = Abo; st[4]  = Abu;
    st[5]  = Aga; st[6]  = Age; st[7]  = Agi; st[8]  = Ago; st[9]  = Agu;
    st[10] = Aka; st[11] = Ake; st[12] = Aki; st[13] = Ako; st[14] = Aku;
    st[15] = Ama; st[16] = Ame; st[17] = Ami; st[18] = Amo; st[19] = Amu;
    st[20] = Asa; st[21] = Ase; st[22] = Asi; st[23] = Aso; st[24] = Asu;
}

static inline void xor_byte_into_state(uint64_t s[25], size_t pos, uint8_t b) {
    s[pos >> 3] ^= ((uint64_t)b) << ((pos & 7U) << 3);
}

static inline uint8_t read_byte_from_state(const uint64_t s[25], size_t pos) {
    return (uint8_t)(s[pos >> 3] >> ((pos & 7U) << 3));
}

static void keccak_init_rate(keccak_ctx *ctx, size_t rate) {
    memset(ctx->s, 0, sizeof(ctx->s));
    ctx->pos = 0;
    ctx->rate = rate;
}

static void keccak_absorb_bytes(keccak_ctx *ctx, const uint8_t *in, size_t len) {
    if (len == 0) return;
    size_t pos = ctx->pos;
    size_t rate = ctx->rate;

    /* Align pos to 8-byte boundary or finish current partial block */
    while (len > 0 && (pos & 7U) != 0) {
        xor_byte_into_state(ctx->s, pos, *in++);
        pos++;
        len--;
        if (pos == rate) {
            keccak_f1600(ctx->s);
            pos = 0;
        }
    }

    /* Absorb full 8-byte words */
    while (len >= 8U) {
        if (pos == 0 && len >= rate) {
            size_t words = rate >> 3;
            for (size_t w = 0; w < words; w++) {
                ctx->s[w] ^= load64_le(in + w * 8U);
            }
            in += rate;
            len -= rate;
            keccak_f1600(ctx->s);
        } else {
            ctx->s[pos >> 3] ^= load64_le(in);
            in += 8U;
            len -= 8U;
            pos += 8U;
            if (pos == rate) {
                keccak_f1600(ctx->s);
                pos = 0;
            }
        }
    }

    /* Remaining < 8 bytes */
    while (len > 0) {
        xor_byte_into_state(ctx->s, pos, *in++);
        pos++;
        len--;
        if (pos == rate) {
            keccak_f1600(ctx->s);
            pos = 0;
        }
    }

    ctx->pos = pos;
}

static void keccak_pad(keccak_ctx *ctx, uint8_t domain_sep) {
    xor_byte_into_state(ctx->s, ctx->pos, domain_sep);
    xor_byte_into_state(ctx->s, ctx->rate - 1U, 0x80U);
    keccak_f1600(ctx->s);
    ctx->pos = 0;
}

void sha3_256_init(keccak_ctx *ctx) {
    keccak_init_rate(ctx, KECCAK_RATE_256);
}

void sha3_256_absorb(keccak_ctx *ctx, const uint8_t *in, size_t len) {
    keccak_absorb_bytes(ctx, in, len);
}

void sha3_256_final(uint8_t out[32], keccak_ctx *ctx) {
    keccak_pad(ctx, 0x06U);
    store64_le(out + 0,  ctx->s[0]);
    store64_le(out + 8,  ctx->s[1]);
    store64_le(out + 16, ctx->s[2]);
    store64_le(out + 24, ctx->s[3]);
}

void sha3_256_once(uint8_t out[32], const uint8_t *in, size_t len) {
    keccak_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_absorb(&ctx, in, len);
    sha3_256_final(out, &ctx);
}

void shake256_init(keccak_ctx *ctx) {
    keccak_init_rate(ctx, KECCAK_RATE_256);
}

void shake256_absorb(keccak_ctx *ctx, const uint8_t *in, size_t len) {
    keccak_absorb_bytes(ctx, in, len);
}

void shake256_finalize(keccak_ctx *ctx) {
    keccak_pad(ctx, 0x1FU);
}

void shake256_squeeze(uint8_t *out, size_t out_len, keccak_ctx *ctx) {
    if (out_len == 0) return;
    size_t pos = ctx->pos;
    size_t rate = ctx->rate;

    while (out_len > 0 && (pos & 7U) != 0) {
        if (pos == rate) {
            keccak_f1600(ctx->s);
            pos = 0;
        }
        *out++ = read_byte_from_state(ctx->s, pos++);
        out_len--;
    }

    while (out_len >= 8U) {
        if (pos == rate) {
            keccak_f1600(ctx->s);
            pos = 0;
        }
        if (pos == 0 && out_len >= rate) {
            size_t words = rate >> 3;
            for (size_t w = 0; w < words; w++) {
                store64_le(out + w * 8U, ctx->s[w]);
            }
            out += rate;
            out_len -= rate;
            pos = rate;
        } else {
            store64_le(out, ctx->s[pos >> 3]);
            out += 8U;
            out_len -= 8U;
            pos += 8U;
        }
    }

    while (out_len > 0) {
        if (pos == rate) {
            keccak_f1600(ctx->s);
            pos = 0;
        }
        *out++ = read_byte_from_state(ctx->s, pos++);
        out_len--;
    }

    ctx->pos = pos;
}

void shake256_once(uint8_t *out, size_t out_len, const uint8_t *in, size_t len) {
    keccak_ctx ctx;
    shake256_init(&ctx);
    shake256_absorb(&ctx, in, len);
    shake256_finalize(&ctx);
    shake256_squeeze(out, out_len, &ctx);
}
