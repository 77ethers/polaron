/*
 * Standalone Constant-Time RFC 8032 Ed25519 Implementation in Portable C99.
 *
 * Arithmetic & Side-Channel Hardening:
 *   - Base field F_p (p = 2^255 - 19) using 10 signed 32-bit limbs (radix 2^25.5)
 *     with 64-bit accumulators and portable ISO C99 biased-shift carries (zero
 *     __uint128_t, zero undefined/implementation-defined signed right shifts).
 *   - Complete unified twisted Edwards extended-coordinate addition (add-2008-hwcd-3)
 *     and complete doubling (dbl-2008-hwcd).
 *   - Constant-time 4-bit fixed-window scalar multiplication with full linear
 *     branchless table scan (zero secret-dependent branches or memory accesses).
 *   - Strict RFC 8032 canonical checks (S < L, y < p, !(x == 0 && sign == 1)).
 *   - Explicit volatile zeroization of all secret scalar/nonce/table buffers.
 */

#include "ed25519.h"
#include "sha512.h"
#include "polaron.h"
#include "ct_verify.h"
#include <string.h>

typedef int32_t fe[10];

/* =========================================================================
 * Portable ISO C99 Branchless Helpers & 10-Limb F_p (p = 2^255 - 19)
 * ========================================================================= */

/* Portable floor(x / 2^k) for |x| < 2^61 using unsigned shift on biased value. */
static inline int64_t sar16(int64_t x) {
    return (int64_t)(((uint64_t)(x + ((int64_t)1 << 62))) >> 16) - ((int64_t)1 << 46);
}
static inline int64_t sar25(int64_t x) {
    return (int64_t)(((uint64_t)(x + ((int64_t)1 << 62))) >> 25) - ((int64_t)1 << 37);
}
static inline int64_t sar26(int64_t x) {
    return (int64_t)(((uint64_t)(x + ((int64_t)1 << 62))) >> 26) - ((int64_t)1 << 36);
}

static inline uint32_t load32_le(const uint8_t *p) {
    return ((uint32_t)p[0])       | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline uint32_t load24_le(const uint8_t *p) {
    return ((uint32_t)p[0]) | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16);
}

/* Constant-time equality mask: returns -1 (all 1s) if a == b, else 0. */
static inline int32_t ct_eq_mask32(uint32_t a, uint32_t b) {
    uint32_t x = a ^ b;
    uint32_t nz = (x | (uint32_t)(0U - x)) >> 31; /* 1 if a != b, 0 if a == b */
    return (int32_t)polaron_ct_barrier_u32(nz - 1U); /* 0 if a != b, -1 if a == b */
}

static const fe FE_ZERO = { 0 };
static const fe FE_ONE  = { 1 };

/* Verified RFC 8032 constants in 10-limb radix 2^25.5 (mod p = 2^255 - 19):
 *   d       = -121665 / 121666 mod p
 *   2*d     = -243330 / 121666 mod p
 *   sqrt(-1)= 2^((p-1)/4) mod p
 *   Bx, By  = Ed25519 basepoint B
 */
static const fe FE_D = {
    -10913610, 13857413, -15372611, 6949391, 114729,
    -8787816, -6275908, -3247719, -18696448, -12055116
};
static const fe FE_D2 = {
    -21827239, -5839606, -30745221, 13898782, 229458,
    15978800, -12551817, -6495438, 29715968, 9444199
};
static const fe FE_SQRT_M1 = {
    -32595792, -7943725, 9377950, 3500415, 12389472,
    -272473, -25146209, -2005654, 326686, 11406482
};
static const fe FE_BX = {
    -14297830, -7645148, 16144683, -16471763, 27570974,
    -2696100, -26142465, 8378389, 20764389, 8758491
};
static const fe FE_BY = {
    -26843541, -6710886, 13421773, -13421773, 26843546,
    6710886, -13421773, 13421773, -26843546, -6710886
};

static const uint8_t L_ORDER[32] = {
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
    0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10
};

static inline void fe_copy(fe h, const fe f) {
    for (int i = 0; i < 10; i++) h[i] = f[i];
}

static inline void fe_add(fe h, const fe f, const fe g) {
    for (int i = 0; i < 10; i++) h[i] = f[i] + g[i];
}

static inline void fe_sub(fe h, const fe f, const fe g) {
    for (int i = 0; i < 10; i++) h[i] = f[i] - g[i];
}

static inline void fe_neg(fe h, const fe f) {
    for (int i = 0; i < 10; i++) h[i] = -f[i];
}

static void fe_carry_from64(fe h, int64_t t[10]) {
    int64_t c;
    c = sar26(t[0] + (1LL << 25)); t[1] += c; t[0] -= c * (1LL << 26);
    c = sar25(t[1] + (1LL << 24)); t[2] += c; t[1] -= c * (1LL << 25);
    c = sar26(t[2] + (1LL << 25)); t[3] += c; t[2] -= c * (1LL << 26);
    c = sar25(t[3] + (1LL << 24)); t[4] += c; t[3] -= c * (1LL << 25);
    c = sar26(t[4] + (1LL << 25)); t[5] += c; t[4] -= c * (1LL << 26);
    c = sar25(t[5] + (1LL << 24)); t[6] += c; t[5] -= c * (1LL << 25);
    c = sar26(t[6] + (1LL << 25)); t[7] += c; t[6] -= c * (1LL << 26);
    c = sar25(t[7] + (1LL << 24)); t[8] += c; t[7] -= c * (1LL << 25);
    c = sar26(t[8] + (1LL << 25)); t[9] += c; t[8] -= c * (1LL << 26);
    c = sar25(t[9] + (1LL << 24)); t[0] += c * 19LL; t[9] -= c * (1LL << 25);
    c = sar26(t[0] + (1LL << 25)); t[1] += c; t[0] -= c * (1LL << 26);
    for (int i = 0; i < 10; i++) h[i] = (int32_t)t[i];
}

static void fe_mul(fe h, const fe f, const fe g) {
    int64_t f0 = f[0], f1 = f[1], f2 = f[2], f3 = f[3], f4 = f[4];
    int64_t f5 = f[5], f6 = f[6], f7 = f[7], f8 = f[8], f9 = f[9];
    int64_t g0 = g[0], g1 = g[1], g2 = g[2], g3 = g[3], g4 = g[4];
    int64_t g5 = g[5], g6 = g[6], g7 = g[7], g8 = g[8], g9 = g[9];

    int64_t g1_19 = 19LL * g1, g2_19 = 19LL * g2, g3_19 = 19LL * g3;
    int64_t g4_19 = 19LL * g4, g5_19 = 19LL * g5, g6_19 = 19LL * g6;
    int64_t g7_19 = 19LL * g7, g8_19 = 19LL * g8, g9_19 = 19LL * g9;

    int64_t f1_2 = 2LL * f1, f3_2 = 2LL * f3, f5_2 = 2LL * f5;
    int64_t f7_2 = 2LL * f7, f9_2 = 2LL * f9;

    int64_t t[10];
    t[0] = f0*g0    + f1_2*g9_19 + f2*g8_19   + f3_2*g7_19 + f4*g6_19
         + f5_2*g5_19 + f6*g4_19 + f7_2*g3_19 + f8*g2_19   + f9_2*g1_19;
    t[1] = f0*g1    + f1*g0      + f2*g9_19   + f3*g8_19   + f4*g7_19
         + f5*g6_19 + f6*g5_19   + f7*g4_19   + f8*g3_19   + f9*g2_19;
    t[2] = f0*g2    + f1_2*g1    + f2*g0      + f3_2*g9_19 + f4*g8_19
         + f5_2*g7_19 + f6*g6_19 + f7_2*g5_19 + f8*g4_19   + f9_2*g3_19;
    t[3] = f0*g3    + f1*g2      + f2*g1      + f3*g0      + f4*g9_19
         + f5*g8_19 + f6*g7_19   + f7*g6_19   + f8*g5_19   + f9*g4_19;
    t[4] = f0*g4    + f1_2*g3    + f2*g2      + f3_2*g1    + f4*g0
         + f5_2*g9_19 + f6*g8_19 + f7_2*g7_19 + f8*g6_19   + f9_2*g5_19;
    t[5] = f0*g5    + f1*g4      + f2*g3      + f3*g2      + f4*g1
         + f5*g0    + f6*g9_19   + f7*g8_19   + f8*g7_19   + f9*g6_19;
    t[6] = f0*g6    + f1_2*g5    + f2*g4      + f3_2*g3    + f4*g2
         + f5_2*g1  + f6*g0      + f7_2*g9_19 + f8*g8_19   + f9_2*g7_19;
    t[7] = f0*g7    + f1*g6      + f2*g5      + f3*g4      + f4*g3
         + f5*g2    + f6*g1      + f7*g0      + f8*g9_19   + f9*g8_19;
    t[8] = f0*g8    + f1_2*g7    + f2*g6      + f3_2*g5    + f4*g4
         + f5_2*g3  + f6*g2      + f7_2*g1    + f8*g0      + f9_2*g9_19;
    t[9] = f0*g9    + f1*g8      + f2*g7      + f3*g6      + f4*g5
         + f5*g4    + f6*g3      + f7*g2      + f8*g1      + f9*g0;

    fe_carry_from64(h, t);
}

static void fe_sq(fe h, const fe f) {
    int64_t f0 = f[0], f1 = f[1], f2 = f[2], f3 = f[3], f4 = f[4];
    int64_t f5 = f[5], f6 = f[6], f7 = f[7], f8 = f[8], f9 = f[9];

    int64_t f0_2 = 2LL * f0, f1_2 = 2LL * f1, f2_2 = 2LL * f2;
    int64_t f3_2 = 2LL * f3, f4_2 = 2LL * f4, f5_2 = 2LL * f5;
    int64_t f6_2 = 2LL * f6, f7_2 = 2LL * f7;

    int64_t f5_38 = 38LL * f5, f6_19 = 19LL * f6, f7_38 = 38LL * f7;
    int64_t f8_19 = 19LL * f8, f9_38 = 38LL * f9;

    int64_t t[10];
    t[0] = f0*f0   + f1_2*f9_38 + f2_2*f8_19 + f3_2*f7_38 + f4_2*f6_19 + f5*f5_38;
    t[1] = f0_2*f1 + f2*f9_38   + f3_2*f8_19 + f4*f7_38   + f5_2*f6_19;
    t[2] = f0_2*f2 + f1_2*f1    + f3_2*f9_38 + f4_2*f8_19 + f5_2*f7_38 + f6*f6_19;
    t[3] = f0_2*f3 + f1_2*f2    + f4*f9_38   + f5_2*f8_19 + f6*f7_38;
    t[4] = f0_2*f4 + f1_2*f3_2  + f2*f2      + f5_2*f9_38 + f6_2*f8_19 + f7*f7_38;
    t[5] = f0_2*f5 + f1_2*f4    + f2_2*f3    + f6*f9_38   + f7_2*f8_19;
    t[6] = f0_2*f6 + f1_2*f5_2  + f2_2*f4    + f3_2*f3    + f7_2*f9_38 + f8*f8_19;
    t[7] = f0_2*f7 + f1_2*f6    + f2_2*f5    + f3_2*f4    + f8*f9_38;
    t[8] = f0_2*f8 + f1_2*f7_2  + f2_2*f6    + f3_2*f5_2  + f4*f4      + f9*f9_38;
    t[9] = f0_2*f9 + f1_2*f8    + f2_2*f7    + f3_2*f6    + f4_2*f5;

    fe_carry_from64(h, t);
}

static void fe_sq_n(fe h, const fe f, int n) {
    fe_sq(h, f);
    for (int i = 1; i < n; i++) fe_sq(h, h);
}

/* Optimal Ref10 addition chain: out = z^(p - 2) = z^(2^255 - 21) mod p (254S + 11M). */
static void fe_invert(fe out, const fe z) {
    fe t0, t1, t2, t3;
    fe_sq(t0, z);          /* 2^1 */
    fe_sq_n(t1, t0, 2);    /* 2^3 */
    fe_mul(t1, z, t1);     /* 2^3 + 1 = 9 */
    fe_mul(t0, t0, t1);    /* 2^3 + 2 + 1 = 11 */
    fe_sq(t2, t0);         /* 22 */
    fe_mul(t1, t1, t2);    /* 2^5 - 1 */
    fe_sq_n(t2, t1, 5);    /* 2^10 - 2^5 */
    fe_mul(t1, t2, t1);    /* 2^10 - 1 */
    fe_sq_n(t2, t1, 10);   /* 2^20 - 2^10 */
    fe_mul(t2, t2, t1);    /* 2^20 - 1 */
    fe_sq_n(t3, t2, 20);   /* 2^40 - 2^20 */
    fe_mul(t2, t3, t2);    /* 2^40 - 1 */
    fe_sq_n(t2, t2, 10);   /* 2^50 - 2^10 */
    fe_mul(t1, t2, t1);    /* 2^50 - 1 */
    fe_sq_n(t2, t1, 50);   /* 2^100 - 2^50 */
    fe_mul(t2, t2, t1);    /* 2^100 - 1 */
    fe_sq_n(t3, t2, 100);  /* 2^200 - 2^100 */
    fe_mul(t2, t3, t2);    /* 2^200 - 1 */
    fe_sq_n(t2, t2, 50);   /* 2^250 - 2^50 */
    fe_mul(t1, t2, t1);    /* 2^250 - 1 */
    fe_sq_n(t1, t1, 5);    /* 2^255 - 2^5 */
    fe_mul(out, t1, t0);   /* 2^255 - 21 */
}

/* Optimal Ref10 addition chain: out = z^((p - 5) / 8) = z^(2^252 - 3) mod p (251S + 10M). */
static void fe_pow22523(fe out, const fe z) {
    fe t0, t1, t2;
    fe_sq(t0, z);          /* 2^1 */
    fe_sq_n(t1, t0, 2);    /* 2^3 */
    fe_mul(t1, z, t1);     /* 9 */
    fe_mul(t0, t0, t1);    /* 11 */
    fe_sq(t0, t0);         /* 22 */
    fe_mul(t0, t1, t0);    /* 2^5 - 1 */
    fe_sq_n(t1, t0, 5);    /* 2^10 - 2^5 */
    fe_mul(t0, t1, t0);    /* 2^10 - 1 */
    fe_sq_n(t1, t0, 10);   /* 2^20 - 2^10 */
    fe_mul(t1, t1, t0);    /* 2^20 - 1 */
    fe_sq_n(t2, t1, 20);   /* 2^40 - 2^20 */
    fe_mul(t1, t2, t1);    /* 2^40 - 1 */
    fe_sq_n(t1, t1, 10);   /* 2^50 - 2^10 */
    fe_mul(t0, t1, t0);    /* 2^50 - 1 */
    fe_sq_n(t1, t0, 50);   /* 2^100 - 2^50 */
    fe_mul(t1, t1, t0);    /* 2^100 - 1 */
    fe_sq_n(t2, t1, 100);  /* 2^200 - 2^100 */
    fe_mul(t1, t2, t1);    /* 2^200 - 1 */
    fe_sq_n(t1, t1, 50);   /* 2^250 - 2^50 */
    fe_mul(t0, t1, t0);    /* 2^250 - 1 */
    fe_sq_n(t0, t0, 2);    /* 2^252 - 4 */
    fe_mul(out, t0, z);    /* 2^252 - 3 */
}

/* Canonical packing into 32-byte little-endian representation in [0, p - 1]. */
static void fe_tobytes(uint8_t s[32], const fe h) {
    /* 1. Tight signed carry pass: |t[2k]| <= 2^25, |t[2k+1]| <= 2^24 + 1 => |val| < p. */
    int64_t t[10];
    for (int i = 0; i < 10; i++) t[i] = (int64_t)h[i];
    fe norm;
    fe_carry_from64(norm, t);

    /* 2. Add p so value is strictly in (0, 2p), then floor-carry into [0, 2^255 - 1]. */
    static const int64_t P_LIMBS[10] = {
        0x3ffffedLL, 0x1ffffffLL, 0x3ffffffLL, 0x1ffffffLL, 0x3ffffffLL,
        0x1ffffffLL, 0x3ffffffLL, 0x1ffffffLL, 0x3ffffffLL, 0x1ffffffLL
    };
    for (int i = 0; i < 10; i++) t[i] = (int64_t)norm[i] + P_LIMBS[i];

    int64_t c;
    c = sar26(t[0]); t[1] += c; t[0] -= c * (1LL << 26);
    c = sar25(t[1]); t[2] += c; t[1] -= c * (1LL << 25);
    c = sar26(t[2]); t[3] += c; t[2] -= c * (1LL << 26);
    c = sar25(t[3]); t[4] += c; t[3] -= c * (1LL << 25);
    c = sar26(t[4]); t[5] += c; t[4] -= c * (1LL << 26);
    c = sar25(t[5]); t[6] += c; t[5] -= c * (1LL << 25);
    c = sar26(t[6]); t[7] += c; t[6] -= c * (1LL << 26);
    c = sar25(t[7]); t[8] += c; t[7] -= c * (1LL << 25);
    c = sar26(t[8]); t[9] += c; t[8] -= c * (1LL << 26);
    c = sar25(t[9]); t[0] += c * 19LL; t[9] -= c * (1LL << 25);
    /* Second floor-carry pass (handles c * 19 carry-out from t[0] when c == 1). */
    c = sar26(t[0]); t[1] += c; t[0] -= c * (1LL << 26);
    c = sar25(t[1]); t[2] += c; t[1] -= c * (1LL << 25);
    c = sar26(t[2]); t[3] += c; t[2] -= c * (1LL << 26);
    c = sar25(t[3]); t[4] += c; t[3] -= c * (1LL << 25);
    c = sar26(t[4]); t[5] += c; t[4] -= c * (1LL << 26);
    c = sar25(t[5]); t[6] += c; t[5] -= c * (1LL << 25);
    c = sar26(t[6]); t[7] += c; t[6] -= c * (1LL << 26);
    c = sar25(t[7]); t[8] += c; t[7] -= c * (1LL << 25);
    c = sar26(t[8]); t[9] += c; t[8] -= c * (1LL << 26);

    /* 3. Conditional subtraction of p if value in [p, 2^255 - 1]. */
    int64_t m[10], borrow = 0;
    for (int i = 0; i < 10; i++) {
        int64_t mask = (i & 1) ? 0x1ffffffLL : 0x3ffffffLL;
        int64_t diff = t[i] - P_LIMBS[i] - borrow;
        borrow = (int64_t)((uint64_t)diff >> 63);
        m[i] = diff & mask;
    }
    /* Select m if borrow == 0 (value >= p), else keep t. */
    int64_t use_m = (int64_t)polaron_ct_barrier_u64((uint64_t)(borrow - 1LL));
    uint32_t u[10];
    for (int i = 0; i < 10; i++) {
        u[i] = (uint32_t)(t[i] ^ (use_m & (t[i] ^ m[i])));
    }

    /* 4. Pack 10 canonical limbs (26,25,26,25,26,25,26,25,26,25 bits) into 32 LE bytes. */
    s[0]  = (uint8_t)(u[0]);
    s[1]  = (uint8_t)(u[0] >> 8);
    s[2]  = (uint8_t)(u[0] >> 16);
    s[3]  = (uint8_t)((u[0] >> 24) | (u[1] << 2));
    s[4]  = (uint8_t)(u[1] >> 6);
    s[5]  = (uint8_t)(u[1] >> 14);
    s[6]  = (uint8_t)((u[1] >> 22) | (u[2] << 3));
    s[7]  = (uint8_t)(u[2] >> 5);
    s[8]  = (uint8_t)(u[2] >> 13);
    s[9]  = (uint8_t)((u[2] >> 21) | (u[3] << 5));
    s[10] = (uint8_t)(u[3] >> 3);
    s[11] = (uint8_t)(u[3] >> 11);
    s[12] = (uint8_t)((u[3] >> 19) | (u[4] << 6));
    s[13] = (uint8_t)(u[4] >> 2);
    s[14] = (uint8_t)(u[4] >> 10);
    s[15] = (uint8_t)(u[4] >> 18);
    s[16] = (uint8_t)(u[5]);
    s[17] = (uint8_t)(u[5] >> 8);
    s[18] = (uint8_t)(u[5] >> 16);
    s[19] = (uint8_t)((u[5] >> 24) | (u[6] << 1));
    s[20] = (uint8_t)(u[6] >> 7);
    s[21] = (uint8_t)(u[6] >> 15);
    s[22] = (uint8_t)((u[6] >> 23) | (u[7] << 3));
    s[23] = (uint8_t)(u[7] >> 5);
    s[24] = (uint8_t)(u[7] >> 13);
    s[25] = (uint8_t)((u[7] >> 21) | (u[8] << 4));
    s[26] = (uint8_t)(u[8] >> 4);
    s[27] = (uint8_t)(u[8] >> 12);
    s[28] = (uint8_t)((u[8] >> 20) | (u[9] << 6));
    s[29] = (uint8_t)(u[9] >> 2);
    s[30] = (uint8_t)(u[9] >> 10);
    s[31] = (uint8_t)(u[9] >> 18);
}

static void fe_frombytes(fe h, const uint8_t s[32]) {
    int64_t t[10];
    t[0] = (int64_t)(load32_le(s + 0) & 0x3ffffffU);
    t[1] = (int64_t)((load32_le(s + 3) >> 2) & 0x1ffffffU);
    t[2] = (int64_t)((load32_le(s + 6) >> 3) & 0x3ffffffU);
    t[3] = (int64_t)((load32_le(s + 9) >> 5) & 0x1ffffffU);
    t[4] = (int64_t)((load32_le(s + 12) >> 6) & 0x3ffffffU);
    t[5] = (int64_t)(load32_le(s + 16) & 0x1ffffffU);
    t[6] = (int64_t)((load32_le(s + 19) >> 1) & 0x3ffffffU);
    t[7] = (int64_t)((load32_le(s + 22) >> 3) & 0x1ffffffU);
    t[8] = (int64_t)((load32_le(s + 25) >> 4) & 0x3ffffffU);
    t[9] = (int64_t)((load24_le(s + 28) >> 6) | ((uint32_t)(s[31] & 0x7FU) << 18));
    fe_carry_from64(h, t);
}

static int ct_memcmp32(const uint8_t a[32], const uint8_t b[32]) {
    uint8_t diff = 0;
    for (int i = 0; i < 32; i++) diff |= (uint8_t)(a[i] ^ b[i]);
    return (int)diff;
}

static int fe_neq(const fe a, const fe b) {
    uint8_t c[32], d[32];
    fe_tobytes(c, a);
    fe_tobytes(d, b);
    return ct_memcmp32(c, d);
}

static uint8_t fe_parity(const fe a) {
    uint8_t d[32];
    fe_tobytes(d, a);
    return (uint8_t)(d[0] & 1U);
}

/* Check canonical y < 2^255 - 19 (ignoring sign bit 255). Returns 0 if valid, -1 else. */
static int check_canonical_y(const uint8_t enc[32]) {
    uint8_t y31 = (uint8_t)(enc[31] & 0x7FU);
    uint8_t all_top_ff = (uint8_t)(y31 ^ 0x7FU);
    for (int i = 1; i <= 30; i++) {
        all_top_ff |= (uint8_t)(enc[i] ^ 0xFFU);
    }
    if (all_top_ff == 0 && enc[0] >= 0xEDU) {
        return -1;
    }
    return 0;
}

/* =========================================================================
 * Twisted Edwards Curve Group Operations (Extended Coordinates X:Y:Z:T)
 * ========================================================================= */

typedef struct {
    fe X, Y, Z, T;
} ge_p3;

static void pt_identity(ge_p3 *r) {
    fe_copy(r->X, FE_ZERO);
    fe_copy(r->Y, FE_ONE);
    fe_copy(r->Z, FE_ONE);
    fe_copy(r->T, FE_ZERO);
}

/* Complete unified twisted Edwards addition: r = p + q (add-2008-hwcd-3). */
static void pt_add(ge_p3 *r, const ge_p3 *p, const ge_p3 *q) {
    fe a, b, c, d, t, e, f, g, h;
    fe_sub(a, p->Y, p->X);
    fe_sub(t, q->Y, q->X);
    fe_mul(a, a, t);
    fe_add(b, p->X, p->Y);
    fe_add(t, q->X, q->Y);
    fe_mul(b, b, t);
    fe_mul(c, p->T, q->T);
    fe_mul(c, c, FE_D2);
    fe_mul(d, p->Z, q->Z);
    fe_add(d, d, d);
    fe_sub(e, b, a);
    fe_sub(f, d, c);
    fe_add(g, d, c);
    fe_add(h, b, a);

    fe_mul(r->X, e, f);
    fe_mul(r->Y, g, h);
    fe_mul(r->Z, f, g);
    fe_mul(r->T, e, h);
}

/* Complete twisted Edwards doubling for a = -1: r = 2 * p (dbl-2008-hwcd, 4S + 4M). */
static void pt_dbl(ge_p3 *r, const ge_p3 *p) {
    fe a, b, c, e, f, g, h, t;
    fe_sq(a, p->X);
    fe_sq(b, p->Y);
    fe_sq(c, p->Z);
    fe_add(c, c, c);
    fe_add(t, p->X, p->Y);
    fe_sq(e, t);
    fe_sub(e, e, a);
    fe_sub(e, e, b);        /* E = (X + Y)^2 - X^2 - Y^2 = 2*X*Y */
    fe_sub(g, b, a);        /* G = Y^2 - X^2 */
    fe_sub(f, g, c);        /* F = G - 2*Z^2 */
    fe_add(t, a, b);
    fe_neg(h, t);           /* H = -X^2 - Y^2 */

    fe_mul(r->X, e, f);
    fe_mul(r->Y, g, h);
    fe_mul(r->Z, f, g);
    fe_mul(r->T, e, h);
}

/* Constant-time full linear scan select: out = tbl[idx] (0 <= idx < 16). */
static void pt_select16(ge_p3 *out, const ge_p3 tbl[16], uint32_t idx) {
    for (int i = 0; i < 10; i++) {
        out->X[i] = 0; out->Y[i] = 0; out->Z[i] = 0; out->T[i] = 0;
    }
    for (uint32_t k = 0; k < 16U; k++) {
        int32_t mask = ct_eq_mask32(k, idx);
        for (int i = 0; i < 10; i++) {
            out->X[i] |= tbl[k].X[i] & mask;
            out->Y[i] |= tbl[k].Y[i] & mask;
            out->Z[i] |= tbl[k].Z[i] & mask;
            out->T[i] |= tbl[k].T[i] & mask;
        }
    }
}

/* Constant-time 4-bit fixed-window scalar multiplication: r = [s]q. */
static void pt_scalarmult(ge_p3 *r, const ge_p3 *q, const uint8_t s[32]) {
    ge_p3 tbl[16];
    pt_identity(&tbl[0]);
    tbl[1] = *q;
    pt_dbl(&tbl[2], &tbl[1]);
    for (int k = 3; k < 16; k++) {
        pt_add(&tbl[k], &tbl[k - 1], &tbl[1]);
    }

    ge_p3 acc, tmp;
    uint32_t top_nib = (uint32_t)(s[31] >> 4);
    pt_select16(&acc, tbl, top_nib);

    for (int i = 62; i >= 0; i--) {
        pt_dbl(&acc, &acc);
        pt_dbl(&acc, &acc);
        pt_dbl(&acc, &acc);
        pt_dbl(&acc, &acc);
        uint32_t nib = (uint32_t)((s[i >> 1] >> ((i & 1) << 2)) & 0x0FU);
        pt_select16(&tmp, tbl, nib);
        pt_add(&acc, &acc, &tmp);
    }

    *r = acc;
    polaron_zeroize(tbl, sizeof(tbl));
    polaron_zeroize(&acc, sizeof(acc));
    polaron_zeroize(&tmp, sizeof(tmp));
}

static void pt_scalarbase(ge_p3 *r, const uint8_t s[32]) {
    ge_p3 base;
    fe_copy(base.X, FE_BX);
    fe_copy(base.Y, FE_BY);
    fe_copy(base.Z, FE_ONE);
    fe_mul(base.T, FE_BX, FE_BY);
    pt_scalarmult(r, &base, s);
}

static void pt_pack(uint8_t r[32], const ge_p3 *p) {
    fe tx, ty, zi;
    fe_invert(zi, p->Z);
    fe_mul(tx, p->X, zi);
    fe_mul(ty, p->Y, zi);
    fe_tobytes(r, ty);
    r[31] ^= (uint8_t)(fe_parity(tx) << 7);
}

/*
 * Strict RFC 8032 point decompression into extended coordinates `r`.
 * Rejects y >= p, non-square x^2, and x == 0 with sign bit == 1.
 */
static int pt_unpack(ge_p3 *r, const uint8_t p[32]) {
    if (check_canonical_y(p) != 0) return -1;

    fe t, chk, num, den, den2, den4, den6;
    fe_copy(r->Z, FE_ONE);
    fe_frombytes(r->Y, p);
    fe_sq(num, r->Y);
    fe_mul(den, num, FE_D);
    fe_sub(num, num, r->Z); /* u = y^2 - 1 */
    fe_add(den, r->Z, den); /* v = d*y^2 + 1 */

    fe_sq(den2, den);
    fe_sq(den4, den2);
    fe_mul(den6, den4, den2);
    fe_mul(t, den6, num);
    fe_mul(t, t, den);      /* u * v^7 */

    fe_pow22523(t, t);      /* (u * v^7)^((p-5)/8) */
    fe_mul(t, t, num);
    fe_mul(t, t, den2);
    fe_mul(t, t, den);      /* x = u * v^3 * (u * v^7)^((p-5)/8) */

    fe_sq(chk, t);
    fe_mul(chk, chk, den);
    if (fe_neq(chk, num) != 0) {
        fe_mul(t, t, FE_SQRT_M1);
    }
    fe_sq(chk, t);
    fe_mul(chk, chk, den);
    if (fe_neq(chk, num) != 0) {
        return -1;
    }

    uint8_t sign = (uint8_t)(p[31] >> 7);
    uint8_t x_bytes[32];
    fe_tobytes(x_bytes, t);
    uint8_t x_is_zero = 0;
    for (int i = 0; i < 32; i++) x_is_zero |= x_bytes[i];
    if (x_is_zero == 0 && sign == 1U) {
        return -1; /* RFC 8032 Section 5.1.3: x == 0 && sign == 1 must fail */
    }

    if ((x_bytes[0] & 1U) != sign) {
        fe_neg(t, t);
    }
    fe_copy(r->X, t);
    fe_mul(r->T, r->X, r->Y);
    return 0;
}

/* =========================================================================
 * Scalar Arithmetic mod L (Constant-Time 512-bit Reduction)
 * ========================================================================= */

static void modL(uint8_t r[32], int64_t x[64]) {
    int64_t carry;
    for (int i = 63; i >= 32; --i) {
        carry = 0;
        int j;
        for (j = i - 32; j < i - 12; ++j) {
            x[j] += carry - 16LL * x[i] * (int64_t)L_ORDER[j - (i - 32)];
            carry = sar16((x[j] + 128LL) * 256LL); /* floor((x[j]+128)/256) */
            x[j] -= carry * 256LL;
        }
        x[j] += carry;
        x[i] = 0;
    }
    carry = 0;
    int64_t q = sar16(x[31] * 4096LL); /* floor(x[31]/16), portable C99 */
    for (int j = 0; j < 32; j++) {
        x[j] += carry - q * (int64_t)L_ORDER[j];
        carry = sar16(x[j] * 256LL); /* floor(x[j]/256) */
        x[j] &= 255LL;
    }
    for (int j = 0; j < 32; j++) {
        x[j] -= carry * (int64_t)L_ORDER[j];
    }
    for (int i = 0; i < 32; i++) {
        x[i + 1] += sar16(x[i] * 256LL);
        r[i] = (uint8_t)(x[i] & 255LL);
    }
}

static void reduce_scalar64(uint8_t r[32], const uint8_t h[64]) {
    int64_t x[64];
    for (int i = 0; i < 64; i++) x[i] = (int64_t)h[i];
    modL(r, x);
    polaron_zeroize(x, sizeof(x));
}

/* Strict canonical check: returns 0 iff 256-bit LE scalar s < L_ORDER, else -1. */
static int check_canonical_s(const uint8_t s[32]) {
    int borrow = 0;
    for (int i = 0; i < 32; i++) {
        int diff = (int)s[i] - (int)L_ORDER[i] - borrow;
        borrow = (diff < 0) ? 1 : 0;
    }
    return borrow ? 0 : -1;
}

/* Returns 1 iff point p has small order dividing 8 ([8]p == O), else 0. */
static int pt_is_small_order(const ge_p3 *p) {
    ge_p3 q;
    pt_dbl(&q, p);
    pt_dbl(&q, &q);
    pt_dbl(&q, &q);
    return (fe_neq(q.X, FE_ZERO) == 0 && fe_neq(q.Y, q.Z) == 0) ? 1 : 0;
}

/* =========================================================================
 * RFC 8032 Public Functions
 * ========================================================================= */

void ed25519_keygen_seed(uint8_t pk[ED25519_PK_BYTES], const uint8_t sk_seed[ED25519_SK_SEED_BYTES]) {
    if (!pk || !sk_seed) return;

    uint8_t az[64];
    ge_p3 p;

    sha512_once(az, sk_seed, 32);
    az[0]  &= 248U;
    az[31] &= 127U;
    az[31] |= 64U;

    pt_scalarbase(&p, az);
    pt_pack(pk, &p);

    polaron_zeroize(az, sizeof(az));
    polaron_zeroize(&p, sizeof(p));
}

void ed25519_sign(
    uint8_t sig[ED25519_SIG_BYTES],
    const uint8_t *msg,
    size_t msg_len,
    const uint8_t sk_seed[ED25519_SK_SEED_BYTES],
    const uint8_t pk[ED25519_PK_BYTES]
) {
    if (!sig || !sk_seed || !pk || (msg_len > 0 && !msg)) return;

    uint8_t az[64], r_hash[64], r_red[32], k_hash[64], k_red[32];
    uint8_t R_enc[32], S_enc[32];
    ge_p3 R_pt;
    sha512_ctx ctx;

    sha512_once(az, sk_seed, 32);
    az[0]  &= 248U;
    az[31] &= 127U;
    az[31] |= 64U;

    /* r = SHA512(az[32..63] || msg) mod L */
    sha512_init(&ctx);
    sha512_update(&ctx, az + 32, 32);
    if (msg_len) sha512_update(&ctx, msg, msg_len);
    sha512_final(r_hash, &ctx);
    reduce_scalar64(r_red, r_hash);

    /* R = [r]B (buffered so sig overlapping pk/sk_seed/msg cannot clobber inputs) */
    pt_scalarbase(&R_pt, r_red);
    pt_pack(R_enc, &R_pt);

    /* k = SHA512(R || pk || msg) mod L */
    sha512_init(&ctx);
    sha512_update(&ctx, R_enc, 32);
    sha512_update(&ctx, pk, 32);
    if (msg_len) sha512_update(&ctx, msg, msg_len);
    sha512_final(k_hash, &ctx);
    reduce_scalar64(k_red, k_hash);

    /* S = (r + k * a) mod L */
    int64_t x[64];
    for (int i = 0; i < 64; i++) x[i] = 0;
    for (int i = 0; i < 32; i++) x[i] = (int64_t)r_red[i];
    for (int i = 0; i < 32; i++) {
        for (int j = 0; j < 32; j++) {
            x[i + j] += (int64_t)k_red[i] * (int64_t)az[j];
        }
    }
    modL(S_enc, x);

    memcpy(sig, R_enc, 32);
    memcpy(sig + 32, S_enc, 32);

    polaron_zeroize(az, sizeof(az));
    polaron_zeroize(r_hash, sizeof(r_hash));
    polaron_zeroize(r_red, sizeof(r_red));
    polaron_zeroize(k_hash, sizeof(k_hash));
    polaron_zeroize(k_red, sizeof(k_red));
    polaron_zeroize(R_enc, sizeof(R_enc));
    polaron_zeroize(S_enc, sizeof(S_enc));
    polaron_zeroize(x, sizeof(x));
    polaron_zeroize(&R_pt, sizeof(R_pt));
}

int ed25519_verify(
    const uint8_t sig[ED25519_SIG_BYTES],
    const uint8_t *msg,
    size_t msg_len,
    const uint8_t pk[ED25519_PK_BYTES]
) {
    if (!sig || !pk || (msg_len > 0 && !msg)) return -1;

    /* Strict RFC 8032 canonical S < L check */
    if (check_canonical_s(sig + 32) != 0) return -1;

    /* Strict RFC 8032 decompression of A (pk) and R (sig[0..31]) */
    ge_p3 A_pt, R_pt;
    if (pt_unpack(&A_pt, pk) != 0) return -1;
    if (pt_unpack(&R_pt, sig) != 0) return -1;

    /* Reject small-order (torsion) points: [8]A == O or [8]R == O */
    if (pt_is_small_order(&A_pt) || pt_is_small_order(&R_pt)) return -1;

    /* k = SHA512(R || pk || msg) mod L */
    uint8_t k_hash[64], k_red[32];
    sha512_ctx ctx;
    sha512_init(&ctx);
    sha512_update(&ctx, sig, 32);
    sha512_update(&ctx, pk, 32);
    if (msg_len) sha512_update(&ctx, msg, msg_len);
    sha512_final(k_hash, &ctx);
    reduce_scalar64(k_red, k_hash);

    /* Verify [S]B == R + [k]A */
    ge_p3 lhs, kA;
    pt_scalarbase(&lhs, sig + 32);
    pt_scalarmult(&kA, &A_pt, k_red);
    pt_add(&kA, &kA, &R_pt);

    uint8_t lhs_enc[32], rhs_enc[32];
    pt_pack(lhs_enc, &lhs);
    pt_pack(rhs_enc, &kA);
    return (ct_memcmp32(lhs_enc, rhs_enc) == 0) ? 0 : -1;
}
