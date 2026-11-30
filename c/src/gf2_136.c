/*
 * Constant-Time Portable C99 GF(2^136) Arithmetic + Runtime PCLMULQDQ Dispatch.
 *
 * Uses branchless, lookup-free 4-way bit-spaced carryless multiplication
 * (bmul32 -> 64x64 Karatsuba -> 3-limb 136x136 Karatsuba) + 2-step reduction
 * mod X^136 + X^5 + X^3 + X^2 + 1.
 */

#include "gf2_136.h"
#include "cpu_features.h"

/* Constant-time 32x32 -> 64 carryless multiply using 4-bit spaced integer mul. */
static inline uint64_t bmul32(uint32_t x, uint32_t y) {
    const uint64_t M = 0x1111111111111111ULL;
    uint64_t a0 = x & 0x11111111U;
    uint64_t a1 = (x >> 1) & 0x11111111U;
    uint64_t a2 = (x >> 2) & 0x11111111U;
    uint64_t a3 = (x >> 3) & 0x11111111U;
    uint64_t b0 = y & 0x11111111U;
    uint64_t b1 = (y >> 1) & 0x11111111U;
    uint64_t b2 = (y >> 2) & 0x11111111U;
    uint64_t b3 = (y >> 3) & 0x11111111U;

    uint64_t z0 = (a0 * b0) & M;
    uint64_t z1 = ((a0 * b1) ^ (a1 * b0)) & M;
    uint64_t z2 = ((a0 * b2) ^ (a1 * b1) ^ (a2 * b0)) & M;
    uint64_t z3 = ((a0 * b3) ^ (a1 * b2) ^ (a2 * b1) ^ (a3 * b0)) & M;
    uint64_t z4 = ((a1 * b3) ^ (a2 * b2) ^ (a3 * b1)) & M;
    uint64_t z5 = ((a2 * b3) ^ (a3 * b2)) & M;
    uint64_t z6 = (a3 * b3) & M;

    return z0 ^ (z1 << 1) ^ (z2 << 2) ^ (z3 << 3) ^ (z4 << 4) ^ (z5 << 5) ^ (z6 << 6);
}

/* Constant-time 64x64 -> 128 carryless multiply via Karatsuba on bmul32. */
static inline void clmul64_ct(uint64_t *lo, uint64_t *hi, uint64_t x, uint64_t y) {
    uint32_t x0 = (uint32_t)x, x1 = (uint32_t)(x >> 32);
    uint32_t y0 = (uint32_t)y, y1 = (uint32_t)(y >> 32);
    uint64_t m0 = bmul32(x0, y0);
    uint64_t m2 = bmul32(x1, y1);
    uint64_t m1 = bmul32(x0 ^ x1, y0 ^ y1) ^ m0 ^ m2;
    *lo = m0 ^ (m1 << 32);
    *hi = m2 ^ (m1 >> 32);
}

/* Spread 32 bits into even bit positions of a 64-bit word (polynomial square). */
static inline uint64_t spread32(uint32_t v) {
    uint64_t x = v;
    x = (x | (x << 16)) & 0x0000FFFF0000FFFFULL;
    x = (x | (x << 8))  & 0x00FF00FF00FF00FFULL;
    x = (x | (x << 4))  & 0x0F0F0F0F0F0F0F0FULL;
    x = (x | (x << 2))  & 0x3333333333333333ULL;
    x = (x | (x << 1))  & 0x5555555555555555ULL;
    return x;
}

static inline gf2_136 reduce_271_portable(
    uint64_t p0, uint64_t p1, uint64_t p2, uint64_t p3, uint64_t p4
) {
    uint64_t h0 = (p2 >> 8) | (p3 << 56);
    uint64_t h1 = (p3 >> 8) | (p4 << 56);
    uint64_t h2 = p4 >> 8;

    uint64_t f0 = h0 ^ (h0 << 2) ^ (h0 << 3) ^ (h0 << 5);
    uint64_t f1 = h1 ^ (h1 << 2) ^ (h1 << 3) ^ (h1 << 5)
                     ^ (h0 >> 62) ^ (h0 >> 61) ^ (h0 >> 59);
    uint64_t f2 = h2 ^ (h2 << 2) ^ (h2 << 3) ^ (h2 << 5)
                     ^ (h1 >> 62) ^ (h1 >> 61) ^ (h1 >> 59);

    uint64_t top = f2 >> 8;
    f0 ^= top ^ (top << 2) ^ (top << 3) ^ (top << 5);

    gf2_136 r;
    r.lo  = p0 ^ f0;
    r.mid = p1 ^ f1;
    r.hi  = (p2 ^ f2) & 0xFFULL;
    return r;
}

static void mul_unreduced_portable(uint64_t out[5], gf2_136 a, gf2_136 b) {
    uint64_t a0 = a.lo, a1 = a.mid, a2 = a.hi & 0xFFULL;
    uint64_t b0 = b.lo, b1 = b.mid, b2 = b.hi & 0xFFULL;

    uint64_t m0_l, m0_h, m1_l, m1_h, m2_l, m2_h;
    uint64_t m01_l, m01_h, m02_l, m02_h, m12_l, m12_h;

    clmul64_ct(&m0_l,  &m0_h,  a0,      b0);
    clmul64_ct(&m1_l,  &m1_h,  a1,      b1);
    clmul64_ct(&m2_l,  &m2_h,  a2,      b2);
    clmul64_ct(&m01_l, &m01_h, a0 ^ a1, b0 ^ b1);
    clmul64_ct(&m02_l, &m02_h, a0 ^ a2, b0 ^ b2);
    clmul64_ct(&m12_l, &m12_h, a1 ^ a2, b1 ^ b2);
    (void)m2_h; /* always 0 since a2, b2 < 256 */

    uint64_t t1_l = m01_l ^ m0_l ^ m1_l;
    uint64_t t1_h = m01_h ^ m0_h ^ m1_h;
    uint64_t t2_l = m02_l ^ m0_l ^ m2_l ^ m1_l;
    uint64_t t2_h = m02_h ^ m0_h ^ m2_h ^ m1_h;
    uint64_t t3_l = m12_l ^ m1_l ^ m2_l;
    uint64_t t3_h = m12_h ^ m1_h ^ m2_h;

    out[0] = m0_l;
    out[1] = m0_h ^ t1_l;
    out[2] = t1_h ^ t2_l;
    out[3] = t2_h ^ t3_l;
    out[4] = t3_h ^ m2_l;
}

static gf2_136 gf2_136_mul_portable(gf2_136 a, gf2_136 b) {
    uint64_t p[5];
    mul_unreduced_portable(p, a, b);
    return reduce_271_portable(p[0], p[1], p[2], p[3], p[4]);
}

static gf2_136 gf2_136_sq_portable(gf2_136 a) {
    uint64_t p0 = spread32((uint32_t)a.lo);
    uint64_t p1 = spread32((uint32_t)(a.lo >> 32));
    uint64_t p2 = spread32((uint32_t)a.mid);
    uint64_t p3 = spread32((uint32_t)(a.mid >> 32));
    uint64_t p4 = spread32((uint32_t)(a.hi & 0xFFULL));
    return reduce_271_portable(p0, p1, p2, p3, p4);
}

gf2_136 gf2_136_mul(gf2_136 a, gf2_136 b) {
#if !defined(POLARON_NO_SIMD) && (defined(__x86_64__) || defined(__amd64__)) && \
    (defined(__GNUC__) || defined(__clang__))
    if (polaron_cpu_features() & POLARON_CPU_PCLMUL) {
        return gf2_136_mul_pclmul(a, b);
    }
#endif
    return gf2_136_mul_portable(a, b);
}

gf2_136 gf2_136_sq(gf2_136 a) {
#if !defined(POLARON_NO_SIMD) && (defined(__x86_64__) || defined(__amd64__)) && \
    (defined(__GNUC__) || defined(__clang__))
    if (polaron_cpu_features() & POLARON_CPU_PCLMUL) {
        return gf2_136_sq_pclmul(a);
    }
#endif
    return gf2_136_sq_portable(a);
}

void gf2_136_mul_batch(gf2_136 *out, const gf2_136 *a, const gf2_136 *b, size_t count) {
#if !defined(POLARON_NO_SIMD) && (defined(__x86_64__) || defined(__amd64__)) && \
    (defined(__GNUC__) || defined(__clang__))
    if (polaron_cpu_features() & POLARON_CPU_PCLMUL) {
        gf2_136_mul_batch_pclmul(out, a, b, count);
        return;
    }
#endif
    for (size_t i = 0; i < count; i++) {
        out[i] = gf2_136_mul_portable(a[i], b[i]);
    }
}

gf2_136 gf2_136_inner_prod(const gf2_136 *a, const gf2_136 *b, size_t count) {
#if !defined(POLARON_NO_SIMD) && (defined(__x86_64__) || defined(__amd64__)) && \
    (defined(__GNUC__) || defined(__clang__))
    if (polaron_cpu_features() & POLARON_CPU_PCLMUL) {
        return gf2_136_inner_prod_pclmul(a, b, count);
    }
#endif
    uint64_t acc[5] = {0, 0, 0, 0, 0};
    for (size_t i = 0; i < count; i++) {
        uint64_t p[5];
        mul_unreduced_portable(p, a[i], b[i]);
        acc[0] ^= p[0];
        acc[1] ^= p[1];
        acc[2] ^= p[2];
        acc[3] ^= p[3];
        acc[4] ^= p[4];
    }
    return reduce_271_portable(acc[0], acc[1], acc[2], acc[3], acc[4]);
}
