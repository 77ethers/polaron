/*
 * AVX2 4-Way Parallel Keccak-f[1600] Permutation.
 *
 * Compiled with -mavx2 on x86_64; invoked only when runtime CPUID confirms AVX2.
 * Constant-time: zero secret-dependent branches or memory lookups.
 */

#include "keccak_x4.h"

#if !defined(POLARON_NO_SIMD) && (defined(__x86_64__) || defined(__amd64__)) && \
    (defined(__GNUC__) || defined(__clang__))

#include <immintrin.h>

#define LOAD_LANE(st, idx)  _mm256_loadu_si256((const __m256i *)((st) + 4U * (idx)))
#define STORE_LANE(st, idx, v) _mm256_storeu_si256((__m256i *)((st) + 4U * (idx)), (v))
#define XOR(a, b)           _mm256_xor_si256((a), (b))
#define ANDNOT(a, b)        _mm256_andnot_si256((a), (b))
#define ROTL(x, r)          _mm256_or_si256(_mm256_slli_epi64((x), (r)), _mm256_srli_epi64((x), 64 - (r)))

static const uint64_t KECCAKF_RC_AVX2[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
    0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
    0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
    0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
};

void keccak_f1600_x4_avx2(uint64_t st[25 * 4]) {
    __m256i Aba = LOAD_LANE(st, 0),  Abe = LOAD_LANE(st, 1),  Abi = LOAD_LANE(st, 2),  Abo = LOAD_LANE(st, 3),  Abu = LOAD_LANE(st, 4);
    __m256i Aga = LOAD_LANE(st, 5),  Age = LOAD_LANE(st, 6),  Agi = LOAD_LANE(st, 7),  Ago = LOAD_LANE(st, 8),  Agu = LOAD_LANE(st, 9);
    __m256i Aka = LOAD_LANE(st, 10), Ake = LOAD_LANE(st, 11), Aki = LOAD_LANE(st, 12), Ako = LOAD_LANE(st, 13), Aku = LOAD_LANE(st, 14);
    __m256i Ama = LOAD_LANE(st, 15), Ame = LOAD_LANE(st, 16), Ami = LOAD_LANE(st, 17), Amo = LOAD_LANE(st, 18), Amu = LOAD_LANE(st, 19);
    __m256i Asa = LOAD_LANE(st, 20), Ase = LOAD_LANE(st, 21), Asi = LOAD_LANE(st, 22), Aso = LOAD_LANE(st, 23), Asu = LOAD_LANE(st, 24);

    __m256i Eba, Ebe, Ebi, Ebo, Ebu;
    __m256i Ega, Ege, Egi, Ego, Egu;
    __m256i Eka, Eke, Eki, Eko, Eku;
    __m256i Ema, Eme, Emi, Emo, Emu;
    __m256i Esa, Ese, Esi, Eso, Esu;

    __m256i BCa, BCe, BCi, BCo, BCu;
    __m256i Da, De, Di, Do, Du;

    for (int round = 0; round < 24; round += 2) {
        /* Round 0 (A -> E) */
        BCa = XOR(XOR(XOR(XOR(Aba, Aga), Aka), Ama), Asa);
        BCe = XOR(XOR(XOR(XOR(Abe, Age), Ake), Ame), Ase);
        BCi = XOR(XOR(XOR(XOR(Abi, Agi), Aki), Ami), Asi);
        BCo = XOR(XOR(XOR(XOR(Abo, Ago), Ako), Amo), Aso);
        BCu = XOR(XOR(XOR(XOR(Abu, Agu), Aku), Amu), Asu);

        Da = XOR(BCu, ROTL(BCe, 1));
        De = XOR(BCa, ROTL(BCi, 1));
        Di = XOR(BCe, ROTL(BCo, 1));
        Do = XOR(BCi, ROTL(BCu, 1));
        Du = XOR(BCo, ROTL(BCa, 1));

        Aba = XOR(Aba, Da); BCa = Aba;
        Age = XOR(Age, De); BCe = ROTL(Age, 44);
        Aki = XOR(Aki, Di); BCi = ROTL(Aki, 43);
        Amo = XOR(Amo, Do); BCo = ROTL(Amo, 21);
        Asu = XOR(Asu, Du); BCu = ROTL(Asu, 14);
        Eba = XOR(XOR(BCa, ANDNOT(BCe, BCi)), _mm256_set1_epi64x((long long)KECCAKF_RC_AVX2[round]));
        Ebe = XOR(BCe, ANDNOT(BCi, BCo));
        Ebi = XOR(BCi, ANDNOT(BCo, BCu));
        Ebo = XOR(BCo, ANDNOT(BCu, BCa));
        Ebu = XOR(BCu, ANDNOT(BCa, BCe));

        Abo = XOR(Abo, Do); BCa = ROTL(Abo, 28);
        Agu = XOR(Agu, Du); BCe = ROTL(Agu, 20);
        Aka = XOR(Aka, Da); BCi = ROTL(Aka, 3);
        Ame = XOR(Ame, De); BCo = ROTL(Ame, 45);
        Asi = XOR(Asi, Di); BCu = ROTL(Asi, 61);
        Ega = XOR(BCa, ANDNOT(BCe, BCi));
        Ege = XOR(BCe, ANDNOT(BCi, BCo));
        Egi = XOR(BCi, ANDNOT(BCo, BCu));
        Ego = XOR(BCo, ANDNOT(BCu, BCa));
        Egu = XOR(BCu, ANDNOT(BCa, BCe));

        Abe = XOR(Abe, De); BCa = ROTL(Abe, 1);
        Agi = XOR(Agi, Di); BCe = ROTL(Agi, 6);
        Ako = XOR(Ako, Do); BCi = ROTL(Ako, 25);
        Amu = XOR(Amu, Du); BCo = ROTL(Amu, 8);
        Asa = XOR(Asa, Da); BCu = ROTL(Asa, 18);
        Eka = XOR(BCa, ANDNOT(BCe, BCi));
        Eke = XOR(BCe, ANDNOT(BCi, BCo));
        Eki = XOR(BCi, ANDNOT(BCo, BCu));
        Eko = XOR(BCo, ANDNOT(BCu, BCa));
        Eku = XOR(BCu, ANDNOT(BCa, BCe));

        Abu = XOR(Abu, Du); BCa = ROTL(Abu, 27);
        Aga = XOR(Aga, Da); BCe = ROTL(Aga, 36);
        Ake = XOR(Ake, De); BCi = ROTL(Ake, 10);
        Ami = XOR(Ami, Di); BCo = ROTL(Ami, 15);
        Aso = XOR(Aso, Do); BCu = ROTL(Aso, 56);
        Ema = XOR(BCa, ANDNOT(BCe, BCi));
        Eme = XOR(BCe, ANDNOT(BCi, BCo));
        Emi = XOR(BCi, ANDNOT(BCo, BCu));
        Emo = XOR(BCo, ANDNOT(BCu, BCa));
        Emu = XOR(BCu, ANDNOT(BCa, BCe));

        Abi = XOR(Abi, Di); BCa = ROTL(Abi, 62);
        Ago = XOR(Ago, Do); BCe = ROTL(Ago, 55);
        Aku = XOR(Aku, Du); BCi = ROTL(Aku, 39);
        Ama = XOR(Ama, Da); BCo = ROTL(Ama, 41);
        Ase = XOR(Ase, De); BCu = ROTL(Ase, 2);
        Esa = XOR(BCa, ANDNOT(BCe, BCi));
        Ese = XOR(BCe, ANDNOT(BCi, BCo));
        Esi = XOR(BCi, ANDNOT(BCo, BCu));
        Eso = XOR(BCo, ANDNOT(BCu, BCa));
        Esu = XOR(BCu, ANDNOT(BCa, BCe));

        /* Round 1 (E -> A) */
        BCa = XOR(XOR(XOR(XOR(Eba, Ega), Eka), Ema), Esa);
        BCe = XOR(XOR(XOR(XOR(Ebe, Ege), Eke), Eme), Ese);
        BCi = XOR(XOR(XOR(XOR(Ebi, Egi), Eki), Emi), Esi);
        BCo = XOR(XOR(XOR(XOR(Ebo, Ego), Eko), Emo), Eso);
        BCu = XOR(XOR(XOR(XOR(Ebu, Egu), Eku), Emu), Esu);

        Da = XOR(BCu, ROTL(BCe, 1));
        De = XOR(BCa, ROTL(BCi, 1));
        Di = XOR(BCe, ROTL(BCo, 1));
        Do = XOR(BCi, ROTL(BCu, 1));
        Du = XOR(BCo, ROTL(BCa, 1));

        Eba = XOR(Eba, Da); BCa = Eba;
        Ege = XOR(Ege, De); BCe = ROTL(Ege, 44);
        Eki = XOR(Eki, Di); BCi = ROTL(Eki, 43);
        Emo = XOR(Emo, Do); BCo = ROTL(Emo, 21);
        Esu = XOR(Esu, Du); BCu = ROTL(Esu, 14);
        Aba = XOR(XOR(BCa, ANDNOT(BCe, BCi)), _mm256_set1_epi64x((long long)KECCAKF_RC_AVX2[round + 1]));
        Abe = XOR(BCe, ANDNOT(BCi, BCo));
        Abi = XOR(BCi, ANDNOT(BCo, BCu));
        Abo = XOR(BCo, ANDNOT(BCu, BCa));
        Abu = XOR(BCu, ANDNOT(BCa, BCe));

        Ebo = XOR(Ebo, Do); BCa = ROTL(Ebo, 28);
        Egu = XOR(Egu, Du); BCe = ROTL(Egu, 20);
        Eka = XOR(Eka, Da); BCi = ROTL(Eka, 3);
        Eme = XOR(Eme, De); BCo = ROTL(Eme, 45);
        Esi = XOR(Esi, Di); BCu = ROTL(Esi, 61);
        Aga = XOR(BCa, ANDNOT(BCe, BCi));
        Age = XOR(BCe, ANDNOT(BCi, BCo));
        Agi = XOR(BCi, ANDNOT(BCo, BCu));
        Ago = XOR(BCo, ANDNOT(BCu, BCa));
        Agu = XOR(BCu, ANDNOT(BCa, BCe));

        Ebe = XOR(Ebe, De); BCa = ROTL(Ebe, 1);
        Egi = XOR(Egi, Di); BCe = ROTL(Egi, 6);
        Eko = XOR(Eko, Do); BCi = ROTL(Eko, 25);
        Emu = XOR(Emu, Du); BCo = ROTL(Emu, 8);
        Esa = XOR(Esa, Da); BCu = ROTL(Esa, 18);
        Aka = XOR(BCa, ANDNOT(BCe, BCi));
        Ake = XOR(BCe, ANDNOT(BCi, BCo));
        Aki = XOR(BCi, ANDNOT(BCo, BCu));
        Ako = XOR(BCo, ANDNOT(BCu, BCa));
        Aku = XOR(BCu, ANDNOT(BCa, BCe));

        Ebu = XOR(Ebu, Du); BCa = ROTL(Ebu, 27);
        Ega = XOR(Ega, Da); BCe = ROTL(Ega, 36);
        Eke = XOR(Eke, De); BCi = ROTL(Eke, 10);
        Emi = XOR(Emi, Di); BCo = ROTL(Emi, 15);
        Eso = XOR(Eso, Do); BCu = ROTL(Eso, 56);
        Ama = XOR(BCa, ANDNOT(BCe, BCi));
        Ame = XOR(BCe, ANDNOT(BCi, BCo));
        Ami = XOR(BCi, ANDNOT(BCo, BCu));
        Amo = XOR(BCo, ANDNOT(BCu, BCa));
        Amu = XOR(BCu, ANDNOT(BCa, BCe));

        Ebi = XOR(Ebi, Di); BCa = ROTL(Ebi, 62);
        Ego = XOR(Ego, Do); BCe = ROTL(Ego, 55);
        Eku = XOR(Eku, Du); BCi = ROTL(Eku, 39);
        Ema = XOR(Ema, Da); BCo = ROTL(Ema, 41);
        Ese = XOR(Ese, De); BCu = ROTL(Ese, 2);
        Asa = XOR(BCa, ANDNOT(BCe, BCi));
        Ase = XOR(BCe, ANDNOT(BCi, BCo));
        Asi = XOR(BCi, ANDNOT(BCo, BCu));
        Aso = XOR(BCo, ANDNOT(BCu, BCa));
        Asu = XOR(BCu, ANDNOT(BCa, BCe));
    }

    STORE_LANE(st, 0,  Aba); STORE_LANE(st, 1,  Abe); STORE_LANE(st, 2,  Abi); STORE_LANE(st, 3,  Abo); STORE_LANE(st, 4,  Abu);
    STORE_LANE(st, 5,  Aga); STORE_LANE(st, 6,  Age); STORE_LANE(st, 7,  Agi); STORE_LANE(st, 8,  Ago); STORE_LANE(st, 9,  Agu);
    STORE_LANE(st, 10, Aka); STORE_LANE(st, 11, Ake); STORE_LANE(st, 12, Aki); STORE_LANE(st, 13, Ako); STORE_LANE(st, 14, Aku);
    STORE_LANE(st, 15, Ama); STORE_LANE(st, 16, Ame); STORE_LANE(st, 17, Ami); STORE_LANE(st, 18, Amo); STORE_LANE(st, 19, Amu);
    STORE_LANE(st, 20, Asa); STORE_LANE(st, 21, Ase); STORE_LANE(st, 22, Asi); STORE_LANE(st, 23, Aso); STORE_LANE(st, 24, Asu);
}

#else
/* ISO C99 requires at least one external declaration in a translation unit. */
typedef int polaron_keccak_x4_avx2_dummy_t;
#endif
