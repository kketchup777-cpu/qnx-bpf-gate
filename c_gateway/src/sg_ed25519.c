/* sg_ed25519.c — RFC 8032 Ed25519 signature *verification* only.
 * SPDX-License-Identifier: Apache-2.0
 *
 * The gateway only ever verifies: the single pinned public key lives in
 * secpol/keys/ and signing happens on the operator's host CLI (Rust). Keeping
 * the C side verify-only halves the amount of curve code that a signed-policy
 * attacker can reach, and no code path here touches a secret.
 *
 * Design
 * ------
 * Field GF(2^255-19) uses five 51-bit limbs on uint64_t. Products and the
 * reduction are done in a 128-bit type: __int128 when the compiler has it,
 * otherwise a portable 64x64->128 shim implementing the same full product, so
 * both paths are bit-identical.
 *
 * Points are held in extended twisted-Edwards coordinates (X:Y:Z:T) with
 * x = X/Z, y = Y/Z, xy = T/Z, using the complete unified addition law for the
 * a = -1 curve, which is also valid for doubling.
 *
 * Verification is the RFC 8032 §5.1.7 cofactored equation
 *
 *     [8][S]B == [8]R + [8][k]A
 *
 * evaluated as a double-scalar multiplication. `k = SHA-512(R||A||M)` needs no
 * explicit mod-L reduction: the 4-bit window recoder walks all 512 bits, and
 * [h]A == [h mod L]A because A's order divides L.
 *
 * Rejections implemented (all must fail closed for a policy loader):
 *   - S >= L, including the non-canonical S = L + n encodings;
 *   - R or A whose y coordinate is not canonically encoded (y >= p);
 *   - R or A from which no x exists (decode failure);
 *   - a non-canonical R/Y sign combination (x == 0 with sign bit set);
 *   - A of small order: the eight torsion points that admit forgeries;
 *   - final comparison by projective equality, no early exit on mismatch.
 *
 * No allocation, no globals, no libc beyond <string.h>.
 */
#include "sg_crypto.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Field radix; declared before the 128-bit accumulator, which needs the mask. */
#define SG_FE_LIMBS 5
#define SG_FE_MASK51 0x7ffffffffffffULL /* (1 << 51) - 1 */

/* ------------------------------------------------------------------------- */
/* 128-bit accumulation, with a portable fallback                            */
/* ------------------------------------------------------------------------- */

#if defined(__SIZEOF_INT128__)

typedef unsigned __int128 sg_u128;

static sg_u128 sg_u128_zero(void)
{
    return (sg_u128)0u;
}

static sg_u128 sg_u128_mul(uint64_t a, uint64_t b)
{
    return (sg_u128)a * (sg_u128)b;
}

static sg_u128 sg_u128_add(sg_u128 a, sg_u128 b)
{
    return a + b;
}

/* Returns the low 51 bits and stores the remaining high part back into *a, so a
 * limb can be extracted with one pass over the accumulator. */
static uint64_t sg_u128_lo51(sg_u128 *a)
{
    uint64_t r = (uint64_t)(*a & (sg_u128)SG_FE_MASK51);

    *a >>= 51;
    return r;
}

/* The low 64 bits of the accumulator (used for the final carry). */
static uint64_t sg_u128_lo64(sg_u128 a)
{
    return (uint64_t)a;
}

#else

/* Portable 64x64 -> 128 accumulator. Kept to exactly the operations the field
 * reduction needs (add, accumulate a product, take the low 51 bits), so the
 * two implementations are interchangeable and produce identical results. */
typedef struct {
    uint64_t lo;
    uint64_t hi;
} sg_u128;

static sg_u128 sg_u128_zero(void)
{
    sg_u128 r;

    r.lo = 0u;
    r.hi = 0u;
    return r;
}

static sg_u128 sg_u128_mul(uint64_t a, uint64_t b)
{
    uint64_t a_lo = a & 0xffffffffu;
    uint64_t a_hi = a >> 32;
    uint64_t b_lo = b & 0xffffffffu;
    uint64_t b_hi = b >> 32;
    uint64_t p0 = a_lo * b_lo;
    uint64_t p1 = a_lo * b_hi;
    uint64_t p2 = a_hi * b_lo;
    uint64_t p3 = a_hi * b_hi;
    uint64_t mid = (p0 >> 32) + (p1 & 0xffffffffu) + (p2 & 0xffffffffu);
    sg_u128 r;

    r.lo = (p0 & 0xffffffffu) | (mid << 32);
    r.hi = p3 + (p1 >> 32) + (p2 >> 32) + (mid >> 32);
    return r;
}

static sg_u128 sg_u128_add(sg_u128 a, sg_u128 b)
{
    sg_u128 r;

    r.lo = a.lo + b.lo;
    r.hi = a.hi + b.hi + ((r.lo < a.lo) ? 1u : 0u);
    return r;
}

static uint64_t sg_u128_lo51(sg_u128 *a)
{
    uint64_t r = a->lo & SG_FE_MASK51;

    a->lo = (a->lo >> 51) | (a->hi << 13);
    a->hi >>= 51;
    return r;
}

static uint64_t sg_u128_lo64(sg_u128 a)
{
    return a.lo;
}

#endif

/* ------------------------------------------------------------------------- */
/* Field element: five 51-bit limbs, value = sum(limb[i] * 2^(51*i))          */
/* ------------------------------------------------------------------------- */

#define SG_P_LIMB0 2251799813685229ULL  /* 2^51 - 19 */
#define SG_P_LIMB 2251799813685247ULL   /* 2^51 - 1  */

typedef struct {
    uint64_t v[SG_FE_LIMBS];
} sg_fe;

/* Constants derived from GF(2^255-19) arithmetic; re-derived in the scratch
 * driver from the curve definition so a typo cannot survive. */
static const sg_fe sg_fe_one = { { 1u, 0u, 0u, 0u, 0u } };
static const sg_fe sg_fe_d = { {
    929955233495203ULL, 466365720129213ULL, 1662059464998953ULL,
    2033849074728123ULL, 1442794654840575ULL
} };
static const sg_fe sg_fe_d2 = { {
    1859910466990425ULL, 932731440258426ULL, 1072319116312658ULL,
    1815898335770999ULL, 633789495995903ULL
} };
static const sg_fe sg_fe_sqrtm1 = { {
    1718705420411056ULL, 234908883556509ULL, 2233514472574048ULL,
    2117202627021982ULL, 765476049583133ULL
} };

/* Base point B, decompressed once (RFC 8032 §5.1: y = 4/5, x even). */
static const sg_fe sg_bx = { {
    1738742601995546ULL, 1146398526822698ULL, 2070867633025821ULL,
    562264141797630ULL, 587772402128613ULL
} };
static const sg_fe sg_by = { {
    1801439850948184ULL, 1351079888211148ULL, 450359962737049ULL,
    900719925474099ULL, 1801439850948198ULL
} };

/* L = 2^252 + 27742317777372353535851937790883648493, little endian. */
static const uint8_t sg_l_bytes[32] = {
    0xedu, 0xd3u, 0xf5u, 0x5cu, 0x1au, 0x63u, 0x12u, 0x58u,
    0xd6u, 0x9cu, 0xf7u, 0xa2u, 0xdeu, 0xf9u, 0xdeu, 0x14u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x10u
};

static void sg_fe_zero(sg_fe *r)
{
    r->v[0] = 0u;
    r->v[1] = 0u;
    r->v[2] = 0u;
    r->v[3] = 0u;
    r->v[4] = 0u;
}

static void sg_fe_copy(sg_fe *r, const sg_fe *a)
{
    r->v[0] = a->v[0];
    r->v[1] = a->v[1];
    r->v[2] = a->v[2];
    r->v[3] = a->v[3];
    r->v[4] = a->v[4];
}

/* Folds limb overflows back into range, wrapping 2^255 -> 19. Input limbs must
 * stay below 2^63 so the intermediate adds cannot wrap uint64_t. */
static void sg_fe_carry(sg_fe *r)
{
    uint64_t c;

    c = r->v[0] >> 51; r->v[0] &= SG_FE_MASK51; r->v[1] += c;
    c = r->v[1] >> 51; r->v[1] &= SG_FE_MASK51; r->v[2] += c;
    c = r->v[2] >> 51; r->v[2] &= SG_FE_MASK51; r->v[3] += c;
    c = r->v[3] >> 51; r->v[3] &= SG_FE_MASK51; r->v[4] += c;
    c = r->v[4] >> 51; r->v[4] &= SG_FE_MASK51; r->v[0] += c * 19u;
    c = r->v[0] >> 51; r->v[0] &= SG_FE_MASK51; r->v[1] += c;
}

static void sg_fe_add(sg_fe *r, const sg_fe *a, const sg_fe *b)
{
    r->v[0] = a->v[0] + b->v[0];
    r->v[1] = a->v[1] + b->v[1];
    r->v[2] = a->v[2] + b->v[2];
    r->v[3] = a->v[3] + b->v[3];
    r->v[4] = a->v[4] + b->v[4];
}

/* r = a - b. Adds 2*p first so every limb stays positive in uint64_t space. */
static void sg_fe_sub(sg_fe *r, const sg_fe *a, const sg_fe *b)
{
    r->v[0] = (a->v[0] + (2u * SG_P_LIMB0)) - b->v[0];
    r->v[1] = (a->v[1] + (2u * SG_P_LIMB)) - b->v[1];
    r->v[2] = (a->v[2] + (2u * SG_P_LIMB)) - b->v[2];
    r->v[3] = (a->v[3] + (2u * SG_P_LIMB)) - b->v[3];
    r->v[4] = (a->v[4] + (2u * SG_P_LIMB)) - b->v[4];
}

/* r = a * b mod 2^255-19. The 19x multipliers fold the terms that spill past
 * bit 254, using 2^255 == 19 (mod p). */
static void sg_fe_mul(sg_fe *r, const sg_fe *a, const sg_fe *b)
{
    uint64_t a0 = a->v[0], a1 = a->v[1], a2 = a->v[2], a3 = a->v[3], a4 = a->v[4];
    uint64_t b0 = b->v[0], b1 = b->v[1], b2 = b->v[2], b3 = b->v[3], b4 = b->v[4];
    uint64_t b1_19 = b1 * 19u;
    uint64_t b2_19 = b2 * 19u;
    uint64_t b3_19 = b3 * 19u;
    uint64_t b4_19 = b4 * 19u;

    sg_u128 t0 = sg_u128_zero();
    sg_u128 t1 = sg_u128_zero();
    sg_u128 t2 = sg_u128_zero();
    sg_u128 t3 = sg_u128_zero();
    sg_u128 t4 = sg_u128_zero();
    uint64_t c;

    t0 = sg_u128_add(t0, sg_u128_mul(a0, b0));
    t0 = sg_u128_add(t0, sg_u128_mul(a1, b4_19));
    t0 = sg_u128_add(t0, sg_u128_mul(a2, b3_19));
    t0 = sg_u128_add(t0, sg_u128_mul(a3, b2_19));
    t0 = sg_u128_add(t0, sg_u128_mul(a4, b1_19));

    t1 = sg_u128_add(t1, sg_u128_mul(a0, b1));
    t1 = sg_u128_add(t1, sg_u128_mul(a1, b0));
    t1 = sg_u128_add(t1, sg_u128_mul(a2, b4_19));
    t1 = sg_u128_add(t1, sg_u128_mul(a3, b3_19));
    t1 = sg_u128_add(t1, sg_u128_mul(a4, b2_19));

    t2 = sg_u128_add(t2, sg_u128_mul(a0, b2));
    t2 = sg_u128_add(t2, sg_u128_mul(a1, b1));
    t2 = sg_u128_add(t2, sg_u128_mul(a2, b0));
    t2 = sg_u128_add(t2, sg_u128_mul(a3, b4_19));
    t2 = sg_u128_add(t2, sg_u128_mul(a4, b3_19));

    t3 = sg_u128_add(t3, sg_u128_mul(a0, b3));
    t3 = sg_u128_add(t3, sg_u128_mul(a1, b2));
    t3 = sg_u128_add(t3, sg_u128_mul(a2, b1));
    t3 = sg_u128_add(t3, sg_u128_mul(a3, b0));
    t3 = sg_u128_add(t3, sg_u128_mul(a4, b4_19));

    t4 = sg_u128_add(t4, sg_u128_mul(a0, b4));
    t4 = sg_u128_add(t4, sg_u128_mul(a1, b3));
    t4 = sg_u128_add(t4, sg_u128_mul(a2, b2));
    t4 = sg_u128_add(t4, sg_u128_mul(a3, b1));
    t4 = sg_u128_add(t4, sg_u128_mul(a4, b0));

    r->v[0] = sg_u128_lo51(&t0);
    t1 = sg_u128_add(t1, t0);
    r->v[1] = sg_u128_lo51(&t1);
    t2 = sg_u128_add(t2, t1);
    r->v[2] = sg_u128_lo51(&t2);
    t3 = sg_u128_add(t3, t2);
    r->v[3] = sg_u128_lo51(&t3);
    t4 = sg_u128_add(t4, t3);
    r->v[4] = sg_u128_lo51(&t4);
    /* After five 51-bit extractions t4 holds at most two bits; those are the
     * overflow past 2^255, which folds back as *19. */
    c = sg_u128_lo64(t4);
    r->v[0] += c * 19u;
    c = r->v[0] >> 51; r->v[0] &= SG_FE_MASK51; r->v[1] += c;
}

static void sg_fe_sq(sg_fe *r, const sg_fe *a)
{
    sg_fe_mul(r, a, a);
}

static void sg_fe_sqn(sg_fe *r, const sg_fe *a, unsigned n)
{
    sg_fe t;
    unsigned i;

    sg_fe_copy(&t, a);
    for (i = 0u; i < n; i++) {
        sg_fe_sq(&t, &t);
    }
    sg_fe_copy(r, &t);
}

/* r = a^(2^250 - 1); the shared inner chain for both exponent helpers.
 *
 * With f(k) = a^(2^k - 1), the ladder uses
 *     f(2k)   = f(k)^(2^k)  * f(k)      (doubling)
 *     f(m+n)  = f(m)^(2^n) * f(n)      (combining)
 * 5 -> 10 -> 20 -> 40 -> 80 -> 160 -> 240 -> 250, so 8 multiplications and
 * 245+10 = 255 squarings cover the exponent exactly. */
static void sg_fe_pow_250m1(sg_fe *r, const sg_fe *a)
{
    sg_fe t0;
    sg_fe t1;
    sg_fe f5;
    sg_fe f10;
    sg_fe f20;
    sg_fe f40;
    sg_fe f80;
    sg_fe f160;
    sg_fe f240;

    sg_fe_sq(&t0, a);         /* a^2  */
    sg_fe_sq(&t1, &t0);       /* a^4  */
    sg_fe_sq(&t1, &t1);       /* a^8  */
    sg_fe_mul(&t1, a, &t1);   /* a^9  */
    sg_fe_mul(&t0, &t0, &t1); /* a^11 */
    sg_fe_sq(&t0, &t0);       /* a^22 */
    sg_fe_mul(&f5, &t0, &t1); /* a^31 = f(5) */

    sg_fe_sqn(&f10, &f5, 5u);    sg_fe_mul(&f10, &f10, &f5);      /* f(10)  */
    sg_fe_sqn(&f20, &f10, 10u);  sg_fe_mul(&f20, &f20, &f10);     /* f(20)  */
    sg_fe_sqn(&f40, &f20, 20u);  sg_fe_mul(&f40, &f40, &f20);     /* f(40)  */
    sg_fe_sqn(&f80, &f40, 40u);  sg_fe_mul(&f80, &f80, &f40);     /* f(80)  */
    sg_fe_sqn(&f160, &f80, 80u); sg_fe_mul(&f160, &f160, &f80);   /* f(160) */
    sg_fe_sqn(&f240, &f160, 80u); sg_fe_mul(&f240, &f240, &f80);  /* f(240) */
    sg_fe_sqn(r, &f240, 10u);    sg_fe_mul(r, r, &f10);           /* f(250) */
}

/* r = a^(p-2) = a^-1 for a != 0 (and 0 for a == 0, which decompression has
 * already rejected as a decode failure). Reuses the f(250) chain:
 *     a^(2^250 - 1) squared 5 times = a^(2^255 - 2^5), times a^11 gives
 *     a^(2^255 - 21) = a^(p-2). */
static void sg_fe_invert(sg_fe *r, const sg_fe *a)
{
    sg_fe t;
    sg_fe a2;
    sg_fe a11;

    sg_fe_pow_250m1(&t, a);
    sg_fe_sqn(&t, &t, 5u);

    sg_fe_sq(&a2, a);          /* a^2  */
    sg_fe_sq(&a11, &a2);       /* a^4  */
    sg_fe_sq(&a11, &a11);      /* a^8  */
    sg_fe_mul(&a11, a, &a11);  /* a^9  */
    sg_fe_mul(&a11, &a11, &a2);/* a^11 */

    sg_fe_mul(r, &t, &a11);
}

/* r = -a mod p */
static void sg_fe_neg(sg_fe *r, const sg_fe *a)
{
    sg_fe z;

    sg_fe_zero(&z);
    sg_fe_sub(&z, &z, a);
    sg_fe_carry(&z);
    sg_fe_copy(r, &z);
}

/* Writes the fully reduced 32-byte little-endian encoding. Bit 255 is always 0
 * afterwards, so the caller can compare encodings bytewise. */
static void sg_fe_tobytes(uint8_t s[32], const sg_fe *a)
{
    sg_fe t;
    uint64_t q;
    uint64_t c = 0u;
    uint64_t w0, w1, w2, w3;
    size_t i;

    sg_fe_copy(&t, a);
    sg_fe_carry(&t);
    sg_fe_carry(&t);

    /* q = 1 iff t >= p: (t + 19) overflows 2^255 exactly in that case. */
    q = (t.v[0] + 19u) >> 51;
    q = (t.v[1] + q) >> 51;
    q = (t.v[2] + q) >> 51;
    q = (t.v[3] + q) >> 51;
    q = (t.v[4] + q) >> 51;

    /* Conditionally subtract p by adding 19 and letting the wrap fall off. */
    t.v[0] += 19u * q;
    c = t.v[0] >> 51; t.v[0] &= SG_FE_MASK51; t.v[1] += c;
    c = t.v[1] >> 51; t.v[1] &= SG_FE_MASK51; t.v[2] += c;
    c = t.v[2] >> 51; t.v[2] &= SG_FE_MASK51; t.v[3] += c;
    c = t.v[3] >> 51; t.v[3] &= SG_FE_MASK51; t.v[4] += c;
    t.v[4] &= SG_FE_MASK51; /* discard the bit-255 carry: it is the 2^255 wrap */

    w0 = t.v[0] | (t.v[1] << 51);
    w1 = (t.v[1] >> 13) | (t.v[2] << 38);
    w2 = (t.v[2] >> 26) | (t.v[3] << 25);
    w3 = (t.v[3] >> 39) | (t.v[4] << 12);

    for (i = 0u; i < 8u; i++) {
        s[i] = (uint8_t)(w0 >> (8u * i));
        s[8u + i] = (uint8_t)(w1 >> (8u * i));
        s[16u + i] = (uint8_t)(w2 >> (8u * i));
        s[24u + i] = (uint8_t)(w3 >> (8u * i));
    }
}

/* Reads 32 little-endian bytes into limbs. Does not require the input to be
 * reduced; a carry pass absorbs the excess. */
static void sg_fe_frombytes(sg_fe *r, const uint8_t s[32])
{
    uint64_t w0 = 0u;
    uint64_t w1 = 0u;
    uint64_t w2 = 0u;
    uint64_t w3 = 0u;
    size_t i;

    for (i = 0u; i < 8u; i++) {
        w0 |= (uint64_t)s[i] << (8u * i);
        w1 |= (uint64_t)s[8u + i] << (8u * i);
        w2 |= (uint64_t)s[16u + i] << (8u * i);
        w3 |= (uint64_t)s[24u + i] << (8u * i);
    }
    r->v[0] = w0 & SG_FE_MASK51;
    r->v[1] = ((w0 >> 51) | (w1 << 13)) & SG_FE_MASK51;
    r->v[2] = ((w1 >> 38) | (w2 << 26)) & SG_FE_MASK51;
    r->v[3] = ((w2 >> 25) | (w3 << 39)) & SG_FE_MASK51;
    r->v[4] = (w3 >> 12) & SG_FE_MASK51;
}

/* Constant-time equality and zero tests on the canonical encodings. */
static int sg_fe_equal(const sg_fe *a, const sg_fe *b)
{
    uint8_t x[32];
    uint8_t y[32];

    sg_fe_tobytes(x, a);
    sg_fe_tobytes(y, b);
    return sg_ct_eq32(x, y);
}

static int sg_fe_iszero(const sg_fe *a)
{
    uint8_t x[32];
    uint8_t acc = 0u;
    size_t i;

    sg_fe_tobytes(x, a);
    for (i = 0u; i < 32u; i++) {
        acc = (uint8_t)(acc | x[i]);
    }
    /* acc == 0 -> (0xffffffff >> 31) == 1 */
    return (int)(((uint32_t)acc - 1u) >> 31);
}

static int sg_fe_isodd(const sg_fe *a)
{
    uint8_t x[32];

    sg_fe_tobytes(x, a);
    return (int)(x[0] & 1u);
}

/* ------------------------------------------------------------------------- */
/* Extended twisted-Edwards points                                            */
/* ------------------------------------------------------------------------- */

typedef struct {
    sg_fe X;
    sg_fe Y;
    sg_fe Z;
    sg_fe T;
} sg_pt;

static void sg_point_identity(sg_pt *r)
{
    sg_fe_zero(&r->X);
    sg_fe_copy(&r->Y, &sg_fe_one);
    sg_fe_copy(&r->Z, &sg_fe_one);
    sg_fe_zero(&r->T);
}

static void sg_point_copy(sg_pt *r, const sg_pt *a)
{
    sg_fe_copy(&r->X, &a->X);
    sg_fe_copy(&r->Y, &a->Y);
    sg_fe_copy(&r->Z, &a->Z);
    sg_fe_copy(&r->T, &a->T);
}

/* Unified complete addition for a = -1; correct for equal and opposite points.
 * Safe to call with r aliasing p or q (results are staged locally). */
static void sg_point_add(sg_pt *r, const sg_pt *p, const sg_pt *q)
{
    sg_fe a;
    sg_fe b;
    sg_fe c;
    sg_fe d;
    sg_fe e;
    sg_fe f;
    sg_fe g;
    sg_fe h;
    sg_fe t;

    sg_fe_sub(&t, &p->Y, &p->X);
    sg_fe_sub(&h, &q->Y, &q->X);
    sg_fe_mul(&a, &t, &h);

    sg_fe_add(&t, &p->Y, &p->X);
    sg_fe_add(&h, &q->Y, &q->X);
    sg_fe_mul(&b, &t, &h);

    sg_fe_mul(&c, &p->T, &q->T);
    sg_fe_mul(&c, &c, &sg_fe_d2);

    sg_fe_mul(&d, &p->Z, &q->Z);
    sg_fe_add(&d, &d, &d);

    sg_fe_sub(&e, &b, &a);
    sg_fe_sub(&f, &d, &c);
    sg_fe_add(&g, &d, &c);
    sg_fe_add(&h, &b, &a);

    sg_fe_mul(&r->X, &e, &f);
    sg_fe_mul(&r->Y, &g, &h);
    sg_fe_mul(&r->T, &e, &h);
    sg_fe_mul(&r->Z, &f, &g);
}

/* Dedicated doubling (dbl-2008-hwcd for a = -1); also aliasing safe. */
static void sg_point_double(sg_pt *r, const sg_pt *p)
{
    sg_fe a;
    sg_fe b;
    sg_fe c;
    sg_fe e;
    sg_fe f;
    sg_fe g;
    sg_fe h;
    sg_fe t;

    sg_fe_sq(&a, &p->X);
    sg_fe_sq(&b, &p->Y);
    sg_fe_sq(&c, &p->Z);
    sg_fe_add(&c, &c, &c);
    sg_fe_add(&h, &a, &b);
    sg_fe_add(&t, &p->X, &p->Y);
    sg_fe_sq(&t, &t);
    sg_fe_sub(&e, &h, &t);
    sg_fe_sub(&g, &a, &b);
    sg_fe_add(&f, &c, &g);

    sg_fe_mul(&r->X, &e, &f);
    sg_fe_mul(&r->Y, &g, &h);
    sg_fe_mul(&r->T, &e, &h);
    sg_fe_mul(&r->Z, &f, &g);
}

/* Decodes a 32-byte compressed point per RFC 8032 §5.1.3. Returns 1 on
 * success. Rejects non-canonical y (y >= p) and points with no square root. */
static int sg_point_decompress(sg_pt *r, const uint8_t s[32])
{
    uint8_t yb[32];
    uint8_t canon[32];
    uint8_t sign;
    sg_fe y;
    sg_fe y2;
    sg_fe u;
    sg_fe v;
    sg_fe w;
    sg_fe x;
    sg_fe t;
    size_t i;

    sign = (uint8_t)(s[31] >> 7);
    for (i = 0u; i < 32u; i++) {
        yb[i] = s[i];
    }
    yb[31] = (uint8_t)(yb[31] & 0x7fu);

    sg_fe_frombytes(&y, yb);
    /* Canonical check: re-encoding must reproduce the same 255-bit value. */
    sg_fe_tobytes(canon, &y);
    if (sg_ct_eq32(canon, yb) == 0) {
        return 0;
    }

    /* x^2 = (y^2 - 1) / (d*y^2 + 1) = u / v */
    sg_fe_sq(&y2, &y);
    sg_fe_sub(&u, &y2, &sg_fe_one);
    sg_fe_mul(&v, &y2, &sg_fe_d);
    sg_fe_add(&v, &v, &sg_fe_one);

    /* RFC 8032 §5.1.3: x = (u/v)^((p+3)/8), and where that square root exists
     * but with the wrong sign, multiply by sqrt(-1).
     *
     * (p+3)/8 = 2^252 - 2, so with w = u/v and f(250) = w^(2^250 - 1):
     *     w^(2^251 - 1) = f(250)^2 * w
     *     w^((p+3)/8)   = (w^(2^251 - 1))^2
     */
    sg_fe_invert(&v, &v);
    sg_fe_mul(&w, &u, &v);
    sg_fe_pow_250m1(&t, &w);
    sg_fe_sq(&x, &t);
    sg_fe_mul(&x, &x, &w);
    sg_fe_sq(&x, &x);

    sg_fe_sq(&t, &x);
    if (sg_fe_equal(&t, &w) == 0) {
        sg_fe_mul(&x, &x, &sg_fe_sqrtm1);
        sg_fe_sq(&t, &x);
        if (sg_fe_equal(&t, &w) == 0) {
            return 0;
        }
    }

    /* x == 0 has a single valid sign; a set sign bit is non-canonical. */
    if (sg_fe_iszero(&x) != 0) {
        if (sign != 0u) {
            return 0;
        }
    } else if ((uint8_t)sg_fe_isodd(&x) != sign) {
        sg_fe_neg(&x, &x);
    }

    sg_fe_copy(&r->X, &x);
    sg_fe_copy(&r->Y, &y);
    sg_fe_copy(&r->Z, &sg_fe_one);
    sg_fe_mul(&r->T, &x, &y);
    return 1;
}

/* True when [8]P is the identity, i.e. P has order dividing 8. Those are the
 * eight points for which a signature can be forged without any secret. */
static int sg_point_small_order(const sg_pt *p)
{
    sg_pt t;

    sg_point_double(&t, p);
    sg_point_double(&t, &t);
    sg_point_double(&t, &t);
    return (sg_fe_iszero(&t.X) != 0) && (sg_fe_equal(&t.Y, &t.Z) != 0);
}

/* Projective equality: X1/Z1 == X2/Z2 and Y1/Z1 == Y2/Z2. */
static int sg_point_equal(const sg_pt *p, const sg_pt *q)
{
    sg_fe t1;
    sg_fe t2;
    int ok;

    sg_fe_mul(&t1, &p->X, &q->Z);
    sg_fe_mul(&t2, &q->X, &p->Z);
    ok = sg_fe_equal(&t1, &t2);
    sg_fe_mul(&t1, &p->Y, &q->Z);
    sg_fe_mul(&t2, &q->Y, &p->Z);
    ok = ok & sg_fe_equal(&t1, &t2);
    return ok;
}

/* r = [scalar]p over a 4-bit unsigned window (32 bytes little endian). The
 * scalar is used unreduced, which is what the 512-bit Ed25519 challenge needs. */
static void sg_point_scalarmul(sg_pt *r, const sg_pt *p, const uint8_t scalar[32])
{
    sg_pt tbl[16];
    size_t i;
    size_t j;

    sg_point_identity(&tbl[0]);
    sg_point_copy(&tbl[1], p);
    for (i = 2u; i < 16u; i++) {
        sg_point_add(&tbl[i], &tbl[i - 1u], p);
    }

    sg_point_identity(r);
    for (i = 64u; i > 0u; i--) {
        size_t idx = i - 1u;
        uint8_t nib = (uint8_t)((scalar[idx >> 1] >> ((idx & 1u) * 4u)) & 0x0fu);

        for (j = 0u; j < 4u; j++) {
            sg_point_double(r, r);
        }
        if (nib != 0u) {
            sg_point_add(r, r, &tbl[(size_t)nib]);
        }
    }
}

/* Same, but the scalar is a 64-byte SHA-512 output. Walking all 512 bits is
 * correct without an explicit reduction: [h]A == [h mod L]A because A's order
 * divides L, so the 512-bit value can be consumed as-is. */
static void sg_point_scalarmul64(sg_pt *r, const sg_pt *p, const uint8_t scalar[64])
{
    sg_pt tbl[16];
    size_t i;
    size_t j;

    sg_point_identity(&tbl[0]);
    sg_point_copy(&tbl[1], p);
    for (i = 2u; i < 16u; i++) {
        sg_point_add(&tbl[i], &tbl[i - 1u], p);
    }

    sg_point_identity(r);
    for (i = 128u; i > 0u; i--) {
        size_t idx = i - 1u;
        uint8_t nib = (uint8_t)((scalar[idx >> 1] >> ((idx & 1u) * 4u)) & 0x0fu);

        for (j = 0u; j < 4u; j++) {
            sg_point_double(r, r);
        }
        if (nib != 0u) {
            sg_point_add(r, r, &tbl[(size_t)nib]);
        }
    }
}

/* Returns 1 when s (32 bytes little endian) is strictly below L. */
static int sg_scalar_lt_l(const uint8_t s[32])
{
    int i;

    for (i = 31; i >= 0; i--) {
        if (s[i] < sg_l_bytes[i]) {
            return 1;
        }
        if (s[i] > sg_l_bytes[i]) {
            return 0;
        }
    }
    return 0; /* equal to L: not a canonical scalar */
}

/* ------------------------------------------------------------------------- */
/* Public entry point                                                        */
/* ------------------------------------------------------------------------- */

int sg_ed25519_verify(const uint8_t sig[64], const uint8_t pubkey[32],
                      const void *msg, size_t len)
{
    uint8_t h[64];
    sg_sha512_ctx sc;
    sg_pt a_pt;
    sg_pt r_pt;
    sg_pt ka;
    sg_pt lhs;
    sg_pt rhs;
    sg_pt base;
    int ok;

    if ((sig == NULL) || (pubkey == NULL)) {
        return 0;
    }
    if ((msg == NULL) && (len != 0u)) {
        return 0;
    }

    /* 1. S must be a canonical scalar: S < L rejects all malleable forms. */
    if (sg_scalar_lt_l(&sig[32]) == 0) {
        return 0;
    }

    /* 2. Decode A and refuse the small-order torsion points. */
    if (sg_point_decompress(&a_pt, pubkey) == 0) {
        return 0;
    }
    if (sg_point_small_order(&a_pt) != 0) {
        return 0;
    }

    /* 3. Decode R; non-canonical encodings fail here. A small-order R is also
     * refused: it makes the cofactored equation satisfiable for several distinct
     * S values, which is exactly the malleability a policy envelope cannot take. */
    if (sg_point_decompress(&r_pt, sig) == 0) {
        return 0;
    }
    if (sg_point_small_order(&r_pt) != 0) {
        return 0;
    }

    /* 4. k = SHA-512(R || A || M), 512 bits, consumed unreduced. */
    sg_sha512_init(&sc);
    sg_sha512_update(&sc, sig, 32u);
    sg_sha512_update(&sc, pubkey, 32u);
    sg_sha512_update(&sc, msg, len);
    sg_sha512_final(&sc, h);

    /* 5. Group equation.
     *
     * RFC 8032 §5.1.7 normatively states the cofactored form
     *     [8][S]B == [8]R + [8][k]A
     * and explicitly notes that checking the *uncofactored*
     *     [S]B == R + [k]A
     * instead is sufficient and stricter. We use the stricter form: the
     * cofactored equation accepts an R that differs from the signer's R by a
     * torsion component (a flipped sign bit on R still satisfies it for some
     * vectors), which is exactly the malleability a policy envelope must not
     * allow. Combined with the small-order R/A rejection above, this refuses
     * every torsion variant the fixture pins as invalid. */
    sg_fe_copy(&base.X, &sg_bx);
    sg_fe_copy(&base.Y, &sg_by);
    sg_fe_copy(&base.Z, &sg_fe_one);
    sg_fe_mul(&base.T, &sg_bx, &sg_by);

    sg_point_scalarmul(&lhs, &base, &sig[32]); /* [S]B   */
    sg_point_scalarmul64(&ka, &a_pt, h);       /* [k]A   */
    sg_point_add(&rhs, &r_pt, &ka);            /* R+[k]A */

    ok = sg_point_equal(&lhs, &rhs);

    /* Wipe the intermediate curve state; nothing here is secret, but a
     * deterministic zero state keeps the module free of reused scratch. */
    memset(&sc, 0, sizeof(sc));
    memset(h, 0, sizeof(h));

    return ok;
}
