/* sg_sha256.c — FIPS 180-4 SHA-256, streaming, allocation-free.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Used for policy provenance: policy_hash = SHA-256(bytecode image) and the
 * 4-byte prefix exposed in sg_policy_info_t::policy_hash.
 *
 * The 64-bit message length counter means the canonical 2^64-bit padding length
 * field is emitted exactly, so a stream that is not a multiple of 64 bytes (and
 * any length that crosses 2^32) is handled without special cases: `total`
 * counts *bytes* and is widened before the bit-shift.
 */
#include "sg_crypto.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define SG_SHA256_BLOCK 64u
#define SG_SHA256_ROTR(x, n) (((x) >> (n)) | ((x) << (32u - (n))))
#define SG_SHA256_CH(x, y, z) (((x) & (y)) ^ (~(x) & (z)))
#define SG_SHA256_MAJ(x, y, z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define SG_SHA256_BSIG0(x) \
    (SG_SHA256_ROTR((x), 2u) ^ SG_SHA256_ROTR((x), 13u) ^ SG_SHA256_ROTR((x), 22u))
#define SG_SHA256_BSIG1(x) \
    (SG_SHA256_ROTR((x), 6u) ^ SG_SHA256_ROTR((x), 11u) ^ SG_SHA256_ROTR((x), 25u))
#define SG_SHA256_SSIG0(x) \
    (SG_SHA256_ROTR((x), 7u) ^ SG_SHA256_ROTR((x), 18u) ^ ((x) >> 3))
#define SG_SHA256_SSIG1(x) \
    (SG_SHA256_ROTR((x), 17u) ^ SG_SHA256_ROTR((x), 19u) ^ ((x) >> 10))

/* First 32 bits of the fractional parts of the cube roots of the first 64
 * primes (FIPS 180-4 §4.2.2). */
static const uint32_t sg_sha256_k[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

void sg_sha256_init(sg_sha256_ctx *c)
{
    if (c == NULL) {
        return;
    }
    c->h[0] = 0x6a09e667u;
    c->h[1] = 0xbb67ae85u;
    c->h[2] = 0x3c6ef372u;
    c->h[3] = 0xa54ff53au;
    c->h[4] = 0x510e527fu;
    c->h[5] = 0x9b05688cu;
    c->h[6] = 0x1f83d9abu;
    c->h[7] = 0x5be0cd19u;
    c->total = 0u;
    c->buflen = 0u;
}

/* Compresses one 64-byte block already byte-ordered as the spec wants. */
static void sg_sha256_block(sg_sha256_ctx *c, const uint8_t *p)
{
    uint32_t w[64];
    uint32_t a;
    uint32_t b;
    uint32_t cc;
    uint32_t d;
    uint32_t e;
    uint32_t f;
    uint32_t g;
    uint32_t h;
    size_t i;

    for (i = 0u; i < 16u; i++) {
        size_t j = i * 4u;
        w[i] = ((uint32_t)p[j] << 24) | ((uint32_t)p[j + 1u] << 16) |
               ((uint32_t)p[j + 2u] << 8) | (uint32_t)p[j + 3u];
    }
    for (i = 16u; i < 64u; i++) {
        w[i] = SG_SHA256_SSIG1(w[i - 2u]) + w[i - 7u] +
               SG_SHA256_SSIG0(w[i - 15u]) + w[i - 16u];
    }

    a = c->h[0];
    b = c->h[1];
    cc = c->h[2];
    d = c->h[3];
    e = c->h[4];
    f = c->h[5];
    g = c->h[6];
    h = c->h[7];

    for (i = 0u; i < 64u; i++) {
        uint32_t t1 = h + SG_SHA256_BSIG1(e) + SG_SHA256_CH(e, f, g) +
                      sg_sha256_k[i] + w[i];
        uint32_t t2 = SG_SHA256_BSIG0(a) + SG_SHA256_MAJ(a, b, cc);
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = cc;
        cc = b;
        b = a;
        a = t1 + t2;
    }

    c->h[0] += a;
    c->h[1] += b;
    c->h[2] += cc;
    c->h[3] += d;
    c->h[4] += e;
    c->h[5] += f;
    c->h[6] += g;
    c->h[7] += h;
}

void sg_sha256_update(sg_sha256_ctx *c, const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;

    if ((c == NULL) || (p == NULL) || (len == 0u)) {
        return;
    }

    c->total += (uint64_t)len;

    /* Top up a partially filled block first. */
    if (c->buflen > 0u) {
        size_t need = SG_SHA256_BLOCK - c->buflen;
        size_t take = (len < need) ? len : need;

        memcpy(&c->buf[c->buflen], p, take);
        c->buflen += take;
        p += take;
        len -= take;
        if (c->buflen == SG_SHA256_BLOCK) {
            sg_sha256_block(c, c->buf);
            c->buflen = 0u;
        }
    }

    /* Whole blocks straight from the caller's buffer: no copy. */
    while (len >= SG_SHA256_BLOCK) {
        sg_sha256_block(c, p);
        p += SG_SHA256_BLOCK;
        len -= SG_SHA256_BLOCK;
    }

    if (len > 0u) {
        memcpy(c->buf, p, len);
        c->buflen = len;
    }
}

void sg_sha256_final(sg_sha256_ctx *c, uint8_t out[32])
{
    uint64_t bits;
    size_t i;

    if ((c == NULL) || (out == NULL)) {
        return;
    }

    /* Byte count -> bit count *before* the shift, so lengths >= 2^61 bits (and
     * every length near 2^32 bytes) are encoded per the spec. */
    bits = c->total << 3;

    c->buf[c->buflen] = 0x80u;
    c->buflen++;
    if (c->buflen > SG_SHA256_BLOCK - 8u) {
        memset(&c->buf[c->buflen], 0, SG_SHA256_BLOCK - c->buflen);
        sg_sha256_block(c, c->buf);
        c->buflen = 0u;
    }
    memset(&c->buf[c->buflen], 0, (SG_SHA256_BLOCK - 8u) - c->buflen);

    /* 64-bit big-endian length in the last 8 bytes. */
    for (i = 0u; i < 8u; i++) {
        c->buf[(SG_SHA256_BLOCK - 8u) + i] =
            (uint8_t)((bits >> (56u - (8u * i))) & 0xffu);
    }
    sg_sha256_block(c, c->buf);

    for (i = 0u; i < 8u; i++) {
        out[i * 4u] = (uint8_t)((c->h[i] >> 24) & 0xffu);
        out[(i * 4u) + 1u] = (uint8_t)((c->h[i] >> 16) & 0xffu);
        out[(i * 4u) + 2u] = (uint8_t)((c->h[i] >> 8) & 0xffu);
        out[(i * 4u) + 3u] = (uint8_t)(c->h[i] & 0xffu);
    }

    /* Wipe the working state so a stale digest is never reused by accident. */
    memset(c, 0, sizeof(*c));
}

void sg_sha256(const void *data, size_t len, uint8_t out[32])
{
    sg_sha256_ctx ctx;

    sg_sha256_init(&ctx);
    sg_sha256_update(&ctx, data, len);
    sg_sha256_final(&ctx, out);
}
