/* sg_sha512.c — FIPS 180-4 SHA-512, streaming, allocation-free.
 * SPDX-License-Identifier: Apache-2.0
 *
 * SHA-512 is here purely as the internal hash of Ed25519 (RFC 8032 uses
 * SHA-512 for both the nonce and the challenge), so it is on the verification
 * path of every policy load. Kept standalone instead of sharing a template with
 * sg_sha256.c because C99 has no clean way to instantiate a macro-templated
 * block function without hurting readability of the frozen contract.
 */
#include "sg_crypto.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define SG_SHA512_BLOCK 128u
#define SG_SHA512_ROTR(x, n) (((x) >> (n)) | ((x) << (64u - (n))))
#define SG_SHA512_CH(x, y, z) (((x) & (y)) ^ (~(x) & (z)))
#define SG_SHA512_MAJ(x, y, z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define SG_SHA512_BSIG0(x) \
    (SG_SHA512_ROTR((x), 28u) ^ SG_SHA512_ROTR((x), 34u) ^ SG_SHA512_ROTR((x), 39u))
#define SG_SHA512_BSIG1(x) \
    (SG_SHA512_ROTR((x), 14u) ^ SG_SHA512_ROTR((x), 18u) ^ SG_SHA512_ROTR((x), 41u))
#define SG_SHA512_SSIG0(x) \
    (SG_SHA512_ROTR((x), 1u) ^ SG_SHA512_ROTR((x), 8u) ^ ((x) >> 7))
#define SG_SHA512_SSIG1(x) \
    (SG_SHA512_ROTR((x), 19u) ^ SG_SHA512_ROTR((x), 61u) ^ ((x) >> 6))

/* First 64 bits of the fractional parts of the cube roots of the first 80
 * primes (FIPS 180-4 §4.2.3). */
static const uint64_t sg_sha512_k[80] = {
    0x428a2f98d728ae22ull, 0x7137449123ef65cdull,
    0xb5c0fbcfec4d3b2full, 0xe9b5dba58189dbbcull,
    0x3956c25bf348b538ull, 0x59f111f1b605d019ull,
    0x923f82a4af194f9bull, 0xab1c5ed5da6d8118ull,
    0xd807aa98a3030242ull, 0x12835b0145706fbeull,
    0x243185be4ee4b28cull, 0x550c7dc3d5ffb4e2ull,
    0x72be5d74f27b896full, 0x80deb1fe3b1696b1ull,
    0x9bdc06a725c71235ull, 0xc19bf174cf692694ull,
    0xe49b69c19ef14ad2ull, 0xefbe4786384f25e3ull,
    0x0fc19dc68b8cd5b5ull, 0x240ca1cc77ac9c65ull,
    0x2de92c6f592b0275ull, 0x4a7484aa6ea6e483ull,
    0x5cb0a9dcbd41fbd4ull, 0x76f988da831153b5ull,
    0x983e5152ee66dfabull, 0xa831c66d2db43210ull,
    0xb00327c898fb213full, 0xbf597fc7beef0ee4ull,
    0xc6e00bf33da88fc2ull, 0xd5a79147930aa725ull,
    0x06ca6351e003826full, 0x142929670a0e6e70ull,
    0x27b70a8546d22ffcull, 0x2e1b21385c26c926ull,
    0x4d2c6dfc5ac42aedull, 0x53380d139d95b3dfull,
    0x650a73548baf63deull, 0x766a0abb3c77b2a8ull,
    0x81c2c92e47edaee6ull, 0x92722c851482353bull,
    0xa2bfe8a14cf10364ull, 0xa81a664bbc423001ull,
    0xc24b8b70d0f89791ull, 0xc76c51a30654be30ull,
    0xd192e819d6ef5218ull, 0xd69906245565a910ull,
    0xf40e35855771202aull, 0x106aa07032bbd1b8ull,
    0x19a4c116b8d2d0c8ull, 0x1e376c085141ab53ull,
    0x2748774cdf8eeb99ull, 0x34b0bcb5e19b48a8ull,
    0x391c0cb3c5c95a63ull, 0x4ed8aa4ae3418acbull,
    0x5b9cca4f7763e373ull, 0x682e6ff3d6b2b8a3ull,
    0x748f82ee5defb2fcull, 0x78a5636f43172f60ull,
    0x84c87814a1f0ab72ull, 0x8cc702081a6439ecull,
    0x90befffa23631e28ull, 0xa4506cebde82bde9ull,
    0xbef9a3f7b2c67915ull, 0xc67178f2e372532bull,
    0xca273eceea26619cull, 0xd186b8c721c0c207ull,
    0xeada7dd6cde0eb1eull, 0xf57d4f7fee6ed178ull,
    0x06f067aa72176fbaull, 0x0a637dc5a2c898a6ull,
    0x113f9804bef90daeull, 0x1b710b35131c471bull,
    0x28db77f523047d84ull, 0x32caab7b40c72493ull,
    0x3c9ebe0a15c9bebcull, 0x431d67c49c100d4cull,
    0x4cc5d4becb3e42b6ull, 0x597f299cfc657e2aull,
    0x5fcb6fab3ad6faecull, 0x6c44198c4a475817ull
};

void sg_sha512_init(sg_sha512_ctx *c)
{
    if (c == NULL) {
        return;
    }
    c->h[0] = 0x6a09e667f3bcc908ull;
    c->h[1] = 0xbb67ae8584caa73bull;
    c->h[2] = 0x3c6ef372fe94f82bull;
    c->h[3] = 0xa54ff53a5f1d36f1ull;
    c->h[4] = 0x510e527fade682d1ull;
    c->h[5] = 0x9b05688c2b3e6c1full;
    c->h[6] = 0x1f83d9abfb41bd6bull;
    c->h[7] = 0x5be0cd19137e2179ull;
    c->total = 0u;
    c->buflen = 0u;
}

static void sg_sha512_block(sg_sha512_ctx *c, const uint8_t *p)
{
    uint64_t w[80];
    uint64_t a;
    uint64_t b;
    uint64_t cc;
    uint64_t d;
    uint64_t e;
    uint64_t f;
    uint64_t g;
    uint64_t h;
    size_t i;

    for (i = 0u; i < 16u; i++) {
        size_t j = i * 8u;
        w[i] = ((uint64_t)p[j] << 56) | ((uint64_t)p[j + 1u] << 48) |
               ((uint64_t)p[j + 2u] << 40) | ((uint64_t)p[j + 3u] << 32) |
               ((uint64_t)p[j + 4u] << 24) | ((uint64_t)p[j + 5u] << 16) |
               ((uint64_t)p[j + 6u] << 8) | (uint64_t)p[j + 7u];
    }
    for (i = 16u; i < 80u; i++) {
        w[i] = SG_SHA512_SSIG1(w[i - 2u]) + w[i - 7u] +
               SG_SHA512_SSIG0(w[i - 15u]) + w[i - 16u];
    }

    a = c->h[0];
    b = c->h[1];
    cc = c->h[2];
    d = c->h[3];
    e = c->h[4];
    f = c->h[5];
    g = c->h[6];
    h = c->h[7];

    for (i = 0u; i < 80u; i++) {
        uint64_t t1 = h + SG_SHA512_BSIG1(e) + SG_SHA512_CH(e, f, g) +
                      sg_sha512_k[i] + w[i];
        uint64_t t2 = SG_SHA512_BSIG0(a) + SG_SHA512_MAJ(a, b, cc);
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

void sg_sha512_update(sg_sha512_ctx *c, const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;

    if ((c == NULL) || (p == NULL) || (len == 0u)) {
        return;
    }

    c->total += (uint64_t)len;

    if (c->buflen > 0u) {
        size_t need = SG_SHA512_BLOCK - c->buflen;
        size_t take = (len < need) ? len : need;

        memcpy(&c->buf[c->buflen], p, take);
        c->buflen += take;
        p += take;
        len -= take;
        if (c->buflen == SG_SHA512_BLOCK) {
            sg_sha512_block(c, c->buf);
            c->buflen = 0u;
        }
    }

    while (len >= SG_SHA512_BLOCK) {
        sg_sha512_block(c, p);
        p += SG_SHA512_BLOCK;
        len -= SG_SHA512_BLOCK;
    }

    if (len > 0u) {
        memcpy(c->buf, p, len);
        c->buflen = len;
    }
}

void sg_sha512_final(sg_sha512_ctx *c, uint8_t out[64])
{
    uint64_t bits;
    size_t i;

    if ((c == NULL) || (out == NULL)) {
        return;
    }

    /* 128-bit length field per spec; the low 64 bits are all any realistic
     * stream can reach, so the high 64 bits are emitted as zero. */
    bits = c->total << 3;

    c->buf[c->buflen] = 0x80u;
    c->buflen++;
    if (c->buflen > SG_SHA512_BLOCK - 16u) {
        memset(&c->buf[c->buflen], 0, SG_SHA512_BLOCK - c->buflen);
        sg_sha512_block(c, c->buf);
        c->buflen = 0u;
    }
    memset(&c->buf[c->buflen], 0, (SG_SHA512_BLOCK - 16u) - c->buflen);
    memset(&c->buf[SG_SHA512_BLOCK - 16u], 0, 8u);

    for (i = 0u; i < 8u; i++) {
        c->buf[(SG_SHA512_BLOCK - 8u) + i] =
            (uint8_t)((bits >> (56u - (8u * i))) & 0xffu);
    }
    sg_sha512_block(c, c->buf);

    for (i = 0u; i < 8u; i++) {
        out[i * 8u] = (uint8_t)((c->h[i] >> 56) & 0xffu);
        out[(i * 8u) + 1u] = (uint8_t)((c->h[i] >> 48) & 0xffu);
        out[(i * 8u) + 2u] = (uint8_t)((c->h[i] >> 40) & 0xffu);
        out[(i * 8u) + 3u] = (uint8_t)((c->h[i] >> 32) & 0xffu);
        out[(i * 8u) + 4u] = (uint8_t)((c->h[i] >> 24) & 0xffu);
        out[(i * 8u) + 5u] = (uint8_t)((c->h[i] >> 16) & 0xffu);
        out[(i * 8u) + 6u] = (uint8_t)((c->h[i] >> 8) & 0xffu);
        out[(i * 8u) + 7u] = (uint8_t)(c->h[i] & 0xffu);
    }

    memset(c, 0, sizeof(*c));
}

void sg_sha512(const void *data, size_t len, uint8_t out[64])
{
    sg_sha512_ctx ctx;

    sg_sha512_init(&ctx);
    sg_sha512_update(&ctx, data, len);
    sg_sha512_final(&ctx, out);
}
