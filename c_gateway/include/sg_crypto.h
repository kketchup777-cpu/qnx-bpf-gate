/* sg_crypto.h — self-contained, dependency-free crypto primitives of the
 * Sealed-SDV gateway. SPDX-License-Identifier: Apache-2.0
 *
 * Everything here is C99, has no global state, allocates nothing, and is
 * byte-for-byte reproducible on QNX 8.0 aarch64le, macOS arm64 and Linux.
 *
 * Integrity model (docs/ARCHITECTURE.md):
 *   CRC-32  -> cheap framing/transport damage detector (NOT security)
 *   SHA-256 -> policy provenance + on-target policy hash prefix
 *   SHA-512 -> Ed25519 internal hash
 *   Ed25519 -> authorises a policy blob; the gateway only accepts blobs
 *              signed by the single pinned public key in secpol/keys/
 */
#ifndef SG_CRYPTO_H
#define SG_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------------- */
/* CRC-32 (IEEE 802.3 / zlib polynomial 0xEDB88320, init !0, final xor !0)    */
/* ------------------------------------------------------------------------- */
uint32_t sg_crc32(const void *data, size_t len);
uint32_t sg_crc32_span(const void *a, size_t alen, const void *b, size_t blen);

/* ------------------------------------------------------------------------- */
/* SHA-256                                                                    */
/* ------------------------------------------------------------------------- */
typedef struct sg_sha256_ctx {
    uint32_t h[8];
    uint64_t total;
    uint8_t  buf[64];
    size_t   buflen;
} sg_sha256_ctx;

void sg_sha256_init(sg_sha256_ctx *c);
void sg_sha256_update(sg_sha256_ctx *c, const void *data, size_t len);
void sg_sha256_final(sg_sha256_ctx *c, uint8_t out[32]);
void sg_sha256(const void *data, size_t len, uint8_t out[32]);

/* ------------------------------------------------------------------------- */
/* SHA-512 (needed by Ed25519)                                                */
/* ------------------------------------------------------------------------- */
typedef struct sg_sha512_ctx {
    uint64_t h[8];
    uint64_t total;
    uint8_t  buf[128];
    size_t   buflen;
} sg_sha512_ctx;

void sg_sha512_init(sg_sha512_ctx *c);
void sg_sha512_update(sg_sha512_ctx *c, const void *data, size_t len);
void sg_sha512_final(sg_sha512_ctx *c, uint8_t out[64]);
void sg_sha512(const void *data, size_t len, uint8_t out[64]);

/* ------------------------------------------------------------------------- */
/* Ed25519 (RFC 8032) detached signature verification                         */
/* ------------------------------------------------------------------------- */

/* Returns 1 when `sig` (64 bytes) is a valid signature by `pubkey` (32 bytes,
 * compressed Edwards point) over `msg[0..len)`. Returns 0 on any failure,
 * including malformed encodings, non-canonical points, S >= L, or a small-order
 * public key. Never returns anything else: the gateway treats every non-1
 * result as "reject".
 */
int sg_ed25519_verify(const uint8_t sig[64], const uint8_t pubkey[32],
                      const void *msg, size_t len);

/* Constant-time equality for 32-byte digests / keys. Returns 1 when equal. */
int sg_ct_eq32(const uint8_t a[32], const uint8_t b[32]);

/* ------------------------------------------------------------------------- */
/* Hex helpers (lowercase output, no allocation)                              */
/* ------------------------------------------------------------------------- */
void sg_hex_encode(const uint8_t *in, size_t n, char *out /* 2n+1 */);
/* Returns number of bytes decoded, or (size_t)-1 on invalid input. */
size_t sg_hex_decode(const char *in, uint8_t *out, size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* SG_CRYPTO_H */
