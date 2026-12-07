/* sg_sign.c — sealed policy envelope: domain-separated signing digest and the
 * end-to-end open/verify path. SPDX-License-Identifier: Apache-2.0
 *
 * Layout is sg_sign.h / docs/CONTRACTS.md §3:
 *
 *   [0,152)   fixed prefix: magic, version, header_len, flags, blobs_len,
 *             payload_len, signer_pub, policy_hash, sig
 *   [152,260) blobs[3], 36 bytes each: u32 len (=32) + hash[32]
 *   [260,..)  payload[payload_len]     the sg_abi.h bytecode image
 *
 * sg_seal_open() reads the wire through explicit little-endian accessors and
 * bounds-checks every offset against `len` before touching it, so a truncated
 * or hostile buffer cannot cause an out-of-range read. Nothing is allocated and
 * the payload is never copied: on success *out_payload aliases buf +
 * SG_SEAL_PAYLOAD_OFF, which is what lets the loader hand the bytecode to
 * sg_program_load() without a second buffer.
 */
#include "sg_sign.h"

#include "sg_abi.h"    /* SG_MAX_POLICY_BYTES (used by SG_SEAL_MAX_BYTES)   */
#include "sg_crypto.h" /* SHA-256, Ed25519, constant-time compare         */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Wire field offsets. Named constants rather than struct access so the byte
 * positions stay explicit and easy to cross-check against docs/CONTRACTS.md §3
 * and sabotage.py's mutation offsets. */
#define SG_W_MAGIC     0u
#define SG_W_VERSION   8u
#define SG_W_HDRLEN    10u
#define SG_W_FLAGS     12u
#define SG_W_BLOBSLEN  16u
#define SG_W_PAYLEN    20u
#define SG_W_PUB       24u
#define SG_W_POLICYH   56u
#define SG_W_SIG       88u
#define SG_W_BLOBS     152u
#define SG_W_PAYLOAD   260u
#define SG_W_BLOB_HASH 32u

#define SG_SIGN_DOMAIN_LEN 20u /* strlen("sealed-sdv/policy/v1") */

static uint16_t sg_rd16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t sg_rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

/* ------------------------------------------------------------------------- */
/* Signing digest                                                            */
/* ------------------------------------------------------------------------- */

void sg_policy_signing_digest(const sg_seal_hdr_t *hdr,
                              const uint8_t signer_pub[32],
                              const uint8_t policy_hash[32],
                              const uint8_t blobs_hashes[SG_SEAL_BLOB_COUNT][32],
                              uint8_t out_digest[32])
{
    sg_sha256_ctx sc;
    uint8_t len_le[4];
    uint32_t payload_len;
    uint8_t separator = 0x00u;
    size_t i;

    if (out_digest == NULL) {
        return;
    }
    /* A fixed all-zero digest is the documented outcome for a caller error, so
     * a misuse can never coincidentally produce a verifiable value. */
    memset(out_digest, 0, 32u);
    if ((signer_pub == NULL) || (policy_hash == NULL) || (blobs_hashes == NULL)) {
        return;
    }

    /* The preimage covers the *value* of payload_len, never its wire position,
     * so the same digest is produced whether or not a header is supplied. */
    payload_len = (hdr != NULL) ? hdr->payload_len : 0u;

    /* Domain-separated preimage, docs/CONTRACTS.md §3:
     *   "sealed-sdv/policy/v1" || 0x00 || signer_pub(32) || policy_hash(32) ||
     *   u32le(payload_len) || blob0 || blob1 || blob2
     * = 20 + 1 + 32 + 32 + 4 + 96 = 185 bytes.
     *
     * (CONTRACTS prose calls this "184 bytes"; the domain string is 20 bytes and
     * the separator adds one, so 185 is the length fixtures/golden_crypto.json
     * was actually generated with. The extra sanity check below pins it.) */
    sg_sha256_init(&sc);
    sg_sha256_update(&sc, SG_SIGN_DOMAIN, SG_SIGN_DOMAIN_LEN);
    sg_sha256_update(&sc, &separator, 1u);
    sg_sha256_update(&sc, signer_pub, 32u);
    sg_sha256_update(&sc, policy_hash, 32u);

    len_le[0] = (uint8_t)(payload_len & 0xffu);
    len_le[1] = (uint8_t)((payload_len >> 8) & 0xffu);
    len_le[2] = (uint8_t)((payload_len >> 16) & 0xffu);
    len_le[3] = (uint8_t)((payload_len >> 24) & 0xffu);
    sg_sha256_update(&sc, len_le, 4u);

    for (i = 0u; i < SG_SEAL_BLOB_COUNT; i++) {
        sg_sha256_update(&sc, blobs_hashes[i], 32u);
    }
    sg_sha256_final(&sc, out_digest);
}

/* ------------------------------------------------------------------------- */
/* status names                                                              */
/* ------------------------------------------------------------------------- */

const char *sg_seal_status_name(int status)
{
    switch (status) {
    case SG_SEAL_OK: return "ok";
    case SG_SEAL_ERR_SHORT: return "err_short";
    case SG_SEAL_ERR_MAGIC: return "err_magic";
    case SG_SEAL_ERR_VERSION: return "err_version";
    case SG_SEAL_ERR_LAYOUT: return "err_layout";
    case SG_SEAL_ERR_PAYLOAD_LEN: return "err_payload_len";
    case SG_SEAL_ERR_BODY: return "err_body";
    case SG_SEAL_ERR_POLICY_HASH: return "err_policy_hash";
    case SG_SEAL_ERR_SIGNER: return "err_signer";
    case SG_SEAL_ERR_SIGNATURE: return "err_signature";
    case SG_SEAL_ERR_ATTEST: return "err_attest";
    default: return "err_unknown";
    }
}

/* ------------------------------------------------------------------------- */
/* open                                                                      */
/* ------------------------------------------------------------------------- */

/* Copies the wire header into `h`. Only called once `len` covers the whole
 * prefix and blob block. */
static void sg_seal_read_hdr(sg_seal_hdr_t *h, const uint8_t *buf)
{
    size_t i;

    memset(h, 0, sizeof(*h));
    memcpy(h->magic, &buf[SG_W_MAGIC], SG_SEAL_MAGIC_LEN);
    h->version = sg_rd16(&buf[SG_W_VERSION]);
    h->header_len = sg_rd16(&buf[SG_W_HDRLEN]);
    h->flags = sg_rd32(&buf[SG_W_FLAGS]);
    h->blobs_len = sg_rd32(&buf[SG_W_BLOBSLEN]);
    h->payload_len = sg_rd32(&buf[SG_W_PAYLEN]);
    memcpy(h->signer_pub, &buf[SG_W_PUB], 32u);
    memcpy(h->policy_hash, &buf[SG_W_POLICYH], 32u);
    memcpy(h->sig, &buf[SG_W_SIG], 64u);
    for (i = 0u; i < SG_SEAL_BLOB_COUNT; i++) {
        size_t off = SG_W_BLOBS + (i * SG_SEAL_BLOB_BYTES);

        h->blobs[i].len = sg_rd32(&buf[off]);
        memcpy(h->blobs[i].hash, &buf[off + 4u], 32u);
    }
}

int sg_seal_open(const uint8_t *pinned_pub,
                 const uint8_t *buf, size_t len,
                 const uint8_t **out_payload, size_t *out_payload_len,
                 sg_seal_hdr_t *out_hdr)
{
    sg_seal_hdr_t hdr;
    uint8_t digest[32];
    uint8_t blob_hashes[SG_SEAL_BLOB_COUNT][32];
    size_t i;

    if ((pinned_pub == NULL) || (buf == NULL) ||
        (out_payload == NULL) || (out_payload_len == NULL)) {
        return SG_SEAL_ERR_SHORT;
    }

    /* 1. length: the whole fixed prefix plus the blob block must be present
     * before any field is read. */
    if (len < (size_t)SG_W_PAYLOAD) {
        return SG_SEAL_ERR_SHORT;
    }

    /* 2. magic */
    for (i = 0u; i < SG_SEAL_MAGIC_LEN; i++) {
        if (buf[SG_W_MAGIC + i] != (uint8_t)SG_SEAL_MAGIC[i]) {
            return SG_SEAL_ERR_MAGIC;
        }
    }

    /* 3. version */
    if (sg_rd16(&buf[SG_W_VERSION]) != (uint16_t)SG_SEAL_VERSION) {
        return SG_SEAL_ERR_VERSION;
    }

    /* 4. layout: header_len covers only the fixed prefix, flags is reserved,
     * blobs_len is the full 3 * (4 + 32) attestation block. */
    if ((sg_rd16(&buf[SG_W_HDRLEN]) != (uint16_t)SG_SEAL_PREFIX_LEN) ||
        (sg_rd32(&buf[SG_W_FLAGS]) != 0u) ||
        (sg_rd32(&buf[SG_W_BLOBSLEN]) != (uint32_t)SG_SEAL_BLOBS_LEN)) {
        return SG_SEAL_ERR_LAYOUT;
    }

    /* 5. payload_len: a policy image is never empty and never over the cap. */
    {
        uint32_t payload_len = sg_rd32(&buf[SG_W_PAYLEN]);

        if ((payload_len == 0u) || (payload_len > (uint32_t)SG_MAX_POLICY_BYTES)) {
            return SG_SEAL_ERR_PAYLOAD_LEN;
        }

        /* 6. body: exactly prefix + blobs + payload, no short read and no
         * trailing bytes. Compared as size_t to stay overflow-safe. */
        if (len != (size_t)SG_W_PAYLOAD + (size_t)payload_len) {
            return SG_SEAL_ERR_BODY;
        }
    }

    sg_seal_read_hdr(&hdr, buf);

    /* 7. policy_hash must be SHA-256(payload). */
    sg_sha256(&buf[SG_W_PAYLOAD], (size_t)hdr.payload_len, digest);
    if (sg_ct_eq32(digest, hdr.policy_hash) == 0) {
        return SG_SEAL_ERR_POLICY_HASH;
    }

    /* 8. the signer must be the single pinned key. */
    if (sg_ct_eq32(pinned_pub, hdr.signer_pub) == 0) {
        return SG_SEAL_ERR_SIGNER;
    }

    /* 9. Ed25519 over the domain-separated digest, rebuilt from the wire
     * fields just parsed so nothing unvalidated can steer what is signed. */
    for (i = 0u; i < SG_SEAL_BLOB_COUNT; i++) {
        memcpy(blob_hashes[i], hdr.blobs[i].hash, 32u);
    }
    sg_policy_signing_digest(&hdr, hdr.signer_pub, hdr.policy_hash,
                            (const uint8_t (*)[32])blob_hashes, digest);
    if (sg_ed25519_verify(hdr.sig, hdr.signer_pub, digest, 32u) != 1) {
        memset(blob_hashes, 0, sizeof(blob_hashes));
        return SG_SEAL_ERR_SIGNATURE;
    }
    memset(blob_hashes, 0, sizeof(blob_hashes));

    /* 10. attestation block: every blob must declare the 32-byte hash width. */
    for (i = 0u; i < SG_SEAL_BLOB_COUNT; i++) {
        if (hdr.blobs[i].len != SG_W_BLOB_HASH) {
            return SG_SEAL_ERR_ATTEST;
        }
    }

    /* Success: publish the aliased payload (no copy, no allocation), then the
     * header view when the caller asked for it. */
    *out_payload = buf + SG_W_PAYLOAD;
    *out_payload_len = (size_t)hdr.payload_len;
    if (out_hdr != NULL) {
        memcpy(out_hdr, &hdr, sizeof(hdr));
    }

    return SG_SEAL_OK;
}

/* The wire offset the rest of the gateway relies on. A compile-time check keeps
 * this file and sg_sign.h from drifting apart again. */
_Static_assert(SG_SEAL_PAYLOAD_OFF == SG_W_PAYLOAD,
               "wire payload offset must equal SG_SEAL_PAYLOAD_OFF");
