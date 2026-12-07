/* sg_sign.h — policy signature envelope.
 * SPDX-License-Identifier: Apache-2.0
 *
 * A *sealed policy file* is what the host CLI writes to disk and what the
 * gateway accepts over devctl(POLICY_LOAD). It wraps the raw bytecode image
 * (sg_abi.h) with an Ed25519 detached signature over a domain-separated
 * digest, so a tampered instruction, budget, rule table or provenance hash is
 * always rejected before the VM is involved.
 *
 * Layout (152-byte fixed prefix + 108-byte attestation block + payload), all
 * integers little endian:
 *
 *   0   magic[8]      = "SGSEALv1"
 *   8   version       u16 = 1
 *   10  header_len    u16 = 152          (the fixed prefix, excl. blobs)
 *   12  flags         u32 = 0            (reserved, must be 0)
 *   16  blobs_len     u32 = 108          (3 * (4 + 32))
 *   20  payload_len   u32                 (bytecode image length)
 *   24  signer_pub    u8[32]              Ed25519 public key
 *   56  policy_hash   u8[32]              SHA-256 of the payload
 *   88  sig           u8[64]              Ed25519(policy_signing_digest())
 *   152 blobs[3]      36 bytes each: u32 len (=32) + u8 hash[32]
 *                       [0] CycloneDX SBOM sha256
 *                       [1] DBC sha256
 *                       [2] toolchain manifest sha256
 *   260 payload       u8[payload_len]     the sg_abi.h bytecode image
 *
 * The signed message is NOT the payload directly: see
 * sg_policy_signing_digest() for the exact domain-separated preimage, so a
 * valid signature can never be replayed as a CAN frame or vice versa.
 */
#ifndef SG_SIGN_H
#define SG_SIGN_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SG_SEAL_MAGIC "SGSEALv1"
#define SG_SEAL_MAGIC_LEN 8u
#define SG_SEAL_VERSION 1u
/* Bytes covered by the header's own `header_len` field: everything up to and
 * including the Ed25519 signature, excluding the attestation blobs. */
#define SG_SEAL_PREFIX_LEN 152u
#define SG_SEAL_BLOB_COUNT 3u
#define SG_SEAL_BLOB_BYTES (4u + 32u)
#define SG_SEAL_BLOBS_LEN (SG_SEAL_BLOB_COUNT * SG_SEAL_BLOB_BYTES)
/* Where the bytecode image starts inside the file. */
#define SG_SEAL_PAYLOAD_OFF (SG_SEAL_PREFIX_LEN + SG_SEAL_BLOBS_LEN)
#define SG_SEAL_MAX_BYTES (SG_SEAL_PAYLOAD_OFF + SG_MAX_POLICY_BYTES)

/* Domain separation strings, hashed into every signed preimage. */
#define SG_SIGN_DOMAIN "sealed-sdv/policy/v1"

typedef struct __attribute__((packed)) sg_seal_blob {
    uint32_t len;      /* must be 32 */
    uint8_t  hash[32];
} sg_seal_blob_t;

typedef struct __attribute__((packed)) sg_seal_hdr {
    uint8_t  magic[SG_SEAL_MAGIC_LEN];
    uint16_t version;
    uint16_t header_len;
    uint32_t flags;
    uint32_t blobs_len;
    uint32_t payload_len;
    uint8_t  signer_pub[32];
    uint8_t  policy_hash[32];
    uint8_t  sig[64];
    sg_seal_blob_t blobs[SG_SEAL_BLOB_COUNT];
} sg_seal_hdr_t;

/* Index of each attestation blob inside sg_seal_hdr_t::blobs. */
#define SG_BLOB_SBOM 0u
#define SG_BLOB_DBC 1u
#define SG_BLOB_TOOLCHAIN 2u

_Static_assert(sizeof(sg_seal_hdr_t) == SG_SEAL_PAYLOAD_OFF,
               "sg_seal_hdr_t must be exactly SG_SEAL_PAYLOAD_OFF bytes");

enum sg_seal_status {
    SG_SEAL_OK = 0,
    SG_SEAL_ERR_SHORT = 1,      /* header incomplete                            */
    SG_SEAL_ERR_MAGIC = 2,
    SG_SEAL_ERR_VERSION = 3,
    SG_SEAL_ERR_LAYOUT = 4,     /* header_len/flags/blobs_len wrong             */
    SG_SEAL_ERR_PAYLOAD_LEN = 5,/* payload_len 0 or > SG_MAX_POLICY_BYTES       */
    SG_SEAL_ERR_BODY = 6,       /* file shorter than header + payload           */
    SG_SEAL_ERR_POLICY_HASH = 7,/* policy_hash != SHA-256(payload)              */
    SG_SEAL_ERR_SIGNER = 8,     /* signer_pub != pinned public key              */
    SG_SEAL_ERR_SIGNATURE = 9,  /* Ed25519 verification failed                  */
    SG_SEAL_ERR_ATTEST = 10     /* an attestation blob len != 32                */
};

/* Build the exact 32-byte digest that Ed25519 signs. Implemented in C and
 * mirrored in rust_cli so the two independently agree; both are pinned by a
 * golden vector test.
 *
 *   digest = SHA-256(
 *       SG_SIGN_DOMAIN || 0x00 ||
 *       signer_pub[32] || policy_hash[32] ||
 *       u32le(payload_len) || blobs[0].hash || blobs[1].hash || blobs[2].hash )
 */
void sg_policy_signing_digest(const sg_seal_hdr_t *hdr,
                              const uint8_t signer_pub[32],
                              const uint8_t policy_hash[32],
                              const uint8_t blobs_hashes[SG_SEAL_BLOB_COUNT][32],
                              uint8_t out_digest[32]);

/* Verify a sealed policy file end to end.
 *  - `pinned_pub` is the single trusted public key (32 bytes).
 *  - On SG_SEAL_OK, `out_payload` points into `buf` (no copy, no allocation)
 *    and `out_payload_len` holds its length.
 * Rejection paths never write through the outputs.
 */
int sg_seal_open(const uint8_t *pinned_pub,
                 const uint8_t *buf, size_t len,
                 const uint8_t **out_payload, size_t *out_payload_len,
                 sg_seal_hdr_t *out_hdr /* may be NULL */);

/* Attestation lookup helpers used by the agent/CLI JSON report. */
const char *sg_seal_status_name(int status);

#ifdef __cplusplus
}
#endif

#endif /* SG_SIGN_H */
