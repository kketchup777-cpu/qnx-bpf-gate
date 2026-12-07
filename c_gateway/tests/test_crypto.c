/* test_crypto.c — conformance suite for the Sealed-SDV crypto primitives.
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Written strictly against c_gateway/include/sg_crypto.h, sg_sign.h and
 * docs/CONTRACTS.md §3/§4 — never against the implementation, so a green run
 * is evidence about the contract rather than about one particular source file.
 *
 * Covers:
 *   CRC-32 IEEE 802.3 vectors + two-buffer spanning equivalence
 *   SHA-256 FIPS 180-4 vectors, block-boundary ladder, 3 streaming chunkings
 *   SHA-512 vectors + 112-byte block boundary
 *   hex encode/decode round-trip and rejection of malformed input
 *   sg_ct_eq32 semantics
 *   Ed25519 RFC 8032 §7.1 TEST 1/2/3 plus every documented tamper variant,
 *     including the 8 small-order compressed public keys
 *   sg_seal_open() rejection ladder in the documented order
 *   fixtures/golden_crypto.json cross-check when the fixture is present
 */
#include "sg_crypto.h"
#include "sg_sign.h"
#include "sg_abi.h"
#include "sg_test.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------------------------- */
/* Contract fixtures (generated independently from docs/CONTRACTS.md §3)      */
/* ------------------------------------------------------------------------- */

/* Canonical sealed policy: 6-instruction steering-torque guard.
 *   0 LDX H  r2 = *(u16 *)(r1 + 8)        data[0..1]
 *   1 JGT K  r2 > 2000 -> 4
 *   2 MOV K  r0 = 0 (PASS)
 *   3 EXIT
 *   4 MOV K  r0 = 1 (BLOCK)
 *   5 EXIT
 * rules: rule_start = {0, 4}
 * rule_count = 2, budget = 2048, abi_version = 1.
 */
#define SG_T_P7_INSNS_HEX                                                     \
    "691208000000000025020200d0070000b7000000000000009500000000000000"        \
    "b7000000010000009500000000000000"
#define SG_T_P7_INSNS_SHA256_HEX                                              \
    "84b3320d814045a486179499994e7bad497e8c8a47268594fa50104ef1705874"
#define SG_T_P7_POLICY_HASH32 0x0d32b384u
#define SG_T_P7_CRC32 0xbd507ee3u
#define SG_T_P7_PAYLOAD_LEN 118u

#define SG_T_SIGNER_HEX                                                       \
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
#define SG_T_POLICY_HASH_HEX                                                  \
    "65301589fcd64a04e6018c75ac5f12b2df1ec1c1d4e759834176c0ba7bdb7d73"
#define SG_T_SIG_HEX                                                          \
    "aa3285ffe8b11e42291e01db936b525304c64ea96afd5cfffe20e21fd8475e5e"        \
    "12a816edb387ae4afe5820edef88291edfc811c83017137b30c7aebf97061e08"
#define SG_T_BLOB0_HEX                                                        \
    "98f3ae1ef67113d8140d4f6cb8d2830070e21ea48f091be519659846c771a374"
#define SG_T_BLOB1_HEX                                                        \
    "e93f0a474e01c65ef2b56ca0a310de856f5d95a1be13f63bf4bd1c25c1ce3596"
#define SG_T_BLOB2_HEX                                                        \
    "0db3de82a739e43a2b560d166d037c3c0061601bb194866eb79b2c87045d00f2"
#define SG_T_PAYLOAD_HEX                                                      \
    "5347424601000600000800000100000002000000000004006912080000000000"        \
    "25020200d0070000b7000000000000009500000000000000b700000001000000"        \
    "95000000000000001b9926a26e513c180100000102030405060708090a0b0c0d"        \
    "0e0f101112131415161718191a1b1c1d1e1fe37e50bd"
#define SG_T_SIGN_DIGEST_HEX                                                  \
    "3defeeb877d18a16f7f024c2d7da73d3733ddc4f9dd2787025ff7c0995231932"

/* Envelope geometry.
 *
 * The frozen header exposes two independent views of the same region: the
 * scalar constants (SIGBLOCK_BYTES 46, SEAL_HEADER_LEN 152, BLOBS_LEN 96) and
 * the packed structs. Where they disagree the *structs* define the bytes that
 * actually land on disk, so the builder below is expressed through
 * sizeof()/offsetof() and the documented scalar values are asserted
 * explicitly — a divergence then shows up as a named FAIL instead of a
 * silently wrong envelope. */
#define SG_T_BLOB_COUNT 3u
#define SG_T_BLOB_LEN 32u
#define SG_T_BODY_OFF ((size_t)sizeof(sg_seal_hdr_t))

/* RFC 8032 §7.1 published vectors. */
static const char *const RFC1_PUB =
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
static const char *const RFC1_SIG =
    "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555"
    "fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";
static const char *const RFC2_PUB =
    "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";
static const char *const RFC2_MSG = "72";
static const char *const RFC2_SIG =
    "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
    "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00";
static const char *const RFC3_PUB =
    "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025";
static const char *const RFC3_MSG = "af82";
static const char *const RFC3_SIG =
    "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
    "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a";

/* The eight compressed encodings of the small-order Edwards points. A verifier
 * that accepts any of these as a public key admits signatures forgeable
 * without the secret, so every one of them must be rejected. */
static const char *const SMALL_ORDER[8] = {
    "0100000000000000000000000000000000000000000000000000000000000000",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000080",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
};

/* L = 2^252 + 27742317777372353535851937790883648493, little endian. */
static const char *const ED25519_L_LE =
    "edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010";

/* ------------------------------------------------------------------------- */
/* Local helpers                                                              */
/* ------------------------------------------------------------------------- */

static void put_u16le(unsigned char *p, unsigned v)
{
    p[0] = (unsigned char)(v & 0xffu);
    p[1] = (unsigned char)((v >> 8) & 0xffu);
}

static void put_u32le(unsigned char *p, unsigned long v)
{
    p[0] = (unsigned char)(v & 0xfful);
    p[1] = (unsigned char)((v >> 8) & 0xfful);
    p[2] = (unsigned char)((v >> 16) & 0xfful);
    p[3] = (unsigned char)((v >> 24) & 0xfful);
}

static void digest_to_hex(const unsigned char *d, size_t n, char *out)
{
    sg_hex_encode(d, n, out);
}

static int hex_to32(const char *hex, unsigned char out[32])
{
    return sg_t_unhex(hex, out, 32u) == 32u ? 1 : 0;
}

/* sha256 of an arbitrary byte string, convenience wrapper. */
static void sha256_of(const void *p, size_t n, unsigned char out[32])
{
    sg_sha256(p, n, out);
}

/* ------------------------------------------------------------------------- */
/* CRC-32                                                                     */
/* ------------------------------------------------------------------------- */

static void test_crc32(void)
{
    CHECK_EQ_INT(sg_crc32("123456789", 9), 0xcbf43926ul);
    CHECK_EQ_INT(sg_crc32("", 0), 0x00000000ul);
    CHECK_EQ_INT(sg_crc32("a", 1), 0xe8b7be43ul);
    CHECK_EQ_INT(sg_crc32("abc", 3), 0x352441c2ul);
    CHECK_EQ_INT(sg_crc32("The quick brown fox jumps over the lazy dog", 43),
                 0x414fa339ul);
    /* zlib's own documented check of a 32-byte zero run. */
    {
        unsigned char zeros[32];
        memset(zeros, 0, sizeof zeros);
        CHECK_EQ_INT(sg_crc32(zeros, sizeof zeros), 0x190a55adul);
    }

    /* Two-buffer spanning must be associative over the same byte string. */
    {
        const char *s = "12345678" "9";
        uint32_t whole = sg_crc32(s, 9);
        CHECK_EQ_INT(sg_crc32_span(s, 8, s + 8, 1), whole);

        /* Every split point of a longer, non-uniform string. */
        {
            const char *m = "The quick brown fox jumps over the lazy dog";
            uint32_t ref = sg_crc32(m, 43);
            size_t k;
            for (k = 0; k <= 43u; k++) {
                if (sg_crc32_span(m, k, m + k, 43u - k) != ref) {
                    char detail[96];
                    snprintf(detail, sizeof detail, "split at %u", (unsigned)k);
                    SG_T_FAIL_("sg_crc32_span(a,k,b,n-k) == sg_crc32(a,n)", detail);
                } else {
                    sg_t_pass++;
                }
            }
        }
        /* Zero-length spans must be no-ops. */
        CHECK_EQ_INT(sg_crc32_span("", 0, "abc", 3), 0x352441c2ul);
        CHECK_EQ_INT(sg_crc32_span("abc", 3, "", 0), 0x352441c2ul);
        /* The contract's "frame" witness vector: the 13 bytes
         * 20 01 00 08 01 | 00..07 (id 0x120, dlc 8, flags 1, seq 1). */
        {
            unsigned char frame[16];
            const char *hex = "2001000801" "0001020304050607";
            CHECK_EQ_INT(SG_T_DECODE(frame, hex), 13u);
            CHECK_EQ_INT(sg_crc32(frame, 13), 0xce8ba259ul);
            CHECK_EQ_INT(sg_crc32_span(frame, 5, frame + 5, 8), 0xce8ba259ul);
        }
    }
}

/* ------------------------------------------------------------------------- */
/* SHA-256 / SHA-512                                                          */
/* ------------------------------------------------------------------------- */

static void test_sha256_vectors(void)
{
    unsigned char d[32];
    char hex[65];

    sha256_of("", 0, d);
    digest_to_hex(d, 32, hex);
    CHECK_STR(hex, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852"
                   "b855");

    sha256_of("abc", 3, d);
    digest_to_hex(d, 32, hex);
    CHECK_STR(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20"
                   "015ad");

    sha256_of("abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno"
              "ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
              112, d);
    digest_to_hex(d, 32, hex);
    CHECK_STR(hex, "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1");
}

/* Block-boundary ladder: 55/56/63/64/65 bytes. 55 is the largest message that
 * fits with padding in one block; 56/64/65 force an extra compression. */
static void test_sha256_boundary_ladder(void)
{
    static const struct {
        size_t len;
        const char *digest;
    } LADDER[] = {
        {55u, "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318"},
        {56u, "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a"},
        {63u, "7d3e74a05d7db15bce4ad9ec0658ea98e3f06eeecf16b4c6fff2da457ddc2f34"},
        {64u, "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb"},
        {65u, "635361c48bb9eab14198e76ea8ab7f1a41685d6ad62aa9146d301d4f17eb0ae0"},
    };
    char msg[128];
    unsigned char d[32];
    char hex[65];
    size_t i;

    memset(msg, 'a', sizeof msg);
    for (i = 0; i < sizeof LADDER / sizeof LADDER[0]; i++) {
        sha256_of(msg, LADDER[i].len, d);
        digest_to_hex(d, 32, hex);
        if (strcmp(hex, LADDER[i].digest) != 0) {
            char detail[160];
            snprintf(detail, sizeof detail, "len=%u got=%s",
                     (unsigned)LADDER[i].len, hex);
            SG_T_FAIL_("SHA-256 boundary ladder", detail);
        } else {
            sg_t_pass++;
        }
    }
}

/* 1,000,000 'a' streamed in three different chunk shapes must all agree with
 * the one-shot path and with the published digest. */
static void test_sha256_million_a(void)
{
    const char *want = "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7"
                       "112cd0";
    static unsigned char chunk[4096];
    unsigned char one[32];
    char hex[65];
    size_t i;
    static const size_t CHUNKS[] = {1u, 7u, 4096u};

    memset(chunk, 'a', sizeof chunk);

    /* One-shot over a heap buffer (1 MiB is too big for the stack frame). */
    {
        unsigned char *big = (unsigned char *)malloc(1000000u);
        if (big == NULL) {
            SG_T_FAIL_("malloc(1000000)", "out of memory");
            return;
        }
        memset(big, 'a', 1000000u);
        sg_sha256(big, 1000000u, one);
        free(big);
    }
    digest_to_hex(one, 32, hex);
    CHECK_STR(hex, want);

    for (i = 0; i < sizeof CHUNKS / sizeof CHUNKS[0]; i++) {
        sg_sha256_ctx c;
        size_t remaining = 1000000u;
        size_t step = CHUNKS[i];
        unsigned char out[32];
        char h[65];

        sg_sha256_init(&c);
        while (remaining > 0) {
            size_t take = remaining < sizeof chunk ? remaining : sizeof chunk;
            /* Feed in `step`-sized slices to exercise partial buffers. */
            size_t pos = 0;
            while (pos < take) {
                size_t n = take - pos;
                if (n > step) n = step;
                sg_sha256_update(&c, chunk + pos, n);
                pos += n;
            }
            remaining -= take;
        }
        sg_sha256_final(&c, out);
        digest_to_hex(out, 32, h);
        if (strcmp(h, want) != 0) {
            char detail[160];
            snprintf(detail, sizeof detail, "chunk=%u got=%s",
                     (unsigned)step, h);
            SG_T_FAIL_("SHA-256 1e6 'a' streaming", detail);
        } else {
            sg_t_pass++;
        }
    }
}

static void test_sha512_vectors(void)
{
    unsigned char d[64];
    char hex[129];
    char msg[160];

    sg_sha512("", 0, d);
    digest_to_hex(d, 64, hex);
    CHECK_STR(hex,
              "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
              "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e");

    sg_sha512("abc", 3, d);
    digest_to_hex(d, 64, hex);
    CHECK_STR(hex,
              "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
              "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f");

    CHECK_EQ_INT(sizeof(d), 64u);

    /* 112-byte block boundary for SHA-512's 128-byte block: 111 fits with
     * padding, 112 forces an extra compression. */
    memset(msg, 'a', sizeof msg);
    {
        static const struct {
            size_t len;
            const char *digest;
        } LADDER[] = {
            {111u, "fa9121c7b32b9e01733d034cfc78cbf67f926c7ed83e82200ef86818196"
                   "921760b4beff48404df811b953828274461673c68d04e297b0eb7b2b4d60f"
                   "c6b566a2"},
            {112u, "c01d080efd492776a1c43bd23dd99d0a2e626d481e16782e75d54c2503"
                   "b5dc32bd05f0f1ba33e568b88fd2d970929b719ecbb152f58f130a407c883"
                   "0604b70ca"},
            {113u, "55ddd8ac210a6e18ba1ee055af84c966e0dbff091c43580ae1be703bdb"
                   "85da31acf6948cf5bd90c55a20e5450f22fb89bd8d0085e39f85a86cc46a"
                   "bbca75e24d"},
            {128u, "b73d1929aa615934e61a871596b3f3b33359f42b8175602e89f7e06e5f"
                   "658a243667807ed300314b95cacdd579f3e33abdfbe351909519a846d465"
                   "c59582f321"},
        };
        size_t i;
        for (i = 0; i < sizeof LADDER / sizeof LADDER[0]; i++) {
            unsigned char out[64];
            char h[129];
            sg_sha512(msg, LADDER[i].len, out);
            digest_to_hex(out, 64, h);
            if (strcmp(h, LADDER[i].digest) != 0) {
                char detail[200];
                snprintf(detail, sizeof detail, "len=%u got=%.128s",
                         (unsigned)LADDER[i].len, h);
                SG_T_FAIL_("SHA-512 block ladder", detail);
            } else {
                sg_t_pass++;
            }
        }
    }

    /* Streaming SHA-512 in odd slices must match the one-shot digest. */
    {
        sg_sha512_ctx c;
        unsigned char one[64];
        unsigned char streamed[64];
        sg_sha512("abc", 3, one);
        sg_sha512_init(&c);
        sg_sha512_update(&c, "a", 1);
        sg_sha512_update(&c, "b", 1);
        sg_sha512_update(&c, "c", 1);
        sg_sha512_final(&c, streamed);
        CHECK(memcmp(one, streamed, 64) == 0);
    }
}

/* ------------------------------------------------------------------------- */
/* Hex helpers                                                                */
/* ------------------------------------------------------------------------- */

static void test_hex(void)
{
    static const unsigned char bin[32] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
    };
    char hex[65];
    unsigned char back[32];

    sg_hex_encode(bin, 32, hex);
    CHECK_EQ_INT(strlen(hex), 64u);
    CHECK_STR(hex, "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d"
                   "1e1f");
    /* Lowercase only. */
    {
        size_t i;
        int lower = 1;
        for (i = 0; i < 64u; i++) {
            if (hex[i] >= 'A' && hex[i] <= 'F') lower = 0;
        }
        CHECK(lower);
    }
    CHECK_EQ_INT(sg_hex_decode(hex, back, sizeof back), 32u);
    CHECK(memcmp(back, bin, 32) == 0);

    /* Empty input is legal both ways. */
    sg_hex_encode(bin, 0, hex);
    CHECK_EQ_INT(hex[0], 0);
    CHECK_EQ_INT(sg_hex_decode("", back, sizeof back), 0u);

    /* Rejections: odd length, non-hex characters, insufficient capacity. */
    CHECK_EQ_INT(sg_hex_decode("0", back, sizeof back), (size_t)-1);
    CHECK_EQ_INT(sg_hex_decode("0g", back, sizeof back), (size_t)-1);
    CHECK_EQ_INT(sg_hex_decode("zz", back, sizeof back), (size_t)-1);
    CHECK_EQ_INT(sg_hex_decode("0001", back, 1u), (size_t)-1);

    /* Uppercase input must be accepted (standard hex decoding). */
    {
        unsigned char up[2];
        size_t n = sg_hex_decode("A1b2", up, sizeof up);
        CHECK_EQ_INT(n, 2u);
        if (n == 2u) {
            CHECK_EQ_INT(up[0], 0xa1u);
            CHECK_EQ_INT(up[1], 0xb2u);
        }
    }
}

static void test_ct_eq32(void)
{
    static unsigned char a[32];
    static unsigned char b[32];
    size_t i;

    for (i = 0; i < 32u; i++) {
        a[i] = (unsigned char)i;
        b[i] = (unsigned char)i;
    }
    CHECK_EQ_INT(sg_ct_eq32(a, b), 1);
    b[31] ^= 1u;
    CHECK_EQ_INT(sg_ct_eq32(a, b), 0);
    b[31] ^= 1u;
    /* Every single-bit difference must be detected, at both ends. */
    {
        int all = 1;
        for (i = 0; i < 256u; i++) {
            unsigned char c[32];
            memcpy(c, a, 32);
            c[i / 8u] = (unsigned char)(c[i / 8u] ^ (1u << (i % 8u)));
            if (sg_ct_eq32(a, c) != 0) all = 0;
        }
        CHECK(all);
    }
    memset(b, 0, sizeof b);
    memset(a, 0, sizeof a);
    CHECK_EQ_INT(sg_ct_eq32(a, b), 1);
    /* Confirm the helper agrees with the frozen digests we ship. */
    {
        unsigned char d1[32];
        unsigned char d2[32];
        sg_sha256("abc", 3, d1);
        sg_sha256("abc", 3, d2);
        CHECK_EQ_INT(sg_ct_eq32(d1, d2), 1);
        sg_sha256("abd", 3, d2);
        CHECK_EQ_INT(sg_ct_eq32(d1, d2), 0);
    }
}

/* ------------------------------------------------------------------------- */
/* Ed25519                                                                    */
/* ------------------------------------------------------------------------- */

static void ed25519_case(const char *name, const char *pub_hex,
                         const char *msg_hex, const char *sig_hex, int want)
{
    unsigned char pub[32];
    unsigned char sig[64];
    unsigned char msg[64];
    size_t msg_len;

    if (!hex_to32(pub_hex, pub) || sg_t_unhex(sig_hex, sig, sizeof sig) != 64u)
        {
        char detail[160];
        snprintf(detail, sizeof detail, "%s: fixture decode failed", name);
        SG_T_FAIL_("ed25519 fixture", detail);
        return;
    }
    msg_len = sg_t_unhex(msg_hex, msg, sizeof msg);
    if (msg_len == (size_t)-1) {
        char detail[160];
        snprintf(detail, sizeof detail, "%s: message decode failed", name);
        SG_T_FAIL_("ed25519 fixture", detail);
        return;
    }
    {
        int got = sg_ed25519_verify(sig, pub, msg, msg_len);
        if (got == want) {
            sg_t_pass++;
        } else {
            char detail[200];
            snprintf(detail, sizeof detail, "%s: expected %d got %d",
                     name, want, got);
            SG_T_FAIL_("sg_ed25519_verify", detail);
        }
    }
}

static void test_ed25519_rfc8032(void)
{
    unsigned char pub[32];
    unsigned char sig[64];
    char tampered[129];

    /* Valid vectors. */
    ed25519_case("rfc8032/test1-empty", RFC1_PUB, "", RFC1_SIG, 1);
    ed25519_case("rfc8032/test2-one-byte", RFC2_PUB, RFC2_MSG, RFC2_SIG, 1);
    ed25519_case("rfc8032/test3-two-bytes", RFC3_PUB, RFC3_MSG, RFC3_SIG, 1);

    /* Tamper 1: one bit in sig[0] (the low byte of R). */
    CHECK(hex_to32(RFC1_PUB, pub) == 1);
    memcpy(tampered, RFC1_SIG, sizeof tampered);
    sg_t_flip_hex_bit(tampered, 0);
    CHECK(sg_t_unhex(tampered, sig, sizeof sig) == 64u);
    CHECK_EQ_INT(sg_ed25519_verify(sig, pub, "", 0), 0);

    /* Tamper 2: one bit in sig[63] (a high bit of S). */
    memcpy(tampered, RFC1_SIG, sizeof tampered);
    sg_t_flip_hex_bit(tampered, 63u * 8u + 3u);
    CHECK(sg_t_unhex(tampered, sig, sizeof sig) == 64u);
    CHECK_EQ_INT(sg_ed25519_verify(sig, pub, "", 0), 0);

    /* Tamper 3: one bit in the message. */
    {
        unsigned char msg[64];
        char msg_hex[8];
        memset(msg_hex, 0, sizeof msg_hex);
        memcpy(msg_hex, RFC2_MSG, 2u);
        sg_t_flip_hex_bit(msg_hex, 0);
        CHECK(sg_t_unhex(msg_hex, msg, sizeof msg) == 1u);
        CHECK(sg_t_unhex(RFC2_SIG, sig, sizeof sig) == 64u);
        CHECK(hex_to32(RFC2_PUB, pub) == 1);
        CHECK_EQ_INT(sg_ed25519_verify(sig, pub, msg, 1), 0);
    }

    /* Tamper 4: S forced >= L. S = L itself is a canonical encoding of the
     * zero scalar mod L, which a verifier that forgets the range check accepts
     * for R = [0]B; RFC 8032 requires rejection. */
    {
        unsigned char l[32];
        unsigned char forged[64];
        CHECK(sg_t_unhex(ED25519_L_LE, l, sizeof l) == 32u);
        CHECK(sg_t_unhex(RFC1_SIG, sig, sizeof sig) == 64u);
        memcpy(forged, sig, 32);
        memcpy(forged + 32, l, 32);
        CHECK(hex_to32(RFC1_PUB, pub) == 1);
        CHECK_EQ_INT(sg_ed25519_verify(forged, pub, "", 0), 0);
        /* And S = L + 1 (guaranteed >= L, and different from L). */
        forged[32] = (unsigned char)(l[0] + 1u);
        memcpy(forged + 33, l + 1, 31);
        CHECK_EQ_INT(sg_ed25519_verify(forged, pub, "", 0), 0);
        /* S = all 0xff is far above L. */
        memset(forged + 32, 0xff, 32);
        CHECK_EQ_INT(sg_ed25519_verify(forged, pub, "", 0), 0);
    }

    /* Tamper 5: R replaced with a non-canonical encoding (top bit set makes
     * the y coordinate >= p). */
    {
        unsigned char forged[64];
        CHECK(sg_t_unhex(RFC1_SIG, sig, sizeof sig) == 64u);
        memcpy(forged, sig, 64);
        forged[31] = (unsigned char)(forged[31] | 0x80u);
        CHECK(hex_to32(RFC1_PUB, pub) == 1);
        CHECK_EQ_INT(sg_ed25519_verify(forged, pub, "", 0), 0);
    }

    /* Tamper 6: all-zero signature. */
    {
        memset(sig, 0, sizeof sig);
        CHECK(hex_to32(RFC1_PUB, pub) == 1);
        CHECK_EQ_INT(sg_ed25519_verify(sig, pub, "", 0), 0);
    }

    /* Tamper 7: all-zero public key. */
    {
        memset(pub, 0, sizeof pub);
        CHECK(sg_t_unhex(RFC1_SIG, sig, sizeof sig) == 64u);
        CHECK_EQ_INT(sg_ed25519_verify(sig, pub, "", 0), 0);
    }

    /* Tamper 8: each of the eight small-order compressed points, with a
     * all-zero signature and the empty message. */
    {
        size_t i;
        for (i = 0; i < 8u; i++) {
            char detail[128];
            CHECK(sg_t_unhex(SMALL_ORDER[i], pub, sizeof pub) == 32u);
            memset(sig, 0, sizeof sig);
            if (sg_ed25519_verify(sig, pub, "", 0) != 0) {
                snprintf(detail, sizeof detail, "small-order key %u accepted",
                         (unsigned)i);
                SG_T_FAIL_("sg_ed25519_verify(small-order pub)", detail);
            } else {
                sg_t_pass++;
            }
        }
    }

    /* A valid signature under the wrong (but well-formed) key must fail. */
    {
        unsigned char pub3[32];
        CHECK(sg_t_unhex(RFC3_PUB, pub3, sizeof pub3) == 32u);
        CHECK(sg_t_unhex(RFC1_SIG, sig, sizeof sig) == 64u);
        CHECK_EQ_INT(sg_ed25519_verify(sig, pub3, "", 0), 0);
    }

    /* Message length must participate: same sig, one extra byte. */
    {
        unsigned char m[3];
        CHECK(sg_t_unhex(RFC3_MSG, m, sizeof m) == 2u);
        CHECK(sg_t_unhex(RFC3_SIG, sig, sizeof sig) == 64u);
        CHECK(hex_to32(RFC3_PUB, pub) == 1);
        CHECK_EQ_INT(sg_ed25519_verify(sig, pub, m, 2), 1);
        m[2] = 0x00u;
        CHECK_EQ_INT(sg_ed25519_verify(sig, pub, m, 3), 0);
    }
}

/* ------------------------------------------------------------------------- */
/* sg_seal_open() rejection ladder                                            */
/* ------------------------------------------------------------------------- */

/* Build the canonical sealed envelope byte-for-byte from the contract layout:
 *   [0..8)   "SGSEALv1"  [8..10) version=1  [10..12) header_len=152
 *   [12..16) flags=0     [16..20) blobs_len=96
 *   [20..24) payload_len [24..56) signer_pub
 *   [56..88) policy_hash [88..152) sig
 *   [152..)  3 * (u32 len=32 + 32B hash)      -> SG_SEAL_BLOBS_LEN bytes
 *   [..)     payload                          -> payload_len bytes
 * Any mismatch with the implementation's own header sizes is a contract bug,
 * so this function also asserts the packing via the public sizeof values. */
static size_t build_sealed(unsigned char *out, size_t cap)
{
    unsigned char signer[32];
    unsigned char policy_hash[32];
    unsigned char sig[64];
    unsigned char blobs[3][32];
    unsigned char payload[SG_T_P7_PAYLOAD_LEN];
    size_t total = SG_T_BODY_OFF + SG_T_P7_PAYLOAD_LEN;
    size_t blob_off = offsetof(sg_seal_hdr_t, blobs);
    size_t i;

    if (total > cap) return 0;
    if (sg_t_unhex(SG_T_SIGNER_HEX, signer, sizeof signer) != 32u) return 0;
    if (sg_t_unhex(SG_T_POLICY_HASH_HEX, policy_hash, sizeof policy_hash) != 32u)
        return 0;
    if (sg_t_unhex(SG_T_SIG_HEX, sig, sizeof sig) != 64u) return 0;
    if (sg_t_unhex(SG_T_BLOB0_HEX, blobs[0], 32u) != 32u) return 0;
    if (sg_t_unhex(SG_T_BLOB1_HEX, blobs[1], 32u) != 32u) return 0;
    if (sg_t_unhex(SG_T_BLOB2_HEX, blobs[2], 32u) != 32u) return 0;
    if (sg_t_unhex(SG_T_PAYLOAD_HEX, payload, sizeof payload) !=
        (size_t)SG_T_P7_PAYLOAD_LEN)
        return 0;

    memset(out, 0, total);
    memcpy(out, SG_SEAL_MAGIC, SG_SEAL_MAGIC_LEN);
    put_u16le(out + offsetof(sg_seal_hdr_t, version), SG_SEAL_VERSION);
    put_u16le(out + offsetof(sg_seal_hdr_t, header_len), SG_SEAL_PREFIX_LEN);
    put_u32le(out + offsetof(sg_seal_hdr_t, flags), 0);
    put_u32le(out + offsetof(sg_seal_hdr_t, blobs_len), SG_SEAL_BLOBS_LEN);
    put_u32le(out + offsetof(sg_seal_hdr_t, payload_len),
              (unsigned long)SG_T_P7_PAYLOAD_LEN);
    memcpy(out + offsetof(sg_seal_hdr_t, signer_pub), signer, 32);
    memcpy(out + offsetof(sg_seal_hdr_t, policy_hash), policy_hash, 32);
    memcpy(out + offsetof(sg_seal_hdr_t, sig), sig, 64);
    for (i = 0; i < SG_T_BLOB_COUNT; i++) {
        unsigned char *p = out + blob_off + i * sizeof(sg_seal_blob_t);
        put_u32le(p + offsetof(sg_seal_blob_t, len), SG_T_BLOB_LEN);
        memcpy(p + offsetof(sg_seal_blob_t, hash), blobs[i], SG_T_BLOB_LEN);
    }
    memcpy(out + SG_T_BODY_OFF, payload, SG_T_P7_PAYLOAD_LEN);
    return total;
}

/* Envelope geometry.
 *
 * CONTRACTS §3 and the frozen header describe the same region twice: as scalar
 * constants (header_len, blobs_len, payload offset) and as packed structs. The
 * two must agree on every offset and on the header total; if they ever drift,
 * each disagreement is reported as its own FAIL instead of the whole build
 * dying inside sg_sign.h's _Static_assert. */
static void test_seal_geometry(void)
{
    CHECK_EQ_INT(SG_SEAL_MAGIC_LEN, 8u);
    CHECK_EQ_INT(SG_SEAL_VERSION, 1u);
    CHECK_EQ_INT(SG_SEAL_PREFIX_LEN, 152u);
    CHECK_EQ_INT(SG_SEAL_BLOB_COUNT, 3u);
    CHECK_EQ_INT(SG_SEAL_BLOB_BYTES, 36u);
    CHECK_EQ_INT(SG_SEAL_BLOBS_LEN, 108u);
    CHECK_EQ_INT(SG_SEAL_PAYLOAD_OFF, 260u);

    /* CONTRACTS §3 wire offsets inside the sealed header. */
    CHECK_EQ_INT(offsetof(sg_seal_hdr_t, version), 8u);
    CHECK_EQ_INT(offsetof(sg_seal_hdr_t, header_len), 10u);
    CHECK_EQ_INT(offsetof(sg_seal_hdr_t, flags), 12u);
    CHECK_EQ_INT(offsetof(sg_seal_hdr_t, blobs_len), 16u);
    CHECK_EQ_INT(offsetof(sg_seal_hdr_t, payload_len), 20u);
    CHECK_EQ_INT(offsetof(sg_seal_hdr_t, signer_pub), 24u);
    CHECK_EQ_INT(offsetof(sg_seal_hdr_t, policy_hash), 56u);
    CHECK_EQ_INT(offsetof(sg_seal_hdr_t, sig), 88u);
    CHECK_EQ_INT(offsetof(sg_seal_hdr_t, blobs), 152u);
    CHECK_EQ_INT(sizeof(((sg_seal_blob_t *)0)->hash), 32u);
    CHECK_EQ_INT(offsetof(sg_seal_blob_t, len), 0u);
    CHECK_EQ_INT(offsetof(sg_seal_blob_t, hash), 4u);
    CHECK_EQ_INT(sizeof(sg_seal_blob_t), SG_SEAL_BLOB_BYTES);
    CHECK_EQ_INT(SG_SEAL_BLOBS_LEN,
                 SG_SEAL_BLOB_COUNT * (uint32_t)sizeof(sg_seal_blob_t));
    CHECK_EQ_INT(sizeof(sg_seal_hdr_t), SG_SEAL_PAYLOAD_OFF);

    /* The policy blob's own trailer must be the documented 46 bytes. */
    CHECK_EQ_INT(SG_SIGBLOCK_TAG_BYTES, 8u);
    CHECK_EQ_INT(SG_SIGBLOCK_BYTES,
                 SG_SIGBLOCK_TAG_BYTES + 2u + 32u + 4u);
    CHECK_EQ_INT(SG_SIGBLOCK_BYTES, 46u);
    CHECK_EQ_INT(SG_HEADER_BYTES, 20u);
    CHECK_EQ_INT(SG_ALIGN8(20u + 2u * 2u), 24u);
    CHECK_EQ_INT(SG_SIGBLOCK_TAG, 0x183c516ea226991bull);
}

static void test_sign_digest_vector(void)
{
    sg_seal_hdr_t hdr;
    unsigned char signer[32];
    unsigned char policy_hash[32];
    unsigned char blobs[3][32];
    unsigned char digest[32];
    char hex[65];

    memset(&hdr, 0, sizeof hdr);
    put_u32le((unsigned char *)&hdr.payload_len, (unsigned long)SG_T_P7_PAYLOAD_LEN);
    CHECK(sg_t_unhex(SG_T_SIGNER_HEX, signer, sizeof signer) == 32u);
    CHECK(sg_t_unhex(SG_T_POLICY_HASH_HEX, policy_hash, sizeof policy_hash) == 32u);
    CHECK(sg_t_unhex(SG_T_BLOB0_HEX, blobs[0], 32u) == 32u);
    CHECK(sg_t_unhex(SG_T_BLOB1_HEX, blobs[1], 32u) == 32u);
    CHECK(sg_t_unhex(SG_T_BLOB2_HEX, blobs[2], 32u) == 32u);

    sg_policy_signing_digest(&hdr, signer, policy_hash,
                             (const uint8_t (*)[32])blobs, digest);
    digest_to_hex(digest, 32, hex);
    CHECK_STR(hex, SG_T_SIGN_DIGEST_HEX);
}

static void test_seal_open_ladder(void)
{
    static unsigned char sealed[1024];
    static unsigned char pinned[32];
    const unsigned char *payload = NULL;
    size_t payload_len = 0;
    size_t len;
    sg_seal_hdr_t hdr;

    len = build_sealed(sealed, sizeof sealed);
    CHECK_MSG(len == SG_T_BODY_OFF + SG_T_P7_PAYLOAD_LEN,
              "canonical envelope must match the documented layout");
    if (len == 0) return;
    CHECK(sg_t_unhex(SG_T_SIGNER_HEX, pinned, sizeof pinned) == 32u);

    /* happy path first, so the ladder cases are diffed against a known good */
    memset(&hdr, 0xa5, sizeof hdr);
    CHECK_EQ_INT(sg_seal_open(pinned, sealed, len, &payload, &payload_len, &hdr),
                 SG_SEAL_OK);
    CHECK(payload != NULL);
    CHECK_EQ_INT(payload_len, SG_T_P7_PAYLOAD_LEN);
    if (payload != NULL) {
        CHECK(memcmp(payload, sealed + SG_T_BODY_OFF,
                     payload_len) == 0);
        /* §2: the CRC is stored last and covers blob[0 .. len-4). */
        CHECK_EQ_INT(sg_crc32(payload, payload_len - 4u), SG_T_P7_CRC32);
        {
            unsigned char ph[32];
            char ph_hex[65];
            sg_sha256(payload, payload_len, ph);
            digest_to_hex(ph, 32, ph_hex);
            CHECK_STR(ph_hex, SG_T_POLICY_HASH_HEX);
        }
    }
    CHECK_EQ_INT(hdr.version, SG_SEAL_VERSION);
    CHECK_EQ_INT(hdr.header_len, SG_SEAL_PREFIX_LEN);
    CHECK_EQ_INT(hdr.payload_len, SG_T_P7_PAYLOAD_LEN);

    /* 1. SHORT — anything below a full header. */
    CHECK_EQ_INT(sg_seal_open(pinned, sealed, SG_SEAL_PAYLOAD_OFF - 1u, &payload,
                              &payload_len, NULL),
                 SG_SEAL_ERR_SHORT);
    CHECK_EQ_INT(sg_seal_open(pinned, sealed, 0, &payload, &payload_len, NULL),
                 SG_SEAL_ERR_SHORT);

    /* 2. MAGIC */
    sealed[0] = 'X';
    CHECK_EQ_INT(sg_seal_open(pinned, sealed, len, &payload, &payload_len, NULL),
                 SG_SEAL_ERR_MAGIC);
    {
        /* A magic that differs only in the trailing version digit. */
        memcpy(sealed, SG_SEAL_MAGIC, SG_SEAL_MAGIC_LEN);
        sealed[7] = '2';
        CHECK_EQ_INT(sg_seal_open(pinned, sealed, len, &payload, &payload_len,
                                  NULL),
                     SG_SEAL_ERR_MAGIC);
        memcpy(sealed, SG_SEAL_MAGIC, SG_SEAL_MAGIC_LEN);
        CHECK_EQ_INT(sealed[7], (unsigned char)'1');
    }

    /* 3. VERSION */
    sealed[8] = 2;
    sealed[9] = 0;
    CHECK_EQ_INT(sg_seal_open(pinned, sealed, len, &payload, &payload_len, NULL),
                 SG_SEAL_ERR_VERSION);
    sealed[8] = 1;
    sealed[9] = 0;

    /* 4. LAYOUT — header_len, flags and blobs_len each independently. */
    put_u16le(sealed + 10, 160);
    CHECK_EQ_INT(sg_seal_open(pinned, sealed, len, &payload, &payload_len, NULL),
                 SG_SEAL_ERR_LAYOUT);
    put_u16le(sealed + 10, SG_SEAL_PREFIX_LEN);
    put_u32le(sealed + 12, 1);
    CHECK_EQ_INT(sg_seal_open(pinned, sealed, len, &payload, &payload_len, NULL),
                 SG_SEAL_ERR_LAYOUT);
    put_u32le(sealed + 12, 0);
    put_u32le(sealed + 16, 64);
    CHECK_EQ_INT(sg_seal_open(pinned, sealed, len, &payload, &payload_len, NULL),
                 SG_SEAL_ERR_LAYOUT);
    put_u32le(sealed + 16, SG_SEAL_BLOBS_LEN);

    /* 5. PAYLOAD_LEN — 0 and > SG_MAX_POLICY_BYTES. */
    put_u32le(sealed + 20, 0);
    CHECK_EQ_INT(sg_seal_open(pinned, sealed, len, &payload, &payload_len, NULL),
                 SG_SEAL_ERR_PAYLOAD_LEN);
    put_u32le(sealed + 20, (unsigned long)SG_MAX_POLICY_BYTES + 1ul);
    CHECK_EQ_INT(sg_seal_open(pinned, sealed, len, &payload, &payload_len, NULL),
                 SG_SEAL_ERR_PAYLOAD_LEN);

    /* 6. BODY — payload_len says more bytes than the file carries. */
    put_u32le(sealed + 20, (unsigned long)SG_T_P7_PAYLOAD_LEN + 8ul);
    CHECK_EQ_INT(sg_seal_open(pinned, sealed, len, &payload, &payload_len, NULL),
                 SG_SEAL_ERR_BODY);
    /* Header + partial payload is still BODY, not SHORT. */
    CHECK_EQ_INT(sg_seal_open(pinned, sealed, SG_SEAL_PAYLOAD_OFF + 4u, &payload,
                              &payload_len, NULL),
                 SG_SEAL_ERR_BODY);
    put_u32le(sealed + 20, (unsigned long)SG_T_P7_PAYLOAD_LEN);

    /* 7. POLICY_HASH — flip a byte of the stored hash (this is exactly what a
     * corrupted signed body looks like to the gateway). */
    {
        unsigned char saved = sealed[56];
        sealed[56] = (unsigned char)(saved ^ 0x01u);
        CHECK_EQ_INT(sg_seal_open(pinned, sealed, len, &payload, &payload_len,
                                  NULL),
                     SG_SEAL_ERR_POLICY_HASH);
        sealed[56] = saved;
    }
    /* Corrupting the body instead also fails at POLICY_HASH, because the
     * signed hash is checked before any signature work. */
    {
        unsigned char saved = sealed[SG_T_BODY_OFF + 3u];
        sealed[SG_T_BODY_OFF + 3u] =
            (unsigned char)(saved ^ 0x40u);
        CHECK_EQ_INT(sg_seal_open(pinned, sealed, len, &payload, &payload_len,
                                  NULL),
                     SG_SEAL_ERR_POLICY_HASH);
        sealed[SG_T_BODY_OFF + 3u] = saved;
    }

    /* 8. SIGNER — signer_pub differs from the pinned key. A wrong pinned key
     * must also be reported as SIGNER (the gateway rejects before touching the
     * signature, per the contract's documented rejection order). */
    {
        unsigned char saved = sealed[24];
        sealed[24] = (unsigned char)(saved ^ 0x80u);
        CHECK_EQ_INT(sg_seal_open(pinned, sealed, len, &payload, &payload_len,
                                  NULL),
                     SG_SEAL_ERR_SIGNER);
        sealed[24] = saved;
    }
    {
        unsigned char wrong_pin[32];
        CHECK(sg_t_unhex(RFC3_PUB, wrong_pin, sizeof wrong_pin) == 32u);
        CHECK_EQ_INT(sg_seal_open(wrong_pin, sealed, len, &payload, &payload_len,
                                  NULL),
                     SG_SEAL_ERR_SIGNER);
    }

    /* 9. SIGNATURE — a bit flip in sig[] with everything else intact must be
     * rejected as a signature failure, not a hash/signer failure. */
    {
        sealed[88] = (unsigned char)(sealed[88] ^ 0x01u);
        CHECK_EQ_INT(sg_seal_open(pinned, sealed, len, &payload, &payload_len,
                                  NULL),
                     SG_SEAL_ERR_SIGNATURE);
        sealed[88] = (unsigned char)(sealed[88] ^ 0x01u);
    }
    /* S >= L in the envelope's signature. */
    {
        unsigned char l[32];
        unsigned char saved[32];
        CHECK(sg_t_unhex(ED25519_L_LE, l, sizeof l) == 32u);
        memcpy(saved, sealed + 88 + 32, 32);
        memcpy(sealed + 88 + 32, l, 32);
        CHECK_EQ_INT(sg_seal_open(pinned, sealed, len, &payload, &payload_len,
                                  NULL),
                     SG_SEAL_ERR_SIGNATURE);
        memcpy(sealed + 88 + 32, saved, 32);
    }

    /* 10. ATTEST — an attestation blob length other than 32.
     * The blob region starts at the end of the 152-byte signed prefix, not at
     * the payload offset: the payload begins after the blobs. */
    {
        static const size_t BLOBS = (size_t)SG_SEAL_PREFIX_LEN;
        unsigned char *blob0 = sealed + BLOBS;
        unsigned char *blob2 = sealed + BLOBS + 2u * sizeof(sg_seal_blob_t);
        put_u32le(blob0, 31);
        CHECK_EQ_INT(sg_seal_open(pinned, sealed, len, &payload, &payload_len,
                                  NULL),
                     SG_SEAL_ERR_ATTEST);
        put_u32le(blob0, 32);
        put_u32le(blob2, 33);
        CHECK_EQ_INT(sg_seal_open(pinned, sealed, len, &payload, &payload_len,
                                  NULL),
                     SG_SEAL_ERR_ATTEST);
        put_u32le(blob2, 32);
        /* ...and back to a valid envelope. */
        CHECK_EQ_INT(sg_seal_open(pinned, sealed, len, &payload, &payload_len,
                                  NULL),
                     SG_SEAL_OK);
    }

    /* After all that mutation the envelope must still open — proves every
     * rejection above was caused by the mutation and not by our rebuild. */
    CHECK_EQ_INT(sg_seal_open(pinned, sealed, len, &payload, &payload_len, NULL),
                 SG_SEAL_OK);

    /* Outputs must not be written on rejection. */
    {
        void *sentinel = (void *)(uintptr_t)0x1u;
        const unsigned char *p2 = (const unsigned char *)sentinel;
        size_t l2 = 1234u;
        sealed[0] = 'X';
        CHECK_EQ_INT(sg_seal_open(pinned, sealed, len, &p2, &l2, NULL),
                     SG_SEAL_ERR_MAGIC);
        CHECK(p2 == (const unsigned char *)sentinel);
        CHECK_EQ_INT(l2, 1234u);
        memcpy(sealed, SG_SEAL_MAGIC, SG_SEAL_MAGIC_LEN);
    }

    CHECK_STR(sg_seal_status_name(SG_SEAL_OK), "ok");
    CHECK(sg_seal_status_name(SG_SEAL_ERR_SHORT) != NULL);
    CHECK(sg_seal_status_name(999) != NULL);
}

/* ------------------------------------------------------------------------- */
/* fixtures/golden_crypto.json cross-check                                    */
/* ------------------------------------------------------------------------- */

/* Reads the message described by an entry: either inline "msg_hex" or the
 * compact {"msg_repeat":"61","msg_len":N} descriptor the fixture uses for the
 * 1 MB case. Returns the number of bytes written, or (size_t)-1. */
static size_t fixture_message(const char *begin, const char *end,
                              unsigned char *out, size_t cap)
{
    char hex[2048];
    long repeat_len = 0;
    long i;

    if (sg_t_json_str_of(begin, end, "msg_hex", hex, sizeof hex)) {
        return sg_t_unhex(hex, out, cap);
    }
    if (sg_t_json_str_of(begin, end, "msg_repeat", hex, sizeof hex) &&
        sg_t_json_int_of(begin, end, "msg_len", &repeat_len) &&
        repeat_len >= 0 && (size_t)repeat_len <= cap && strlen(hex) == 2u) {
        unsigned char byte = 0;
        if (sg_t_unhex(hex, &byte, 1u) != 1u) return (size_t)-1;
        for (i = 0; i < repeat_len; i++) out[i] = byte;
        return (size_t)repeat_len;
    }
    return (size_t)-1;
}

/* Verify every SHA-256 / SHA-512 / CRC-32 vector in the frozen truth table.
 * Returns the number of entries checked (0 when the fixture is absent). */
static int fixture_check_digests(const char *doc)
{
    static unsigned char msg[1000000];
    char want[140];
    char got[140];
    unsigned char digest[64];
    int entries = 0;
    const char *arr_begin;
    const char *arr_end;
    size_t len;
    int kind;

    for (kind = 0; kind < 3; kind++) {
        static const char *const KEYS[3] = {"sha256", "sha512", "crc32"};
        const char *it = NULL;
        const char *eb;
        const char *ee;
        char name[96];

        if (!sg_t_json_root(doc, KEYS[kind], &arr_begin, &arr_end)) continue;
        while (sg_t_json_next_element(arr_begin, &it, &eb, &ee)) {
            len = fixture_message(eb, ee, msg, sizeof msg);
            if (len == (size_t)-1) {
                SG_T_FAIL_("fixture message", KEYS[kind]);
                continue;
            }
            if (!sg_t_json_str_of(eb, ee, "name", name, sizeof name))
                snprintf(name, sizeof name, "?");
            if (kind == 0) {
                sg_sha256(msg, len, digest);
                sg_t_tohex(digest, 32, got);
                (void)sg_t_json_str_of(eb, ee, "digest", want, sizeof want);
            } else if (kind == 1) {
                sg_sha512(msg, len, digest);
                sg_t_tohex(digest, 64, got);
                (void)sg_t_json_str_of(eb, ee, "digest", want, sizeof want);
            } else {
                uint32_t crc = sg_crc32(msg, len);
                /* The fixture stores CRC-32 big-endian text ("cbf43926"). */
                snprintf(want, sizeof want, "%02x%02x%02x%02x",
                         (unsigned)((crc >> 24) & 0xffu),
                         (unsigned)((crc >> 16) & 0xffu),
                         (unsigned)((crc >> 8) & 0xffu),
                         (unsigned)(crc & 0xffu));
                (void)sg_t_json_str_of(eb, ee, "crc", got, sizeof got);
                if (strcmp(want, got) != 0) {
                    char detail[220];
                    snprintf(detail, sizeof detail,
                             "%s/%s: computed %s fixture %s", KEYS[kind], name,
                             want, got);
                    SG_T_FAIL_("fixture digest matches implementation", detail);
                } else {
                    sg_t_pass++;
                }
                entries++;
                continue;
            }
            if (strcmp(got, want) != 0) {
                char detail[220];
                snprintf(detail, sizeof detail, "%s/%s: computed %.128s fixture %.128s",
                         KEYS[kind], name, got, want);
                SG_T_FAIL_("fixture digest matches implementation", detail);
            } else {
                sg_t_pass++;
            }
            entries++;
        }
    }
    return entries;
}

/* ------------------------------------------------------------------------- */
/* main                                                                       */
/* ------------------------------------------------------------------------- */

int main(int argc, char **argv)
{
    const char *fixture_dir = (argc > 1) ? argv[1] : "fixtures";
    char path[512];
    char *doc = NULL;

    printf("== test_crypto ==\n");

    test_crc32();
    test_sha256_vectors();
    test_sha256_boundary_ladder();
    test_sha256_million_a();
    test_sha512_vectors();
    test_hex();
    test_ct_eq32();
    test_ed25519_rfc8032();
    test_sign_digest_vector();
    test_seal_geometry();
    test_seal_open_ladder();

    /* Fixture cross-check: asserts against the frozen truth table rather than
     * against values we typed by hand. Skipped cleanly when absent. */
    snprintf(path, sizeof path, "%s/golden_crypto.json", fixture_dir);
    doc = sg_t_read_file(path, NULL);
    CHECK_MSG(doc != NULL, "fixtures/golden_crypto.json readable");
    if (doc != NULL) {
        long schema = -1;
        int checked = fixture_check_digests(doc);
        char detail[96];
        snprintf(detail, sizeof detail, "checked %d digest vectors", checked);
        CHECK_MSG(checked >= 19, detail);
        CHECK_MSG(sg_t_json_int_of(doc, doc + strlen(doc), "schema", &schema),
                  "fixture has a schema number");
        CHECK_EQ_INT(schema, 1);
        /* Ed25519 family: all 46 entries, valid == 1 and tampered == 0. */
        {
            const char *ab;
            const char *ae;
            if (sg_t_json_root(doc, "ed25519", &ab, &ae)) {
                const char *it = NULL;
                const char *eb;
                const char *ee;
                int n = 0;
                int bad = 0;
                while (sg_t_json_next_element(ab, &it, &eb, &ee)) {
                    char pub_hex[80];
                    char sig_hex[160];
                    char msg_hex[512];
                    char name[96];
                    long want_valid = 0;
                    unsigned char pub[32];
                    unsigned char sig[64];
                    unsigned char msg[256];
                    size_t msg_len;
                    int got;
                    sg_t_json_member_t m;

                    if (!sg_t_json_str_of(eb, ee, "pub", pub_hex,
                                          sizeof pub_hex) ||
                        !sg_t_json_str_of(eb, ee, "sig", sig_hex,
                                          sizeof sig_hex) ||
                        !sg_t_json_str_of(eb, ee, "msg_hex", msg_hex,
                                          sizeof msg_hex) ||
                        !sg_t_json_str_of(eb, ee, "name", name, sizeof name) ||
                        !sg_t_json_find(eb, ee, "valid", &m) ||
                        !sg_t_json_bool(&m, (int *)&want_valid)) {
                        SG_T_FAIL_("ed25519 fixture entry", "missing member");
                        continue;
                    }
                    if (sg_t_unhex(pub_hex, pub, sizeof pub) != 32u ||
                        sg_t_unhex(sig_hex, sig, sizeof sig) != 64u ||
                        (msg_len = sg_t_unhex(msg_hex, msg,
                                              sizeof msg)) == (size_t)-1) {
                        SG_T_FAIL_("ed25519 fixture entry", "decode failed");
                        continue;
                    }
                    got = sg_ed25519_verify(sig, pub, msg, msg_len);
                    n++;
                    if (got != (want_valid != 0 ? 1 : 0)) {
                        char detail2[220];
                        snprintf(detail2, sizeof detail2,
                                 "%s: fixture valid=%ld got=%d", name,
                                 want_valid, got);
                        SG_T_FAIL_("sg_ed25519_verify(fixture)", detail2);
                        bad++;
                    }
                }
                snprintf(detail, sizeof detail, "%d ed25519 entries, %d bad",
                         n, bad);
                CHECK_MSG(n == 46, detail);
                CHECK_MSG(bad == 0, detail);
            }
        }
        free(doc);
    }

    return sg_t_finish("crypto");
}
