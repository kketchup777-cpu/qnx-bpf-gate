/* test_conformance.c — cross-implementation conformance and gate lifecycle.
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Two halves, both black-box:
 *
 *  1. Truth-table conformance. fixtures/golden_crypto.json is the frozen
 *     cross-implementation table (generated independently from the spec), so
 *     every SHA-256/SHA-512/CRC-32/Ed25519/signing-digest/policy-hash32 entry
 *     in it must match the C primitives exactly.  Where the two disagree the
 *     contract is ambiguous or one side is wrong, and both are reported.
 *
 *  2. Gate lifecycle invariants from docs/CONTRACTS.md §6 and sg_gate.h:
 *     init blocks everything, a rejected load latches, the latch is idempotent,
 *     recovery needs the token, counters are monotonic and mutually exclusive,
 *     and two identical runs produce byte-identical telemetry.
 */
#include "sg_gate.h"
#include "sg_vm.h"
#include "sg_sign.h"
#include "sg_crypto.h"
#include "sg_test.h"

#include <stdio.h>
#include <string.h>

/* ------------------------------------------------------------------------- */
/* Contract fixtures (same independent generator as test_crypto.c)            */
/* ------------------------------------------------------------------------- */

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
#define SG_T_PAYLOAD_LEN 118u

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

/* Build the canonical sealed envelope for the 6-instruction torque guard. */
static size_t build_sealed(unsigned char *out, size_t cap)
{
    unsigned char signer[32];
    unsigned char policy_hash[32];
    unsigned char sig[64];
    unsigned char blobs[3][32];
    unsigned char payload[SG_T_PAYLOAD_LEN];
    size_t total = (size_t)SG_SEAL_PAYLOAD_OFF + SG_T_PAYLOAD_LEN;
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
        (size_t)SG_T_PAYLOAD_LEN)
        return 0;

    memset(out, 0, total);
    memcpy(out, SG_SEAL_MAGIC, SG_SEAL_MAGIC_LEN);
    put_u16le(out + offsetof(sg_seal_hdr_t, version), SG_SEAL_VERSION);
    put_u16le(out + offsetof(sg_seal_hdr_t, header_len), SG_SEAL_PREFIX_LEN);
    put_u32le(out + offsetof(sg_seal_hdr_t, flags), 0);
    put_u32le(out + offsetof(sg_seal_hdr_t, blobs_len), SG_SEAL_BLOBS_LEN);
    put_u32le(out + offsetof(sg_seal_hdr_t, payload_len),
              (unsigned long)SG_T_PAYLOAD_LEN);
    memcpy(out + offsetof(sg_seal_hdr_t, signer_pub), signer, 32);
    memcpy(out + offsetof(sg_seal_hdr_t, policy_hash), policy_hash, 32);
    memcpy(out + offsetof(sg_seal_hdr_t, sig), sig, 64);
    for (i = 0; i < SG_SEAL_BLOB_COUNT; i++) {
        unsigned char *p = out + offsetof(sg_seal_hdr_t, blobs) +
                           i * sizeof(sg_seal_blob_t);
        put_u32le(p + offsetof(sg_seal_blob_t, len), 32u);
        memcpy(p + offsetof(sg_seal_blob_t, hash), blobs[i], 32);
    }
    memcpy(out + SG_SEAL_PAYLOAD_OFF, payload, SG_T_PAYLOAD_LEN);
    return total;
}

/* ------------------------------------------------------------------------- */
/* Deterministic frame generator (no RNG, no clock)                          */
/* ------------------------------------------------------------------------- */

/* A pure function of (i): the same index always yields the same frame. */
static void generate_frame(unsigned i, sg_can_frame_t *f)
{
    static const uint32_t IDS[6] = {
        SG_CAN_ID_STEERING, SG_CAN_ID_THROTTLE, SG_CAN_ID_TELEMETRY,
        SG_CAN_ID_SPOOF, 0u, 0x1fffffffu
    };
    unsigned k;
    memset(f, 0, sizeof *f);
    f->can_id = IDS[i % 6u];
    f->dlc = (uint8_t)(i % (SG_CAN_MAX_DLC + 1u));
    f->flags = 0u;
    f->seq = (uint16_t)(i & 0xffffu);
    for (k = 0; k < SG_CAN_MAX_DLC; k++) {
        f->data[k] = (uint8_t)((i * 37u + k * 11u) & 0xffu);
    }
}

/* ------------------------------------------------------------------------- */
/* Part 1: truth-table conformance                                           */
/* ------------------------------------------------------------------------- */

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

static void conformance_digests(const char *doc)
{
    static unsigned char msg[1000000];
    char want[160];
    char got[160];
    char name[96];
    unsigned char digest[64];
    const char *arr_begin;
    const char *arr_end;
    int kind;

    for (kind = 0; kind < 3; kind++) {
        static const char *const KEYS[3] = {"sha256", "sha512", "crc32"};
        const char *it = NULL;
        const char *eb;
        const char *ee;
        int n = 0;
        int bad = 0;

        if (!sg_t_json_root(doc, KEYS[kind], &arr_begin, &arr_end)) {
            char detail[96];
            snprintf(detail, sizeof detail, "missing fixture array \"%s\"",
                     KEYS[kind]);
            SG_T_FAIL_("sg_t_json_root", detail);
            continue;
        }
        while (sg_t_json_next_element(arr_begin, &it, &eb, &ee)) {
            size_t len = fixture_message(eb, ee, msg, sizeof msg);
            n++;
            if (len == (size_t)-1) {
                SG_T_FAIL_("fixture message", KEYS[kind]);
                continue;
            }
            if (!sg_t_json_str_of(eb, ee, "name", name, sizeof name))
                snprintf(name, sizeof name, "?");
            if (kind == 0) {
                sg_sha256(msg, len, digest);
                sg_t_tohex(digest, 32, got);
                if (!sg_t_json_str_of(eb, ee, "digest", want, sizeof want)) {
                    SG_T_FAIL_("fixture digest member", name);
                    continue;
                }
            } else if (kind == 1) {
                sg_sha512(msg, len, digest);
                sg_t_tohex(digest, 64, got);
                if (!sg_t_json_str_of(eb, ee, "digest", want, sizeof want)) {
                    SG_T_FAIL_("fixture digest member", name);
                    continue;
                }
            } else {
                /* The fixture records CRC-32 as big-endian text. */
                uint32_t crc = sg_crc32(msg, len);
                snprintf(got, sizeof got, "%02x%02x%02x%02x",
                         (unsigned)((crc >> 24) & 0xffu),
                         (unsigned)((crc >> 16) & 0xffu),
                         (unsigned)((crc >> 8) & 0xffu),
                         (unsigned)(crc & 0xffu));
                if (!sg_t_json_str_of(eb, ee, "crc", want, sizeof want)) {
                    SG_T_FAIL_("fixture crc member", name);
                    continue;
                }
            }
            if (strcmp(got, want) != 0) {
                char detail[320];
                snprintf(detail, sizeof detail,
                         "%s/%s: computed %.130s fixture %.130s", KEYS[kind],
                         name, got, want);
                SG_T_FAIL_("fixture vector matches implementation", detail);
                bad++;
            }
        }
        {
            char detail[128];
            snprintf(detail, sizeof detail, "%s: %d entries, %d mismatched",
                     KEYS[kind], n, bad);
            CHECK_MSG(n > 0, detail);
            CHECK_MSG(bad == 0, detail);
        }
    }
}

static void conformance_ed25519(const char *doc)
{
    const char *ab;
    const char *ae;
    const char *it = NULL;
    const char *eb;
    const char *ee;
    int n = 0;
    int bad = 0;
    int valid_count = 0;
    int invalid_count = 0;

    if (!sg_t_json_root(doc, "ed25519", &ab, &ae)) {
        SG_T_FAIL_("ed25519 array", "missing");
        return;
    }
    while (sg_t_json_next_element(ab, &it, &eb, &ee)) {
        char pub_hex[80];
        char sig_hex[160];
        char msg_hex[512];
        char name[96];
        unsigned char pub[32];
        unsigned char sig[64];
        unsigned char msg[256];
        size_t msg_len;
        int want = 0;
        int got;
        sg_t_json_member_t m;

        if (!sg_t_json_str_of(eb, ee, "pub", pub_hex, sizeof pub_hex) ||
            !sg_t_json_str_of(eb, ee, "sig", sig_hex, sizeof sig_hex) ||
            !sg_t_json_str_of(eb, ee, "msg_hex", msg_hex, sizeof msg_hex) ||
            !sg_t_json_str_of(eb, ee, "name", name, sizeof name) ||
            !sg_t_json_find(eb, ee, "valid", &m) ||
            !sg_t_json_bool(&m, &want)) {
            SG_T_FAIL_("ed25519 fixture entry", "missing member");
            continue;
        }
        if (sg_t_unhex(pub_hex, pub, sizeof pub) != 32u ||
            sg_t_unhex(sig_hex, sig, sizeof sig) != 64u ||
            (msg_len = sg_t_unhex(msg_hex, msg, sizeof msg)) == (size_t)-1) {
            SG_T_FAIL_("ed25519 fixture entry", name);
            continue;
        }
        n++;
        if (want) valid_count++; else invalid_count++;
        got = sg_ed25519_verify(sig, pub, msg, msg_len);
        if (got != want) {
            char detail[260];
            snprintf(detail, sizeof detail, "%s: fixture valid=%d got=%d", name,
                     want, got);
            SG_T_FAIL_("sg_ed25519_verify(fixture)", detail);
            bad++;
        }
    }
    {
        char detail[160];
        snprintf(detail, sizeof detail,
                 "ed25519: %d entries (%d valid, %d rejected), %d bad", n,
                 valid_count, invalid_count, bad);
        CHECK_MSG(n == 46, detail);
        CHECK_MSG(valid_count == 3, detail);
        CHECK_MSG(bad == 0, detail);
    }
}

static void conformance_signing_digest(const char *doc)
{
    const char *ab;
    const char *ae;
    const char *it = NULL;
    const char *eb;
    const char *ee;
    int n = 0;
    int bad = 0;

    if (!sg_t_json_root(doc, "signing_digest", &ab, &ae)) {
        SG_T_FAIL_("signing_digest array", "missing");
        return;
    }
    while (sg_t_json_next_element(ab, &it, &eb, &ee)) {
        char signer_hex[80];
        char ph_hex[80];
        char name[96];
        char want[80];
        char got[80];
        unsigned char signer[32];
        unsigned char policy_hash[32];
        unsigned char hashes[SG_SEAL_BLOB_COUNT][32];
        unsigned char digest[32];
        long payload_len = 0;
        const char *bit = NULL;
        const char *be;
        const char *bee;
        int bi = 0;
        size_t i;
        sg_seal_hdr_t hdr;

        if (!sg_t_json_str_of(eb, ee, "signer_pub", signer_hex,
                              sizeof signer_hex) ||
            !sg_t_json_str_of(eb, ee, "policy_hash", ph_hex, sizeof ph_hex) ||
            !sg_t_json_str_of(eb, ee, "name", name, sizeof name) ||
            !sg_t_json_int_of(eb, ee, "payload_len", &payload_len) ||
            !sg_t_json_str_of(eb, ee, "digest", want, sizeof want)) {
            SG_T_FAIL_("signing_digest entry", "missing member");
            continue;
        }
        if (sg_t_unhex(signer_hex, signer, 32u) != 32u ||
            sg_t_unhex(ph_hex, policy_hash, 32u) != 32u) {
            SG_T_FAIL_("signing_digest entry", name);
            continue;
        }
        {
            sg_t_json_member_t bm;
            const char *blobs = NULL;
            if (!sg_t_json_find(eb, ee, "blobs", &bm)) {
                SG_T_FAIL_("signing_digest blobs", name);
                continue;
            }
            blobs = bm.val;
            while (bi < (int)SG_SEAL_BLOB_COUNT &&
                   sg_t_json_next_element(blobs, &bit, &be, &bee)) {
                /* Each element is a bare hex string. */
                char text[80];
                size_t k = 0;
                const char *p = be;
                while (p < bee && *p != '"') p++;
                if (p < bee) p++;
                while (p < bee && *p != '"' && k + 1u < sizeof text) {
                    text[k++] = *p++;
                }
                text[k] = '\0';
                if (sg_t_unhex(text, hashes[bi], 32u) != 32u) {
                    SG_T_FAIL_("signing_digest blob hex", name);
                }
                bi++;
            }
        }
        if (bi != (int)SG_SEAL_BLOB_COUNT) {
            SG_T_FAIL_("signing_digest blobs", name);
            continue;
        }
        memset(&hdr, 0, sizeof hdr);
        put_u32le((unsigned char *)&hdr.payload_len, (unsigned long)payload_len);
        sg_policy_signing_digest(&hdr, signer, policy_hash,
                                 (const uint8_t (*)[32])hashes, digest);
        sg_t_tohex(digest, 32, got);
        n++;
        if (strcmp(got, want) != 0) {
            char detail[260];
            snprintf(detail, sizeof detail, "%s: computed %s fixture %s", name,
                     got, want);
            SG_T_FAIL_("sg_policy_signing_digest(fixture)", detail);
            bad++;
        }
        /* The digest must cover every element of the preimage: mutate each in
         * turn and require a different value. */
        {
            static const size_t PREIMAGE_LEN = 185u;
            unsigned char d2[32];
            (void)PREIMAGE_LEN;
            policy_hash[0] ^= 1u;
            sg_policy_signing_digest(&hdr, signer, policy_hash,
                                     (const uint8_t (*)[32])hashes, d2);
            policy_hash[0] ^= 1u;
            {
                char detail[200];
                snprintf(detail, sizeof detail,
                         "%s: policy_hash must be part of the preimage", name);
                CHECK_MSG(memcmp(d2, digest, 32) != 0, detail);
            }
            for (i = 0; i < SG_SEAL_BLOB_COUNT; i++) {
                unsigned char d3[32];
                char detail[200];
                hashes[i][0] ^= 0x80u;
                sg_policy_signing_digest(&hdr, signer, policy_hash,
                                         (const uint8_t (*)[32])hashes, d3);
                hashes[i][0] ^= 0x80u;
                snprintf(detail, sizeof detail,
                         "%s: blob %u must be part of the preimage (2^%u chars)",
                         name, (unsigned)i, 0u);
                CHECK_MSG(memcmp(d3, digest, 32) != 0, detail);
            }
            {
                unsigned char d4[32];
                unsigned long saved = (unsigned long)payload_len;
                put_u32le((unsigned char *)&hdr.payload_len, saved + 1ul);
                sg_policy_signing_digest(&hdr, signer, policy_hash,
                                         (const uint8_t (*)[32])hashes, d4);
                put_u32le((unsigned char *)&hdr.payload_len, saved);
                {
                    char detail[200];
                    snprintf(detail, sizeof detail,
                             "%s: payload_len must be part of the preimage",
                             name);
                    CHECK_MSG(memcmp(d4, digest, 32) != 0, detail);
                }
            }
            {
                unsigned char d5[32];
                unsigned char alt_signer[32];
                memcpy(alt_signer, signer, 32);
                alt_signer[31] ^= 0x40u;
                sg_policy_signing_digest(&hdr, alt_signer, policy_hash,
                                         (const uint8_t (*)[32])hashes, d5);
                {
                    char detail[200];
                    snprintf(detail, sizeof detail,
                             "%s: signer_pub must be part of the preimage",
                             name);
                    CHECK_MSG(memcmp(d5, digest, 32) != 0, detail);
                }
            }
        }
    }
    {
        char detail[128];
        snprintf(detail, sizeof detail, "signing_digest: %d entries, %d bad", n,
                 bad);
        CHECK_MSG(n == 3, detail);
        CHECK_MSG(bad == 0, detail);
    }
}

static void conformance_policy_hash32(const char *doc)
{
    const char *ab;
    const char *ae;
    const char *it = NULL;
    const char *eb;
    const char *ee;
    int n = 0;
    int bad = 0;

    if (!sg_t_json_root(doc, "policy_hash32", &ab, &ae)) {
        SG_T_FAIL_("policy_hash32 array", "missing");
        return;
    }
    while (sg_t_json_next_element(ab, &it, &eb, &ee)) {
        char insn_hex[256];
        char hash_hex[32];
        char sha_hex[96];
        char name[96];
        unsigned char insns[128];
        unsigned char sha[32];
        char got_sha[96];
        size_t insn_len;
        size_t insn_count;
        unsigned long want_hash = 0;
        uint32_t got_hash;

        if (!sg_t_json_str_of(eb, ee, "insn_hex", insn_hex, sizeof insn_hex) ||
            !sg_t_json_str_of(eb, ee, "hash32", hash_hex, sizeof hash_hex) ||
            !sg_t_json_str_of(eb, ee, "sha256", sha_hex, sizeof sha_hex) ||
            !sg_t_json_str_of(eb, ee, "name", name, sizeof name)) {
            SG_T_FAIL_("policy_hash32 entry", "missing member");
            continue;
        }
        insn_len = sg_t_unhex(insn_hex, insns, sizeof insns);
        if (insn_len == (size_t)-1 || (insn_len % 8u) != 0u) {
            SG_T_FAIL_("policy_hash32 insn_hex", name);
            continue;
        }
        insn_count = insn_len / 8u;
        want_hash = strtoul(hash_hex, NULL, 16);

        /* SHA-256 over the instruction block, first four bytes LE. */
        sg_sha256(insns, insn_len, sha);
        sg_t_tohex(sha, 32, got_sha);
        n++;
        if (strcmp(got_sha, sha_hex) != 0) {
            char detail[260];
            snprintf(detail, sizeof detail, "%s: sha256 %.64s vs %.64s", name,
                     got_sha, sha_hex);
            SG_T_FAIL_("sg_sha256(insn block) matches fixture", detail);
            bad++;
        }
        got_hash = sg_policy_hash32((const sg_bpf_insn_t *)(const void *)insns,
                                    (uint32_t)insn_count);
        if ((unsigned long)got_hash != want_hash) {
            char detail[200];
            snprintf(detail, sizeof detail, "%s: hash32 0x%08lx want 0x%08lx",
                     name, (unsigned long)got_hash, want_hash);
            SG_T_FAIL_("sg_policy_hash32 matches fixture", detail);
            bad++;
        }
    }
    {
        char detail[128];
        snprintf(detail, sizeof detail, "policy_hash32: %d entries, %d bad", n,
                 bad);
        CHECK_MSG(n == 3, detail);
        CHECK_MSG(bad == 0, detail);
    }
}

static void test_fixtures(const char *dir)
{
    char path[512];
    char *doc;

    snprintf(path, sizeof path, "%s/golden_crypto.json", dir);
    doc = sg_t_read_file(path, NULL);
    CHECK_MSG(doc != NULL, "fixtures/golden_crypto.json readable");
    if (doc == NULL) return;

    {
        long schema = 0;
        CHECK_MSG(sg_t_json_int_of(doc, doc + strlen(doc), "schema", &schema),
                  "fixture exposes a schema number");
        CHECK_EQ_INT(schema, 1);
    }
    conformance_digests(doc);
    conformance_ed25519(doc);
    conformance_signing_digest(doc);
    conformance_policy_hash32(doc);
    free(doc);
}

/* ------------------------------------------------------------------------- */
/* Part 2: gate lifecycle                                                    */
/* ------------------------------------------------------------------------- */

/* Every evaluated frame increments exactly one of accepted/blocked/faults. */
static void check_stats_zero(const sg_gate_t *g)
{
    CHECK_EQ_INT(g->stats.accepted, 0u);
    CHECK_EQ_INT(g->stats.blocked, 0u);
    CHECK_EQ_INT(g->stats.dropped, 0u);
    CHECK_EQ_INT(g->stats.faults, 0u);
    CHECK_EQ_INT(g->stats.tamper, 0u);
    CHECK_EQ_INT(g->stats.runs, 0u);
    CHECK_EQ_INT(g->stats.panics, 0u);
    CHECK_EQ_INT(g->stats.nonce, 0u);
}

static void test_gate_init_blocks_everything(void)
{
    sg_gate_t g;
    sg_can_frame_t f;
    sg_vm_result_t r;
    sg_stats_t st;
    sg_policy_info_t info;

    sg_gate_init(&g);
    CHECK_EQ_INT(g.latched, 0);
    CHECK_EQ_INT(g.program_valid, 0);
    check_stats_zero(&g);

    /* Three frames, three blocks, no accepts. */
    {
        unsigned i;
        for (i = 0; i < 3u; i++) {
            generate_frame(i, &f);
            f.dlc = 8u;
            memset(&r, 0xff, sizeof r);
            sg_gate_eval(&g, &f, &r);
            CHECK_EQ_INT(r.verdict, SG_VERDICT_BLOCK);
            CHECK_EQ_INT(r.rule, 0u);
            CHECK_EQ_INT(r.fault_code, SG_VM_FAULT_NONE);
        }
    }
    sg_gate_stats(&g, &st);
    CHECK_EQ_INT(st.blocked, 3u);
    CHECK_EQ_INT(st.accepted, 0u);
    CHECK_EQ_INT(st.dropped, 0u);
    CHECK_EQ_INT(st.faults, 0u);
    CHECK_EQ_INT(st.runs, 0u);

    sg_gate_policy_info(&g, &info);
    CHECK_EQ_INT(info.abi_version, SG_ABI_VERSION);
    CHECK_EQ_INT(info.insn_count, 0u);
    CHECK_EQ_INT(info.generation, 0u);
    CHECK_EQ_INT(info.latched, 0u);
}

static void test_gate_bind_signer(void)
{
    sg_gate_t g;
    unsigned char pub[32];
    unsigned char zero[32];

    sg_gate_init(&g);
    memset(zero, 0, sizeof zero);

    /* An all-zero key is not a key. */
    CHECK_EQ_INT(sg_gate_bind_signer(&g, zero), -1);
    CHECK_EQ_INT(g.signer_bound, 0);

    /* NULL is a bad argument. */
    CHECK_EQ_INT(sg_gate_bind_signer(&g, NULL), -1);
    CHECK_EQ_INT(sg_gate_bind_signer(NULL, zero), -1);

    /* A real key binds exactly once and is remembered byte for byte. */
    CHECK(sg_t_unhex(SG_T_SIGNER_HEX, pub, sizeof pub) == 32u);
    CHECK_EQ_INT(sg_gate_bind_signer(&g, pub), 0);
    CHECK_EQ_INT(g.signer_bound, 1);
    CHECK_BYTES(g.signer_pub, pub, 32u);

    /* Re-binding the same key is harmless and leaves the pin intact.
     * (sg_gate.h only specifies the failure mode for "bad arguments", so
     * swapping in a *different* key is deliberately not asserted here.) */
    CHECK_EQ_INT(sg_gate_bind_signer(&g, pub), 0);
    CHECK_EQ_INT(g.signer_bound, 1);
    CHECK_BYTES(g.signer_pub, pub, 32u);
    {
        unsigned char other[32];
        memset(other, 0x5a, sizeof other);
        (void)sg_gate_bind_signer(&g, other);
        /* Whatever the policy on re-binding, the gate must still hold a
         * usable 32-byte key. */
        {
            int nonzero = 0;
            size_t i;
            for (i = 0; i < 32u; i++) if (g.signer_pub[i] != 0u) nonzero = 1;
            CHECK(nonzero);
        }
    }
}

static void test_gate_latch(void)
{
    sg_gate_t g;
    sg_stats_t st;
    sg_can_frame_t f;
    sg_vm_result_t r;

    sg_gate_init(&g);
    CHECK_EQ_INT(g.latched, 0);

    sg_gate_latch(&g, SG_PANIC_TAMPER);
    CHECK_EQ_INT(g.latched, 1);
    CHECK_EQ_INT(g.panic_reason, SG_PANIC_TAMPER);
    sg_gate_stats(&g, &st);
    CHECK_EQ_INT(st.panics, 1u);

    /* Idempotent w.r.t. stats.panics: a second latch is a no-op. */
    sg_gate_latch(&g, SG_PANIC_TAMPER);
    sg_gate_stats(&g, &st);
    CHECK_EQ_INT(st.panics, 1u);
    sg_gate_latch(&g, SG_PANIC_OPERATOR);
    sg_gate_stats(&g, &st);
    CHECK_EQ_INT(st.panics, 1u);
    /* Still latched; which reason is recorded is not specified. */
    CHECK_EQ_INT(g.latched, 1);
    CHECK(g.panic_reason != SG_PANIC_NONE);

    /* While latched, every frame is blocked with rule 0 / no fault. */
    generate_frame(0, &f);
    f.dlc = 8u;
    memset(&r, 0xff, sizeof r);
    sg_gate_eval(&g, &f, &r);
    CHECK_EQ_INT(r.verdict, SG_VERDICT_BLOCK);
    CHECK_EQ_INT(r.rule, 0u);
    CHECK_EQ_INT(r.fault_code, SG_VM_FAULT_NONE);

    /* Recovery requires the token. */
    CHECK_EQ_INT(sg_gate_latch_clear(&g, 0u), -1);
    CHECK_EQ_INT(g.latched, 1);
    CHECK_EQ_INT(sg_gate_latch_clear(&g, SG_LATCH_CLEAR_TOKEN - 1u), -1);
    CHECK_EQ_INT(g.latched, 1);
    CHECK_EQ_INT(sg_gate_latch_clear(&g, SG_LATCH_CLEAR_TOKEN + 1u), -1);
    CHECK_EQ_INT(g.latched, 1);
    CHECK_EQ_INT(sg_gate_latch_clear(&g, ~SG_LATCH_CLEAR_TOKEN), -1);
    CHECK_EQ_INT(g.latched, 1);

    CHECK_EQ_INT(sg_gate_latch_clear(&g, SG_LATCH_CLEAR_TOKEN), 0);
    CHECK_EQ_INT(g.latched, 0);
    CHECK_EQ_INT(g.panic_reason, SG_PANIC_NONE);

    /* Clearing on an unlatched gate is harmless (return value may be 0). */
    {
        int rc = sg_gate_latch_clear(&g, SG_LATCH_CLEAR_TOKEN);
        CHECK(rc == 0 || rc == -1);
    }

    /* Re-latching after a clear fires the counter again. */
    sg_gate_stats(&g, &st);
    {
        uint64_t before = st.panics;
        sg_gate_latch(&g, SG_PANIC_OPERATOR);
        sg_gate_stats(&g, &st);
        CHECK_EQ_INT(st.panics, before + 1u);
    }
}

static void test_gate_still_blocks_after_clear(void)
{
    sg_gate_t g;
    sg_can_frame_t f;
    sg_vm_result_t r;
    sg_stats_t st;

    sg_gate_init(&g);
    sg_gate_latch(&g, SG_PANIC_OPERATOR);
    CHECK_EQ_INT(sg_gate_latch_clear(&g, SG_LATCH_CLEAR_TOKEN), 0);
    CHECK_EQ_INT(g.latched, 0);

    /* No policy has been loaded, so the built-in fail-safe keeps blocking. */
    {
        unsigned i;
        for (i = 0; i < 3u; i++) {
            generate_frame(i, &f);
            f.dlc = 8u;
            memset(&r, 0xff, sizeof r);
            sg_gate_eval(&g, &f, &r);
            CHECK_EQ_INT(r.verdict, SG_VERDICT_BLOCK);
        }
    }
    sg_gate_stats(&g, &st);
    CHECK_EQ_INT(st.accepted, 0u);
}

static void test_gate_stats_exclusive(void)
{
    sg_gate_t g;
    sg_can_frame_t f;
    sg_vm_result_t r;
    sg_stats_t prev;
    sg_stats_t now;
    unsigned i;
    int ok = 1;

    sg_gate_init(&g);
    sg_gate_stats(&g, &prev);

    for (i = 0; i < 100u; i++) {
        uint64_t d_acc;
        uint64_t d_blk;
        uint64_t d_drop;
        uint64_t d_flt;
        uint64_t bumped;
        generate_frame(i, &f);
        memset(&r, 0, sizeof r);
        sg_gate_eval(&g, &f, &r);
        sg_gate_stats(&g, &now);

        d_acc = now.accepted - prev.accepted;
        d_blk = now.blocked - prev.blocked;
        d_drop = now.dropped - prev.dropped;
        d_flt = now.faults - prev.faults;
        bumped = d_acc + d_blk + d_drop + d_flt;
        if (bumped != 1u) ok = 0;
        /* Counters never go backwards. */
        if (now.accepted < prev.accepted || now.blocked < prev.blocked ||
            now.dropped < prev.dropped || now.faults < prev.faults ||
            now.tamper < prev.tamper || now.runs < prev.runs ||
            now.panics < prev.panics) {
            ok = 0;
        }
        prev = now;
    }
    CHECK_MSG(ok, "exactly one counter increments per evaluated frame");
    CHECK_EQ_INT(prev.dropped, 0u);

    /* A dropped (invalid) frame must increment only `dropped`. */
    {
        sg_stats_t before;
        sg_stats_t after;
        sg_gate_stats(&g, &before);
        memset(&f, 0, sizeof f);
        f.can_id = 0x20000000u;              /* out of range */
        f.dlc = 8u;
        memset(&r, 0, sizeof r);
        sg_gate_eval(&g, &f, &r);
        sg_gate_stats(&g, &after);
        CHECK_EQ_INT(after.dropped, before.dropped + 1u);
        CHECK_EQ_INT(after.accepted, before.accepted);
        CHECK_EQ_INT(after.blocked, before.blocked);
        CHECK_EQ_INT(after.faults, before.faults);
        /* A dropped frame is never reported as PASS. */
        CHECK(r.verdict != SG_VERDICT_PASS);
    }
}

/* Two identical runs over the same 100 frames must produce byte-identical
 * telemetry (CONTRACTS §11). */
static void test_gate_telemetry_determinism(void)
{
    char a[100][SG_TELEMETRY_JSON_MAX];
    char b[100][SG_TELEMETRY_JSON_MAX];
    sg_gate_t g;
    sg_can_frame_t f;
    sg_vm_result_t r;
    unsigned i;

    sg_gate_init(&g);
    for (i = 0; i < 100u; i++) {
        generate_frame(i, &f);
        memset(&r, 0, sizeof r);
        sg_gate_eval(&g, &f, &r);
        memset(a[i], 0, sizeof a[i]);
        sg_gate_format_telemetry(&g, &f, &r, a[i], sizeof a[i]);
    }

    sg_gate_init(&g);
    for (i = 0; i < 100u; i++) {
        generate_frame(i, &f);
        memset(&r, 0, sizeof r);
        sg_gate_eval(&g, &f, &r);
        memset(b[i], 0, sizeof b[i]);
        sg_gate_format_telemetry(&g, &f, &r, b[i], sizeof b[i]);
    }

    {
        unsigned mismatches = 0;
        unsigned empty = 0;
        for (i = 0; i < 100u; i++) {
            if (a[i][0] == '\0') empty++;
            if (strcmp(a[i], b[i]) != 0) mismatches++;
        }
        CHECK_EQ_INT(empty, 0u);
        CHECK_MSG(mismatches == 0u, "100 telemetry lines are byte-identical");
        if (mismatches != 0u) {
            char detail[200];
            for (i = 0; i < 100u; i++) {
                if (strcmp(a[i], b[i]) != 0) {
                    snprintf(detail, sizeof detail,
                             "line %u: \"%.60s\" vs \"%.60s\"", i, a[i], b[i]);
                    SG_T_FAIL_("identical telemetry", detail);
                    break;
                }
            }
        }
    }
    /* Every line ends with '}' and contains no newline. */
    {
        int ok = 1;
        for (i = 0; i < 100u; i++) {
            size_t n = strlen(a[i]);
            if (n == 0u || a[i][n - 1u] != '}') ok = 0;
            if (strchr(a[i], '\n') != NULL) ok = 0;
        }
        CHECK_MSG(ok, "telemetry lines are single JSON objects");
    }
}

static void test_gate_load_rejections(void)
{
    static unsigned char sealed[1024];
    sg_gate_t g;
    unsigned char pub[32];
    size_t len;
    sg_stats_t st;

    len = build_sealed(sealed, sizeof sealed);
    CHECK_MSG(len == (size_t)SG_SEAL_PAYLOAD_OFF + SG_T_PAYLOAD_LEN,
              "canonical envelope built");
    if (len == 0u) return;
    CHECK(sg_t_unhex(SG_T_SIGNER_HEX, pub, sizeof pub) == 32u);

    /* A load before binding the signer must fail closed. */
    sg_gate_init(&g);
    CHECK(sg_gate_load_policy(&g, sealed, len) != 0);

    /* Tampered payload -> the load fails and the REJECTION IS COUNTED, but the
     * gate does NOT latch and the (empty) policy state is untouched: C6 keeps a
     * failed update from stopping traffic. */
    sg_gate_init(&g);
    CHECK_EQ_INT(sg_gate_bind_signer(&g, pub), 0);
    {
        unsigned char saved = sealed[SG_SEAL_PAYLOAD_OFF + 5u];
        sealed[SG_SEAL_PAYLOAD_OFF + 5u] = (unsigned char)(saved ^ 0x01u);
        CHECK(sg_gate_load_policy(&g, sealed, len) != 0);
        sealed[SG_SEAL_PAYLOAD_OFF + 5u] = saved;
    }
    CHECK_EQ_INT(g.latched, 0);
    sg_gate_stats(&g, &st);
    CHECK(st.tamper >= 1u);
    CHECK_EQ_INT(st.runs, 0u);

    /* A truncated file is rejected without touching global state. */
    {
        sg_gate_t g2;
        sg_gate_init(&g2);
        CHECK_EQ_INT(sg_gate_bind_signer(&g2, pub), 0);
        CHECK(sg_gate_load_policy(&g2, sealed, 0u) != 0);
        CHECK(sg_gate_load_policy(&g2, sealed, SG_SEAL_PREFIX_LEN) != 0);
        CHECK(sg_gate_load_policy(&g2, NULL, 0u) != 0);
    }

    /* A failed load must never leave a *working* policy behind: the gate keeps
     * blocking. */
    {
        sg_can_frame_t f;
        sg_vm_result_t r;
        generate_frame(0, &f);
        f.dlc = 8u;
        memset(&r, 0xff, sizeof r);
        sg_gate_eval(&g, &f, &r);
        CHECK_EQ_INT(r.verdict, SG_VERDICT_BLOCK);
    }
}

static void test_seal_fixtures(const char *dir)
{
    char path[512];
    char pub_path[512];
    unsigned char sealed[4096];
    unsigned char pinned[32];
    size_t sealed_len;
    const unsigned char *payload = NULL;
    size_t payload_len = 0;
    size_t i;

    /* A *.sealed fixture is optional: only assert when one is present. */
    snprintf(path, sizeof path, "%s/policy.sealed", dir);
    {
        FILE *f = fopen(path, "rb");
        if (f == NULL) {
            printf("NOTE %s/policy.sealed not present; seal fixture checks "
                   "skipped\n", dir);
            return;
        }
        sealed_len = fread(sealed, 1, sizeof sealed, f);
        fclose(f);
    }
    snprintf(pub_path, sizeof pub_path, "%s/signer.pub.hex", dir);
    {
        FILE *f = fopen(pub_path, "rb");
        char text[128];
        size_t n;
        if (f == NULL) {
            printf("NOTE %s/signer.pub.hex not present; seal fixture checks "
                   "skipped\n", dir);
            return;
        }
        n = fread(text, 1, sizeof text - 1u, f);
        fclose(f);
        text[n] = '\0';
        {
            /* Trim a trailing newline before decoding. */
            size_t k = 0;
            while (text[k] != '\0' && text[k] != '\n' && text[k] != '\r') k++;
            text[k] = '\0';
        }
        CHECK_EQ_INT(sg_t_unhex(text, pinned, sizeof pinned), 32u);
    }

    CHECK_EQ_INT(sg_seal_open(pinned, sealed, sealed_len, &payload,
                              &payload_len, NULL),
                 SG_SEAL_OK);
    CHECK(payload != NULL);

    /* A single flipped byte anywhere in the first 100 bytes must be rejected,
     * and never reported as SG_SEAL_OK. */
    {
        unsigned char copy[4096];
        int all_rejected = 1;
        int all_in_range = 1;
        size_t limit = sealed_len < 100u ? sealed_len : 100u;
        for (i = 0; i < limit; i++) {
            int st;
            memcpy(copy, sealed, sealed_len);
            copy[i] = (unsigned char)(copy[i] ^ 0x01u);
            st = sg_seal_open(pinned, copy, sealed_len, &payload, &payload_len, NULL);
            if (st == SG_SEAL_OK) all_rejected = 0;
            if (st < SG_SEAL_ERR_SHORT || st > SG_SEAL_ERR_ATTEST)
                all_in_range = 0;
        }
        CHECK_MSG(all_rejected, "every flipped byte in [0,100) is rejected");
        CHECK_MSG(all_in_range, "every rejection uses a documented status");
    }
}

/* ------------------------------------------------------------------------- */
/* main                                                                       */
/* ------------------------------------------------------------------------- */

int main(int argc, char **argv)
{
    const char *fixture_dir = (argc > 1) ? argv[1] : "fixtures";

    printf("== test_conformance ==\n");

    test_fixtures(fixture_dir);

    test_gate_init_blocks_everything();
    test_gate_bind_signer();
    test_gate_latch();
    test_gate_still_blocks_after_clear();
    test_gate_stats_exclusive();
    test_gate_telemetry_determinism();
    test_gate_load_rejections();
    test_seal_fixtures(fixture_dir);

    return sg_t_finish("conformance");
}
