/* test_frames.c — conformance suite for the wire formats: CAN frames, ABI
 * structs and the telemetry line.
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Written strictly against c_gateway/include/sg_abi.h, sg_gate.h and
 * docs/CONTRACTS.md §6/§7. These are the byte-level contracts that the QNX
 * driver, the Rust CLI and eval.sh all have to agree on, so the assertions are
 * sizes, offsets and exact literal output.
 */
#include "sg_gate.h"
#include "sg_vm.h"
#include "sg_crypto.h"
#include "sg_test.h"

#include <stdio.h>
#include <string.h>

/* ------------------------------------------------------------------------- */
/* Frame validation matrix                                                   */
/* ------------------------------------------------------------------------- */

static void mkframe(sg_can_frame_t *f, uint32_t id, uint8_t dlc, uint8_t flags)
{
    unsigned i;
    memset(f, 0, sizeof *f);
    f->can_id = id;
    f->dlc = dlc;
    f->flags = flags;
    f->seq = 0u;
    for (i = 0; i < SG_CAN_MAX_DLC; i++) f->data[i] = (uint8_t)(i + 1u);
}

static void expect_frame(const char *what, uint32_t id, uint8_t dlc,
                         uint8_t flags, int want)
{
    sg_can_frame_t f;
    int got;
    mkframe(&f, id, dlc, flags);
    got = sg_frame_validate(&f);
    if (got == want) {
        sg_t_pass++;
    } else {
        char detail[192];
        snprintf(detail, sizeof detail,
                 "%s: id=0x%08x dlc=%u flags=0x%02x want %d got %d", what,
                 (unsigned)id, (unsigned)dlc, (unsigned)flags, want, got);
        SG_T_FAIL_("sg_frame_validate", detail);
    }
}

static void test_frame_validate(void)
{
    /* id bounds. */
    expect_frame("id 0", 0u, 8u, 0u, 1);
    expect_frame("id 0x7ff (11-bit max)", 0x7ffu, 8u, 0u, 1);
    expect_frame("id 0x120 steering", SG_CAN_ID_STEERING, 8u, 0u, 1);
    expect_frame("id 0x1fffffff (29-bit max)", 0x1fffffffu, 8u, 0u, 1);
    expect_frame("id 0x20000000 (bit 29 set)", 0x20000000u, 8u, 0u, 0);
    expect_frame("id 0xffffffff", 0xffffffffu, 8u, 0u, 0);

    /* dlc bounds (classic CAN 2.0B only). */
    expect_frame("dlc 0", SG_CAN_ID_STEERING, 0u, 0u, 1);
    expect_frame("dlc 8", SG_CAN_ID_STEERING, 8u, 0u, 1);
    expect_frame("dlc 9", SG_CAN_ID_STEERING, 9u, 0u, 0);
    expect_frame("dlc 255", SG_CAN_ID_STEERING, 255u, 0u, 0);

    /* flags: bit0 = extended, bit1 = RTR, the rest reserved. */
    expect_frame("flags 0", SG_CAN_ID_STEERING, 8u, 0x0u, 1);
    expect_frame("flags 0x1 extended", SG_CAN_ID_STEERING, 8u, 0x1u, 1);
    /* RTR combined with dlc > 0 is self-contradictory (a remote frame has no
     * payload), so only the dlc == 0 form below is an accept case. */
    expect_frame("flags 0x2 rtr", SG_CAN_ID_STEERING, 0u, 0x2u, 1);
    expect_frame("flags 0x3 ext+rtr", SG_CAN_ID_STEERING, 0u, 0x3u, 1);
    expect_frame("flags 0x4 reserved", SG_CAN_ID_STEERING, 8u, 0x4u, 0);
    expect_frame("flags 0x80 reserved", SG_CAN_ID_STEERING, 8u, 0x80u, 0);
    expect_frame("flags 0xff", SG_CAN_ID_STEERING, 8u, 0xffu, 0);

    /* RTR with a payload is contradictory: a remote frame carries no data. */
    expect_frame("rtr with dlc 8", SG_CAN_ID_STEERING, 8u, 0x2u, 0);
    expect_frame("rtr with dlc 0", SG_CAN_ID_STEERING, 0u, 0x2u, 1);
    expect_frame("rtr+ext with dlc 1", SG_CAN_ID_STEERING, 1u, 0x3u, 0);

    /* NULL must be rejected rather than dereferenced. */
    CHECK_EQ_INT(sg_frame_validate(NULL), 0);

    /* Every documented id of the synthetic DBC must be acceptable. */
    {
        static const uint32_t IDS[4] = {SG_CAN_ID_STEERING, SG_CAN_ID_THROTTLE,
                                        SG_CAN_ID_TELEMETRY, SG_CAN_ID_SPOOF};
        size_t i;
        for (i = 0; i < 4u; i++) {
            sg_can_frame_t f;
            mkframe(&f, IDS[i], 8u, 0u);
            if (sg_frame_validate(&f) == 1) {
                sg_t_pass++;
            } else {
                char detail[96];
                snprintf(detail, sizeof detail, "dbc id 0x%x rejected",
                         (unsigned)IDS[i]);
                SG_T_FAIL_("sg_frame_validate(dbc id)", detail);
            }
        }
    }

    /* Validation must not depend on the payload contents. */
    {
        sg_can_frame_t f;
        unsigned i;
        int all = 1;
        mkframe(&f, SG_CAN_ID_THROTTLE, 8u, 0u);
        for (i = 0; i < 256u; i++) {
            memset(f.data, (int)i, sizeof f.data);
            if (sg_frame_validate(&f) != 1) all = 0;
        }
        CHECK(all);
    }
}

/* ------------------------------------------------------------------------- */
/* ABI struct sizes and offsets                                              */
/* ------------------------------------------------------------------------- */

static void test_struct_geometry(void)
{
    CHECK_EQ_INT(sizeof(sg_can_frame_t), 16u);
    CHECK_EQ_INT(sizeof(sg_bpf_insn_t), 8u);
    CHECK_EQ_INT(sizeof(sg_bpf_hdr_t), 20u);
    CHECK_EQ_INT(sizeof(sg_seal_blob_t), 36u);
    CHECK_EQ_INT(sizeof(sg_seal_hdr_t), SG_SEAL_PAYLOAD_OFF);
    CHECK_EQ_INT(sizeof(sg_policy_info_t), 32u);
    CHECK_EQ_INT(sizeof(sg_stats_t), 64u);
    CHECK_EQ_INT(sizeof(sg_vm_result_t), 16u);

    /* sg_can_frame_t: every field at its documented wire offset. */
    CHECK_EQ_INT(offsetof(sg_can_frame_t, can_id), 0u);
    CHECK_EQ_INT(offsetof(sg_can_frame_t, dlc), 4u);
    CHECK_EQ_INT(offsetof(sg_can_frame_t, flags), 5u);
    CHECK_EQ_INT(offsetof(sg_can_frame_t, seq), 6u);
    CHECK_EQ_INT(offsetof(sg_can_frame_t, data), 8u);
    CHECK_EQ_INT(sizeof(((sg_can_frame_t *)0)->data), SG_CAN_MAX_DLC);

    /* The VM's view of that layout. */
    CHECK_EQ_INT(SG_CTX_OFF_ID, 0u);
    CHECK_EQ_INT(SG_CTX_OFF_DLC, 4u);
    CHECK_EQ_INT(SG_CTX_OFF_FLAGS, 5u);
    CHECK_EQ_INT(SG_CTX_OFF_SEQ, 6u);
    CHECK_EQ_INT(SG_CTX_OFF_DATA, 8u);
    CHECK_EQ_INT(SG_CTX_SIZE, 16u);

    /* sg_bpf_insn_t: opcode, reg nibbles, offset, imm. */
    CHECK_EQ_INT(offsetof(sg_bpf_insn_t, opcode), 0u);
    CHECK_EQ_INT(offsetof(sg_bpf_insn_t, dst_src), 1u);
    CHECK_EQ_INT(offsetof(sg_bpf_insn_t, offset), 2u);
    CHECK_EQ_INT(offsetof(sg_bpf_insn_t, imm), 4u);

    /* sg_bpf_hdr_t: the on-disk policy header. */
    CHECK_EQ_INT(offsetof(sg_bpf_hdr_t, magic), 0u);
    CHECK_EQ_INT(offsetof(sg_bpf_hdr_t, abi_version), 4u);
    CHECK_EQ_INT(offsetof(sg_bpf_hdr_t, insn_count), 6u);
    CHECK_EQ_INT(offsetof(sg_bpf_hdr_t, budget), 8u);
    CHECK_EQ_INT(offsetof(sg_bpf_hdr_t, ctx_policy), 12u);
    CHECK_EQ_INT(offsetof(sg_bpf_hdr_t, rule_count), 16u);
    CHECK_EQ_INT(offsetof(sg_bpf_hdr_t, reserved), 18u);

    /* sg_policy_info_t: all-u32, abi_version first. */
    CHECK_EQ_INT(offsetof(sg_policy_info_t, abi_version), 0u);
    CHECK_EQ_INT(offsetof(sg_policy_info_t, policy_hash), 4u);
    CHECK_EQ_INT(offsetof(sg_policy_info_t, insn_count), 8u);
    CHECK_EQ_INT(offsetof(sg_policy_info_t, budget), 12u);
    CHECK_EQ_INT(offsetof(sg_policy_info_t, rules), 16u);
    CHECK_EQ_INT(offsetof(sg_policy_info_t, generation), 20u);
    CHECK_EQ_INT(offsetof(sg_policy_info_t, latched), 24u);
    CHECK_EQ_INT(offsetof(sg_policy_info_t, panic_reason), 28u);

    /* sg_stats_t: eight u64 counters in the documented order. */
    CHECK_EQ_INT(offsetof(sg_stats_t, accepted), 0u);
    CHECK_EQ_INT(offsetof(sg_stats_t, blocked), 8u);
    CHECK_EQ_INT(offsetof(sg_stats_t, dropped), 16u);
    CHECK_EQ_INT(offsetof(sg_stats_t, faults), 24u);
    CHECK_EQ_INT(offsetof(sg_stats_t, tamper), 32u);
    CHECK_EQ_INT(offsetof(sg_stats_t, runs), 40u);
    CHECK_EQ_INT(offsetof(sg_stats_t, panics), 48u);
    CHECK_EQ_INT(offsetof(sg_stats_t, nonce), 56u);

    /* Limits and protocol identifiers. */
    CHECK_EQ_INT(SG_CAN_MAX_DLC, 8u);
    CHECK_EQ_INT(SG_ABI_VERSION, 1u);
    CHECK_EQ_INT(SG_MAX_PROGRAM_INSNS, 1024u);
    CHECK_EQ_INT(SG_MAX_RULES, 32u);
    CHECK_EQ_INT(SG_MAX_INSN_PER_INVOCATION, 4096u);
    CHECK_EQ_INT(SG_MAX_POLICY_BYTES, 96u * 1024u);
    CHECK_EQ_INT(SG_TELEMETRY_JSON_MAX, 320u);
    CHECK_EQ_INT(SG_DCMD_CANGATE_POLICY_LOAD, 0xD001u);
    CHECK_EQ_INT(SG_DCMD_CANGATE_POLICY_INFO, 0xD002u);
    CHECK_EQ_INT(SG_DCMD_CANGATE_PANIC_LATCH, 0xD003u);
    CHECK_EQ_INT(SG_DCMD_CANGATE_LATCH_CLEAR, 0xD004u);
    CHECK_EQ_INT(SG_DCMD_CANGATE_STATS, 0xD005u);
    CHECK_EQ_INT(SG_CAN_ID_STEERING, 0x120u);
    CHECK_EQ_INT(SG_CAN_ID_THROTTLE, 0x130u);
    CHECK_EQ_INT(SG_CAN_ID_TELEMETRY, 0x1A0u);
    CHECK_EQ_INT(SG_CAN_ID_SPOOF, 0x7FFu);
    CHECK_EQ_INT(SG_STEER_TORQUE_LIMIT, 2000);
    CHECK_EQ_INT(SG_VERDICT_PASS, 0u);
    CHECK_EQ_INT(SG_VERDICT_BLOCK, 1u);
    CHECK_EQ_INT(SG_VERDICT_FAULT, 2u);
}

/* The frame must be byte-identical to its wire form, not just the right size. */
static void test_frame_wire_bytes(void)
{
    sg_can_frame_t f;
    static const unsigned char want[16] = {
        0x20, 0x01, 0x00, 0x00,   /* id 0x120, little endian */
        0x08,                     /* dlc 8                  */
        0x01,                     /* flags: extended        */
        0x07, 0x00,               /* seq 7                  */
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77
    };
    unsigned char got[16];

    memset(&f, 0, sizeof f);
    f.can_id = SG_CAN_ID_STEERING;
    f.dlc = 8u;
    f.flags = 0x1u;
    f.seq = 7u;
    memcpy(f.data, "\x00\x11\x22\x33\x44\x55\x66\x77", 8u);
    memcpy(got, &f, sizeof got);
    CHECK_BYTES(got, want, sizeof want);
}

/* ------------------------------------------------------------------------- */
/* Telemetry line                                                            */
/* ------------------------------------------------------------------------- */

/* A fixed gate state: an unlatched gate that has seen exactly the counters
 * below, with a loaded policy identity we set by hand. Building the state
 * directly keeps the expected string a literal in this file. */
static void make_state(sg_gate_t *g, sg_vm_result_t *res, sg_can_frame_t *f,
                       const char **expect)
{
    memset(g, 0, sizeof *g);
    g->stats.accepted = 12u;
    g->stats.blocked = 3u;
    g->stats.dropped = 0u;
    g->stats.faults = 0u;
    g->stats.tamper = 0u;
    g->stats.runs = 4u;
    g->stats.panics = 0u;
    g->generation = 4u;
    g->policy_len = 48u;
    g->program_valid = 1;
    g->prog.hdr.abi_version = SG_ABI_VERSION;
    g->prog.hdr.insn_count = 7u;
    g->prog.hdr.budget = 2048u;
    g->prog.hdr.rule_count = 2u;
    g->prog.policy_hash = 3735928559u;      /* 0xdeadbeef */

    memset(res, 0, sizeof *res);
    res->verdict = SG_VERDICT_BLOCK;
    res->rule = 2u;
    res->insn_used = 37u;
    res->fault_code = SG_VM_FAULT_NONE;

    memset(f, 0, sizeof *f);
    f->can_id = 291u;                       /* 0x123 */
    f->dlc = 8u;

    *expect = "{\"v\":1,\"cid\":291,\"dlc\":8,\"verdict\":1,\"rule\":2,"
              "\"insn\":37,\"policy\":3735928559,\"gen\":4,\"accepted\":12,"
              "\"blocked\":3,\"dropped\":0,\"faults\":0,\"tamper\":0,"
              "\"latched\":0,\"runs\":4,\"panics\":0}";
}

static void test_telemetry(void)
{
    sg_gate_t g;
    sg_vm_result_t res;
    sg_can_frame_t f;
    const char *expect = NULL;
    char buf[SG_TELEMETRY_JSON_MAX + 64];
    size_t n;

    make_state(&g, &res, &f, &expect);
    memset(buf, 0, sizeof buf);
    n = sg_gate_format_telemetry(&g, &f, &res, buf, sizeof buf);
    CHECK_STR(buf, expect);
    CHECK_EQ_INT(n, strlen(expect));
    CHECK(n > 0u && n < SG_TELEMETRY_JSON_MAX);
    /* Exactly one line: no embedded newline, no trailing newline. */
    CHECK_EQ_INT(strchr(buf, '\n'), NULL);
    CHECK_EQ_INT(buf[strlen(buf) - 1u], '}');

    /* The documented key order, asserted positionally. */
    {
        static const char *const KEYS[] = {
            "\"v\":", "\"cid\":", "\"dlc\":", "\"verdict\":", "\"rule\":",
            "\"insn\":", "\"policy\":", "\"gen\":", "\"accepted\":",
            "\"blocked\":", "\"dropped\":", "\"faults\":", "\"tamper\":",
            "\"latched\":", "\"runs\":", "\"panics\":"
        };
        const char *prev = buf;
        size_t i;
        int ordered = 1;
        for (i = 0; i < sizeof KEYS / sizeof KEYS[0]; i++) {
            const char *at = strstr(prev, KEYS[i]);
            if (at == NULL) ordered = 0;
            else prev = at + strlen(KEYS[i]);
        }
        CHECK_MSG(ordered, "keys appear in the documented order");
        CHECK_EQ_INT(sg_t_count_char(buf, ','), 15u);
        CHECK_EQ_INT(sg_t_count_char(buf, ':'), 16u);
        CHECK_EQ_INT(sg_t_count_char(buf, '{'), 1u);
        CHECK_EQ_INT(sg_t_count_char(buf, '}'), 1u);
        CHECK_EQ_INT(sg_t_count_char(buf, '"'), 32u);
        /* No floats, no arrays, no nested objects. */
        CHECK_EQ_INT(strchr(buf, '.'), NULL);
        CHECK_EQ_INT(strchr(buf, '['), NULL);
        CHECK_EQ_INT(strchr(buf, ' '), NULL);
    }

    /* Integers only, no leading zeros, no sign. */
    CHECK_STR(strstr(buf, "\"v\":1,") != NULL ? "\"v\":1," : "missing",
              "\"v\":1,");

    /* A buffer one byte too small must return 0 and not overrun. */
    {
        size_t need = strlen(expect);
        char small[SG_TELEMETRY_JSON_MAX];
        size_t cap = need;                   /* room for need-1 chars + NUL */
        memset(small, 0x7f, sizeof small);
        CHECK_EQ_INT(sg_gate_format_telemetry(&g, &f, &res, small, cap), 0u);
        CHECK_EQ_INT((unsigned char)small[cap - 1u], 0x7fu);
        /* ...and with exactly enough room it succeeds. */
        CHECK_EQ_INT(sg_gate_format_telemetry(&g, &f, &res, small, need + 1u),
                     need);
        CHECK_STR(small, expect);
    }

    /* A simulation can show the payload; a target record discloses only its
     * length. Never serialize padding or read beyond an invalid DLC. */
    {
        sg_can_frame_t sample = f;
        sample.dlc = 2u;
        memset(sample.data, 0xff, sizeof sample.data);
        sample.data[0] = 0x08u;
        sample.data[1] = 0xadu;
        CHECK(sg_gate_format_telemetry_sim(&g, &sample, &res, 2u, buf, sizeof buf) > 0u);
        CHECK(strstr(buf, "\"port\":2,\"len\":2,\"data\":\"08ad\"}") != NULL);
        CHECK(sg_gate_format_telemetry_from(&g, &sample, &res, 2u, buf, sizeof buf) > 0u);
        CHECK(strstr(buf, "\"port\":2,\"len\":2}") != NULL);
        sample.dlc = 255u;
        CHECK_EQ_INT(sg_gate_format_telemetry_sim(&g, &sample, &res, 2u, buf, sizeof buf), 0u);
    }

    /* Invalid arguments return 0 instead of writing. */
    CHECK_EQ_INT(sg_gate_format_telemetry(&g, &f, &res, NULL, 128u), 0u);
    CHECK_EQ_INT(sg_gate_format_telemetry(&g, NULL, &res, buf, sizeof buf), 0u);
    CHECK_EQ_INT(sg_gate_format_telemetry(&g, &f, NULL, buf, sizeof buf), 0u);

    /* A latched gate reports latched=1 and still one increment.  The latch
     * means every frame is BLOCKed with rule 0 and no fault. */
    {
        sg_gate_t latched;
        sg_vm_result_t lres;
        char lbuf[SG_TELEMETRY_JSON_MAX];
        memset(&latched, 0, sizeof latched);
        latched.latched = 1;
        latched.panic_reason = SG_PANIC_TAMPER;
        latched.generation = 1u;
        memset(&lres, 0, sizeof lres);
        lres.verdict = SG_VERDICT_BLOCK;
        lres.rule = 0u;
        lres.insn_used = 0u;
        lres.fault_code = SG_VM_FAULT_NONE;
        CHECK(sg_gate_format_telemetry(&latched, &f, &lres, lbuf, sizeof lbuf) >
              0u);
        CHECK(strstr(lbuf, "\"latched\":1") != NULL);
        CHECK(strstr(lbuf, "\"verdict\":1") != NULL);
        CHECK(strstr(lbuf, "\"rule\":0") != NULL);
        CHECK(strstr(lbuf, "\"insn\":0") != NULL);
    }

    /* Determinism: identical inputs produce identical bytes. */
    {
        char buf2[SG_TELEMETRY_JSON_MAX];
        sg_gate_t g2;
        sg_vm_result_t r2;
        sg_can_frame_t f2;
        const char *e2 = NULL;
        make_state(&g2, &r2, &f2, &e2);
        CHECK(sg_gate_format_telemetry(&g2, &f2, &r2, buf2, sizeof buf2) > 0u);
        CHECK_STR(buf2, expect);
    }
}

/* ------------------------------------------------------------------------- */
/* Fail-safe program and policy info                                         */
/* ------------------------------------------------------------------------- */

static void test_failsafe_program(void)
{
    const sg_program_t *p = sg_gate_failsafe_program();
    sg_vm_result_t r;
    sg_can_frame_t f;

    CHECK(p != NULL);
    if (p == NULL) return;

    /* Its identity in telemetry is the contract's "default block" image. */
    CHECK_EQ_INT(p->hdr.abi_version, SG_ABI_VERSION);
    CHECK_EQ_INT(p->hdr.ctx_policy, 1u);
    CHECK(p->hdr.insn_count >= 1u);

    /* Whatever the frame, the fail-safe program blocks it. */
    {
        static const uint32_t IDS[4] = {SG_CAN_ID_STEERING, SG_CAN_ID_THROTTLE,
                                        SG_CAN_ID_TELEMETRY, SG_CAN_ID_SPOOF};
        size_t i;
        for (i = 0; i < 4u; i++) {
            char detail[128];
            memset(&f, 0, sizeof f);
            f.can_id = IDS[i];
            f.dlc = 8u;
            memset(&r, 0xff, sizeof r);
            sg_vm_exec(p, &f, &r);
            if (r.verdict == SG_VERDICT_BLOCK && r.fault_code == SG_VM_FAULT_NONE)
                {
                sg_t_pass++;
            } else {
                snprintf(detail, sizeof detail,
                         "id 0x%x: verdict=%u fault=%u", (unsigned)IDS[i],
                         r.verdict, r.fault_code);
                SG_T_FAIL_("sg_gate_failsafe_program blocks", detail);
            }
        }
    }

    /* Deterministic across repeated executions. */
    {
        sg_vm_result_t r2;
        memset(&f, 0, sizeof f);
        f.can_id = SG_CAN_ID_STEERING;
        f.dlc = 8u;
        sg_vm_exec(p, &f, &r);
        sg_vm_exec(p, &f, &r2);
        CHECK_EQ_INT(r2.verdict, r.verdict);
        CHECK_EQ_INT(r2.insn_used, r.insn_used);
        CHECK_EQ_INT(r2.fault_code, r.fault_code);
    }

    /* It must satisfy the same verifier as any other image. */
    CHECK_EQ_INT(sg_program_verify(p), SG_VERIFY_OK);
}

static void test_policy_info(void)
{
    sg_gate_t g;
    sg_policy_info_t info;

    memset(&g, 0, sizeof g);
    memset(&info, 0xa5, sizeof info);
    sg_gate_policy_info(&g, &info);
    CHECK_EQ_INT(info.abi_version, SG_ABI_VERSION);
    CHECK_EQ_INT(info.insn_count, 0u);
    CHECK_EQ_INT(info.budget, 0u);
    CHECK_EQ_INT(info.rules, 0u);
    CHECK_EQ_INT(info.generation, 0u);
    CHECK_EQ_INT(info.latched, 0u);
    CHECK_EQ_INT(info.panic_reason, SG_PANIC_NONE);

    /* A loaded gate advertises the program's identity. */
    {
        sg_gate_t g2;
        memset(&g2, 0, sizeof g2);
        g2.program_valid = 1;
        g2.prog.hdr.abi_version = SG_ABI_VERSION;
        g2.prog.hdr.insn_count = 6u;
        g2.prog.hdr.budget = 2048u;
        g2.prog.hdr.rule_count = 2u;
        g2.prog.policy_hash = 0xdeadbeefu;
        g2.generation = 9u;
        g2.latched = 1;
        g2.panic_reason = SG_PANIC_VERIFIER;
        sg_gate_policy_info(&g2, &info);
        CHECK_EQ_INT(info.abi_version, SG_ABI_VERSION);
        CHECK_EQ_INT(info.policy_hash, 0xdeadbeefu);
        CHECK_EQ_INT(info.insn_count, 6u);
        CHECK_EQ_INT(info.budget, 2048u);
        CHECK_EQ_INT(info.rules, 2u);
        CHECK_EQ_INT(info.generation, 9u);
        CHECK_EQ_INT(info.latched, 1u);
        CHECK_EQ_INT(info.panic_reason, SG_PANIC_VERIFIER);
    }
}

/* ------------------------------------------------------------------------- */
/* main                                                                       */
/* ------------------------------------------------------------------------- */

int main(int argc, char **argv)
{
    (void)argc;
    (void)argv;

    printf("== test_frames ==\n");

    test_frame_validate();
    test_struct_geometry();
    test_frame_wire_bytes();
    test_telemetry();
    test_failsafe_program();
    test_policy_info();

    return sg_t_finish("frames");
}
