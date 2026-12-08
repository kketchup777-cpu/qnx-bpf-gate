/* test_vm.c — conformance suite for the Sealed-SDV bytecode engine.
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Written strictly against c_gateway/include/sg_vm.h, sg_abi.h and
 * docs/CONTRACTS.md §2/§5. Every bytecode blob in this file is hand-built by
 * the helpers below from the documented on-disk layout, never by calling the
 * implementation:
 *
 *   [0..20)                sg_bpf_hdr_t
 *   [20..20+2*rule_count)  uint16 rule_start[]
 *   [align8)               sg_bpf_insn_t[insn_count]
 *   [end-46..end)          sigblock trailer (tag, version, 32B hash, crc32)
 *
 * The three stages have disjoint failure namespaces on purpose, so each case
 * below asserts *which* layer rejected the input.
 */
#include "sg_vm.h"
#include "sg_crypto.h"
#include "sg_test.h"

#include <stdio.h>
#include <string.h>

/* ------------------------------------------------------------------------- */
/* Blob construction (contract §2)                                            */
/* ------------------------------------------------------------------------- */

typedef struct {
    unsigned char b[SG_MAX_BYTECODE_BYTES];
    size_t n;
} blob_t;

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

/* Opcode encoder: `opcode == operation | source | class`, exactly as in uBPF.
 * `src` is the *kind* of source (SRC_K / SRC_X), `src_reg` is the register
 * index packed into the high nibble of dst_src. Keeping the two separate is
 * what stops the classic "which nibble is the source?" mistake. */
static sg_bpf_insn_t OP(unsigned cls, unsigned op, unsigned src, unsigned dst,
                        unsigned src_reg, int off, int imm)
{
    sg_bpf_insn_t i;
    memset(&i, 0, sizeof i);
    i.opcode = (uint8_t)((op | src | cls) & 0xffu);
    i.dst_src = (uint8_t)((dst & 0x0fu) | ((src_reg & 0x0fu) << 4));
    i.offset = (int16_t)off;
    i.imm = (int32_t)imm;
    return i;
}

#define K OP((cls), (op), SG_BPF_SRC_K, (dst), 0u, (off), (imm))
#define X OP((cls), (op), SG_BPF_SRC_X, (dst), (src_reg), (off), 0)
/* eBPF memory forms: LDX loads into dst from [base+off]; STX stores the value
 * in src_reg into [dst+off], so for a store the *address* register is dst. */
#define MEM_(cls, size, dst, srcreg, off) \
    OP((cls), (size), SG_BPF_MEM, (dst), (srcreg), (off), 0)
#define LOAD_CTX(size, dst, off) MEM_(SG_BPF_LDX, (size), (dst), 1u, (off))
#define LOAD_STACK(size, dst, off) MEM_(SG_BPF_LDX, (size), (dst), SG_BPF_REG_FP, (off))
#define STORE_CTX(size, src, off) MEM_(SG_BPF_STX, (size), 1u, (src), (off))
#define STORE_STACK(size, src, off) \
    MEM_(SG_BPF_STX, (size), SG_BPF_REG_FP, (src), (off))
#define ALU_K(op, dst, imm) OP(SG_BPF_ALU64, (op), SG_BPF_SRC_K, (dst), 0u, 0, (imm))
#define ALU_X(op, dst, src_reg) \
    OP(SG_BPF_ALU64, (op), SG_BPF_SRC_X, (dst), (src_reg), 0, 0)
#define JMP_I(op, dst, off, imm) \
    OP(SG_BPF_JMP, (op), SG_BPF_SRC_K, (dst), 0u, (off), (imm))
#define EXIT_I() OP(SG_BPF_JMP, SG_BPF_EXIT, SG_BPF_SRC_K, 0u, 0u, 0, 0)
#define CALL_I(imm) OP(SG_BPF_JMP, SG_BPF_CALL, SG_BPF_SRC_K, 0u, 0u, 0, (imm))

static const unsigned char SIGBLOCK_TAG[SG_SIGBLOCK_TAG_BYTES] = {
    0x1b, 0x99, 0x26, 0xa2, 0x6e, 0x51, 0x3c, 0x18
};

static void blob_reset(blob_t *bl)
{
    memset(bl->b, 0, sizeof bl->b);
    bl->n = 0;
}

static void blob_bytes(blob_t *bl, const void *p, size_t n)
{
    if (bl->n + n > sizeof bl->b) n = sizeof bl->b - bl->n;
    memcpy(bl->b + bl->n, p, n);
    bl->n += n;
}

static void blob_u16(blob_t *bl, unsigned v)
{
    unsigned char t[2];
    put_u16le(t, v);
    blob_bytes(bl, t, 2u);
}

static void blob_u32(blob_t *bl, unsigned long v)
{
    unsigned char t[4];
    put_u32le(t, v);
    blob_bytes(bl, t, 4u);
}

/* Append the 46-byte sigblock trailer with a correct CRC over everything so
 * far plus the first 42 trailer bytes (contract §2, sg_crc32_span()). */
static void blob_seal(blob_t *bl)
{
    unsigned char trailer_nocrc[42];
    uint32_t crc;
    unsigned char crc_le[4];

    memcpy(trailer_nocrc, SIGBLOCK_TAG, SG_SIGBLOCK_TAG_BYTES);
    put_u16le(trailer_nocrc + SG_SIGBLOCK_TAG_BYTES, SG_SIGBLOCK_VERSION);
    {
        unsigned i;
        for (i = 0; i < 32u; i++) {
            trailer_nocrc[10u + i] = (unsigned char)i;
        }
    }
    crc = sg_crc32_span(bl->b, bl->n, trailer_nocrc, 42u);
    put_u32le(crc_le, crc);
    blob_bytes(bl, trailer_nocrc, 42u);
    blob_bytes(bl, crc_le, 4u);
}

/* Byte offset of the trailer inside a blob of this geometry. */
static size_t blob_trailer_off(const blob_t *bl)
{
    return bl->n - SG_SIGBLOCK_BYTES;
}

/* Recompute the CRC after a deliberate header/trailer edit, so each sabotage
 * case isolates exactly one check instead of cascading into ERR_CRC. */
static void blob_fix_crc(blob_t *bl)
{
    uint32_t crc;
    unsigned char crc_le[4];
    crc = sg_crc32(bl->b, bl->n - 4u);
    put_u32le(crc_le, crc);
    memcpy(bl->b + bl->n - 4u, crc_le, 4u);
}

/* Build a complete, well-formed blob. */
static int blob_build(blob_t *bl, const sg_bpf_insn_t *insns, unsigned insn_count,
                      unsigned long budget, unsigned long ctx_policy,
                      const uint16_t *rules, unsigned rule_count)
{
    unsigned i;
    size_t table_end;
    size_t insn_off;

    blob_reset(bl);
    blob_bytes(bl, "SGBF", 4u);
    blob_u16(bl, SG_ABI_VERSION);
    blob_u16(bl, insn_count);
    blob_u32(bl, budget);
    blob_u32(bl, ctx_policy);
    blob_u16(bl, rule_count);
    blob_u16(bl, 0u);                       /* reserved */
    for (i = 0; i < rule_count; i++) blob_u16(bl, rules[i]);
    table_end = bl->n;
    insn_off = (table_end + 7u) & ~(size_t)7u;
    while (bl->n < insn_off) blob_bytes(bl, "", 1u);   /* zero padding */
    blob_bytes(bl, insns, (size_t)insn_count * 8u);
    blob_seal(bl);
    return 1;
}

/* Build a one-instruction-per-array convenience wrapper with no rules. */
static int blob_build_rules(blob_t *bl, const sg_bpf_insn_t *insns,
                            unsigned insn_count, unsigned long budget,
                            unsigned rule_count, unsigned rule0,
                            unsigned rule1)
{
    uint16_t rules[2];
    rules[0] = (uint16_t)rule0;
    rules[1] = (uint16_t)rule1;
    return blob_build(bl, insns, insn_count, budget, 1u, rules, rule_count);
}

/* ------------------------------------------------------------------------- */
/* The canonical steering-torque guard (6 insns, 2 rules, budget 2048)        */
/* ------------------------------------------------------------------------- */

/*
 *  0 LDX H  r2 = *(u16 *)(r1 + 8)     data[0..1]
 *  1 JGT K  if r2 > 2000 goto 4
 *  2 MOV K  r0 = 0                     PASS
 *  3 EXIT
 *  4 MOV K  r0 = 1                     BLOCK
 *  5 EXIT
 * rule_start = {0, 4}
 *
 * Executed path is always 4 instructions (0,1,then 2,3 or 4,5).
 */
static void build_torque_guard(blob_t *bl)
{
    sg_bpf_insn_t ins[6];
    ins[0] = LOAD_CTX(SG_BPF_H, 2u, SG_CTX_OFF_DATA);
    ins[1] = JMP_I(SG_BPF_JGT, 2u, 2, SG_STEER_TORQUE_LIMIT);
    ins[2] = ALU_K(SG_BPF_OP_MOV, 0u, SG_VERDICT_PASS);
    ins[3] = EXIT_I();
    ins[4] = ALU_K(SG_BPF_OP_MOV, 0u, SG_VERDICT_BLOCK);
    ins[5] = EXIT_I();
    (void)blob_build_rules(bl, ins, 6u, 2048ul, 2u, 0u, 4u);
}

/* The exact bytes of that program, used for the policy-hash assertions. */
static const char *const TORQUE_GUARD_INSNS_HEX =
    "691208000000000025020200d0070000b7000000000000009500000000000000"
    "b7000000010000009500000000000000";
#define TORQUE_GUARD_POLICY_HASH32 0x0d32b384u
#define TORQUE_GUARD_CRC32 0xbd507ee3u
#define TORQUE_GUARD_PAYLOAD_LEN 118u

/* Build the whole policy image (header+rules+insns+trailer) for reuse. */
static void torque_guard_image(blob_t *bl)
{
    build_torque_guard(bl);
}

/* ------------------------------------------------------------------------- */
/* Frame helpers                                                              */
/* ------------------------------------------------------------------------- */

static void frame_set(sg_can_frame_t *f, uint32_t id, uint8_t dlc,
                      const unsigned char *data)
{
    memset(f, 0, sizeof *f);
    f->can_id = id;
    f->dlc = dlc;
    f->flags = 0u;
    f->seq = 0u;
    if (data != NULL && dlc > 0u) {
        size_t n = dlc < SG_CAN_MAX_DLC ? dlc : SG_CAN_MAX_DLC;
        memcpy(f->data, data, n);
    }
}

/* Store a little-endian u16 at data[0]. */
static void frame_set_u16(sg_can_frame_t *f, uint32_t id, unsigned v)
{
    unsigned char d[SG_CAN_MAX_DLC];
    memset(d, 0, sizeof d);
    d[0] = (unsigned char)(v & 0xffu);
    d[1] = (unsigned char)((v >> 8) & 0xffu);
    frame_set(f, id, 8u, d);
}

/* ------------------------------------------------------------------------- */
/* Stage 1: sg_program_load                                                   */
/* ------------------------------------------------------------------------- */

static void expect_load(const blob_t *bl, int want, const char *what)
{
    sg_program_t prog;
    int st;
    memset(&prog, 0, sizeof prog);
    st = sg_program_load(bl->b, bl->n, &prog);
    if (st == want) {
        sg_t_pass++;
    } else {
        char detail[220];
        snprintf(detail, sizeof detail, "%s: want %d (%s) got %d (%s)", what,
                 want, sg_load_status_name(want), st, sg_load_status_name(st));
        SG_T_FAIL_("sg_program_load", detail);
    }
}

static void test_load_accepts_canonical(void)
{
    blob_t bl;
    sg_program_t prog;

    torque_guard_image(&bl);
    CHECK_EQ_INT(bl.n, TORQUE_GUARD_PAYLOAD_LEN);
    CHECK_EQ_INT(bl.b[20], 0u);                /* rule_start[0] = 0 */
    CHECK_EQ_INT(bl.b[22], 4u);                /* rule_start[1] = 4 */
    CHECK_EQ_INT(bl.b[24], 0x69u);             /* first instruction */

    memset(&prog, 0, sizeof prog);
    CHECK_EQ_INT(sg_program_load(bl.b, bl.n, &prog), SG_LOAD_OK);
    CHECK_EQ_INT(prog.hdr.abi_version, SG_ABI_VERSION);
    CHECK_EQ_INT(prog.hdr.insn_count, 6u);
    CHECK_EQ_INT(prog.hdr.budget, 2048ul);
    CHECK_EQ_INT(prog.hdr.rule_count, 2u);
    CHECK_EQ_INT(prog.hdr.reserved, 0u);
    CHECK(prog.insns != NULL);
    CHECK(prog.rule_start != NULL);
    CHECK_EQ_INT(prog.rule_start[0], 0u);
    CHECK_EQ_INT(prog.rule_start[1], 4u);
    CHECK_EQ_INT(prog.blob_len, bl.n);
    CHECK_EQ_INT(prog.policy_hash, TORQUE_GUARD_POLICY_HASH32);
    /* The loader must not copy: the handle aliases the caller's buffer. */
    CHECK(prog.insns == (const sg_bpf_insn_t *)(const void *)(bl.b + 24));
}

static void test_load_rejections(void)
{
    blob_t bl;
    blob_t bad;
    unsigned char copy[SG_MAX_BYTECODE_BYTES];
    size_t n;
    unsigned char *trailer;

    torque_guard_image(&bl);
    n = bl.n;

    /* (a) truncated blob — every prefix shorter than the full image. */
    {
        int all_short = 1;
        size_t k;
        for (k = 0; k < n; k++) {
            sg_program_t prog;
            if (sg_program_load(bl.b, k, &prog) == SG_LOAD_OK ||
                sg_program_load(bl.b, k, &prog) != SG_LOAD_ERR_SHORT) {
                all_short = 0;
            }
        }
        CHECK_MSG(all_short, "every truncated prefix is SG_LOAD_ERR_SHORT");
    }

    /* (b) bad magic */
    memcpy(copy, bl.b, n);
    copy[0] = 'X';
    memcpy(bad.b, copy, n);
    bad.n = n;
    expect_load(&bad, SG_LOAD_ERR_MAGIC, "bad magic");

    /* (c) abi_version = 2 */
    memcpy(copy, bl.b, n);
    put_u16le(copy + 4, 2u);
    memcpy(bad.b, copy, n);
    bad.n = n;
    expect_load(&bad, SG_LOAD_ERR_ABI, "abi_version=2");

    /* (d) insn_count 0 and 1025 */
    memcpy(copy, bl.b, n);
    put_u16le(copy + 6, 0u);
    memcpy(bad.b, copy, n);
    bad.n = n;
    expect_load(&bad, SG_LOAD_ERR_INSNS, "insn_count=0");
    memcpy(copy, bl.b, n);
    put_u16le(copy + 6, SG_MAX_PROGRAM_INSNS + 1u);
    memcpy(bad.b, copy, n);
    bad.n = n;
    expect_load(&bad, SG_LOAD_ERR_INSNS, "insn_count=1025");

    /* (e) budget 0 and 4097 */
    memcpy(copy, bl.b, n);
    put_u32le(copy + 8, 0ul);
    memcpy(bad.b, copy, n);
    bad.n = n;
    expect_load(&bad, SG_LOAD_ERR_BUDGET, "budget=0");
    memcpy(copy, bl.b, n);
    put_u32le(copy + 8, (unsigned long)SG_MAX_INSN_PER_INVOCATION + 1ul);
    memcpy(bad.b, copy, n);
    bad.n = n;
    expect_load(&bad, SG_LOAD_ERR_BUDGET, "budget=4097");

    /* (f) reserved != 0.  CONTRACTS §2 says reserved must be 0 but does not
     * assign a distinct status code, so require only a documented rejection. */
    memcpy(copy, bl.b, n);
    put_u16le(copy + 18, 0x0100u);
    memcpy(bad.b, copy, n);
    bad.n = n;
    {
        sg_program_t prog;
        int st = sg_program_load(bad.b, bad.n, &prog);
        CHECK_MSG(st != SG_LOAD_OK, "reserved!=0 must be rejected");
        CHECK_MSG(st >= SG_LOAD_ERR_SHORT && st <= SG_LOAD_ERR_TRAILER,
                  "reserved!=0 must use a documented load status");
    }

    /* (g) rule_count = SG_MAX_RULES + 1 */
    memcpy(copy, bl.b, n);
    put_u16le(copy + 16, SG_MAX_RULES + 1u);
    memcpy(bad.b, copy, n);
    bad.n = n;
    expect_load(&bad, SG_LOAD_ERR_RULES, "rule_count=33");

    /* (h) non-ascending rule_start */
    memcpy(copy, bl.b, n);
    put_u16le(copy + 20, 5u);
    put_u16le(copy + 22, 4u);
    memcpy(bad.b, copy, n);
    bad.n = n;
    expect_load(&bad, SG_LOAD_ERR_RULES, "rule_start not ascending");

    /* (i) rule_start >= insn_count */
    memcpy(copy, bl.b, n);
    put_u16le(copy + 22, 6u);
    memcpy(bad.b, copy, n);
    bad.n = n;
    expect_load(&bad, SG_LOAD_ERR_RULES, "rule_start == insn_count");

    /* (j) non-zero padding between the rule table and the instructions.
     * With rule_count = 2 the table ends at 24, which is already 8-aligned, so
     * build a 1-rule image where the pad is real (table ends at 22). */
    {
        sg_bpf_insn_t ins[2];
        ins[0] = ALU_K(SG_BPF_OP_MOV, 0u, SG_VERDICT_PASS);
        ins[1] = EXIT_I();
        (void)blob_build_rules(&bad, ins, 2u, 64ul, 1u, 0u, 0u);
        CHECK_EQ_INT(bad.n, 20u + 2u + 2u + 16u + SG_SIGBLOCK_BYTES);
        bad.b[22] = 0x7fu;                     /* was padding "00 00" */
        blob_fix_crc(&bad);
        {
            sg_program_t prog;
            int st = sg_program_load(bad.b, bad.n, &prog);
            /* §2: "padding bytes between the rule table and I are zero". The
             * status code for that violation is not separately enumerated, so
             * require a documented rejection rather than a specific value. */
            CHECK_MSG(st != SG_LOAD_OK, "non-zero rule padding rejected");
            CHECK_MSG(st >= SG_LOAD_ERR_SHORT && st <= SG_LOAD_ERR_TRAILER,
                      "non-zero rule padding uses a documented status");
        }
        /* Sanity: the same image with zero padding loads. */
        bad.b[22] = 0u;
        blob_fix_crc(&bad);
        expect_load(&bad, SG_LOAD_OK, "1-rule image with zero padding");
    }

    /* (k) bad trailer tag — CRC recomputed so only the tag check can fail. */
    memcpy(copy, bl.b, n);
    trailer = copy + (n - SG_SIGBLOCK_BYTES);
    trailer[0] = 0x1cu;
    memcpy(bad.b, copy, n);
    bad.n = n;
    blob_fix_crc(&bad);
    expect_load(&bad, SG_LOAD_ERR_TRAILER, "bad sigblock tag");

    /* (l) trailer_version = 2 */
    memcpy(copy, bl.b, n);
    trailer = copy + (n - SG_SIGBLOCK_BYTES);
    put_u16le(trailer + SG_SIGBLOCK_TAG_BYTES, 2u);
    memcpy(bad.b, copy, n);
    bad.n = n;
    blob_fix_crc(&bad);
    expect_load(&bad, SG_LOAD_ERR_TRAILER, "trailer_version=2");

    /* (m) wrong CRC — corrupt one instruction byte, leave the CRC alone. */
    memcpy(copy, bl.b, n);
    copy[24] = (unsigned char)(copy[24] ^ 0x01u);
    memcpy(bad.b, copy, n);
    bad.n = n;
    expect_load(&bad, SG_LOAD_ERR_CRC, "corrupted instruction byte");

    /* ...and corrupt the stored CRC itself. */
    memcpy(copy, bl.b, n);
    copy[n - 1u] = (unsigned char)(copy[n - 1u] ^ 0x80u);
    memcpy(bad.b, copy, n);
    bad.n = n;
    expect_load(&bad, SG_LOAD_ERR_CRC, "corrupted CRC field");

    /* (n) one trailing extra byte: §2 requires len == T + 46 exactly. */
    memcpy(copy, bl.b, n);
    copy[n] = 0x00u;
    memcpy(bad.b, copy, n + 1u);
    bad.n = n + 1u;
    {
        sg_program_t prog;
        int st = sg_program_load(bad.b, bad.n, &prog);
        CHECK_MSG(st != SG_LOAD_OK, "trailing byte rejected");
        CHECK_MSG(st >= SG_LOAD_ERR_SHORT && st <= SG_LOAD_ERR_TRAILER,
                  "trailing byte uses a documented status");
    }
}

/* ------------------------------------------------------------------------- */
/* Stage 2: sg_program_verify                                                 */
/* ------------------------------------------------------------------------- */

/* Build, load and verify a blob; returns the verify status (-1 if load failed). */
static int verify_of(const blob_t *bl, sg_program_t *prog_out)
{
    sg_program_t prog;
    memset(&prog, 0, sizeof prog);
    if (sg_program_load(bl->b, bl->n, &prog) != SG_LOAD_OK) return -1;
    if (prog_out != NULL) *prog_out = prog;
    return sg_program_verify(&prog);
}

static void expect_verify(const sg_bpf_insn_t *ins, unsigned n,
                          unsigned rule_count, int want, const char *what)
{
    blob_t bl;
    int st;
    if (rule_count == 0u) {
        (void)blob_build(&bl, ins, n, 256ul, 1ul, NULL, 0u);
    } else {
        (void)blob_build_rules(&bl, ins, n, 256ul, rule_count, 0u, 0u);
    }
    st = verify_of(&bl, NULL);
    if (st == want) {
        sg_t_pass++;
    } else {
        char detail[240];
        snprintf(detail, sizeof detail, "%s: want %d (%s) got %d (%s)", what,
                 want, sg_verify_status_name(want), st,
                 sg_verify_status_name(st));
        SG_T_FAIL_("sg_program_verify", detail);
    }
}

static void test_verify_canonical(void)
{
    blob_t bl;
    sg_program_t prog;
    torque_guard_image(&bl);
    CHECK_EQ_INT(verify_of(&bl, &prog), SG_VERIFY_OK);
    CHECK_EQ_INT(sg_program_verify(&prog), SG_VERIFY_OK);
}

/* C8: the verifier proves the longest path fits the budget, so an admitted
 * program cannot exhaust it at run time. Both sides are tested: a chain that is
 * genuinely too long is refused with its own reason, and the reported max path
 * is the real bound rather than an approximation. */
static void test_verify_fuel_bound(void)
{
    sg_bpf_insn_t ins[64];
    blob_t bl;
    sg_program_t prog;
    unsigned i;
    uint32_t bound;

    /* A straight-line chain of 40 ALU ops + EXIT is a path of 41. With a budget
     * of 64 it must be admitted, and the reported bound must be 41. */
    /* r1 arrives holding the frame context; reading a ctx byte is what makes
     * the verifier consider the frame actually inspected (the grant check). */
    ins[0] = LOAD_CTX(SG_BPF_W, 2u, 0);
    ins[1] = ALU_K(0xb0u, 3u, SG_VERDICT_BLOCK);  /* MOV64 imm -> r3 */
    for (i = 2u; i < 40u; i++) {
        ins[i] = ALU_K(0x00u, 3u, 1);              /* ADD64 imm to r3 */
    }
    ins[40] = EXIT_I();
    CHECK_EQ_INT(blob_build_rules(&bl, ins, 41u, 64ul, 1ul, 0u, 0u), 1);
    CHECK_EQ_INT(verify_of(&bl, &prog), SG_VERIFY_OK);
    bound = sg_program_max_path(&prog);
    CHECK_EQ_INT(bound, 41u);
    CHECK(bound <= 64u);

    /* The same program with a budget smaller than its longest path is refused,
     * with FUEL rather than a generic corruption code. */
    CHECK_EQ_INT(blob_build_rules(&bl, ins, 41u, 20ul, 1ul, 0u, 0u), 1);
    CHECK_EQ_INT(verify_of(&bl, NULL), SG_VERIFY_ERR_FUEL);

    /* Cross-check the bound against the canonical torque guard, whose longest
     * path is documented above the builder: 0 LDX, 1 JGT, then either {2,3} or
     * {4,5} -- four instructions, out of six total. The bound must report the
     * PATH length (4), not the program size (6): that is the whole point of
     * measuring the CFG rather than counting instructions. */
    {
        blob_t guard;
        sg_program_t gp;

        torque_guard_image(&guard);
        memset(&gp, 0, sizeof gp);
        CHECK_EQ_INT(sg_program_load(guard.b, guard.n, &gp), (int)SG_LOAD_OK);
        CHECK_EQ_INT(sg_program_verify(&gp), SG_VERIFY_OK);
        CHECK_EQ_INT(sg_program_max_path(&gp), 4u);
        CHECK_EQ_INT(gp.hdr.budget, 2048u);
        CHECK(sg_program_max_path(&gp) < (uint32_t)gp.hdr.insn_count);
    }

    /* Verification is refused when the bound exceeds the budget, and the reason
     * is FUEL -- not the generic verifier/budget code. 'bound' from above is the
     * proof the two are consistent: this exact program fits at 64 and not at 20. */
    CHECK(bound > 20u);
    CHECK_EQ_INT(blob_build_rules(&bl, ins, 41u, 19ul, 1ul, 0u, 0u), 1);
    CHECK_EQ_INT(verify_of(&bl, NULL), SG_VERIFY_ERR_FUEL);
    CHECK_EQ_INT(blob_build_rules(&bl, ins, 41u, 41ul, 1ul, 0u, 0u), 1);
    CHECK_EQ_INT(verify_of(&bl, NULL), SG_VERIFY_OK);   /* exactly fits */
    CHECK_EQ_INT(blob_build_rules(&bl, ins, 41u, 40ul, 1ul, 0u, 0u), 1);
    CHECK_EQ_INT(verify_of(&bl, NULL), SG_VERIFY_ERR_FUEL);  /* one short */
}

static void test_verify_rejections(void)
{
    sg_bpf_insn_t ins[6];

    /* Unknown opcode/class: the ALU64 operation field 0xe0 is unassigned. */
    ins[0] = ALU_K(0xe0u, 0u, SG_VERDICT_PASS);
    ins[1] = EXIT_I();
    expect_verify(ins, 2u, 0u, SG_VERIFY_ERR_OPCODE, "unknown ALU operation");

    /* Unknown jump operation: 0xe0 is not one of the documented JMP ops.
     * (Every 3-bit class value is named in sg_abi.h, so "unknown opcode/class"
     * can only mean an unassigned operation inside a class.) */
    ins[0] = OP(SG_BPF_JMP, 0xe0u, SG_BPF_SRC_K, 2u, 0u, 0, 0);
    ins[1] = EXIT_I();
    expect_verify(ins, 2u, 0u, SG_VERIFY_ERR_OPCODE, "JMP op 0xe0");

    /* A class that is not one of the eight documented values is impossible by
     * construction (the mask is 3 bits), so LD with an unknown size is the
     * remaining "unknown opcode" family. */
    /* LD with neither IMM nor MEM set: an unassigned load form. */
    ins[0] = OP(SG_BPF_LD, 0x00u, SG_BPF_SRC_K, 0u, 0u, 0, 0);
    ins[1] = EXIT_I();
    expect_verify(ins, 2u, 0u, SG_VERIFY_ERR_OPCODE, "bare LD without a size");

    /* dst register 11 (r0..r10 only). */
    ins[0] = ALU_K(SG_BPF_OP_MOV, 11u, SG_VERDICT_PASS);
    ins[1] = EXIT_I();
    expect_verify(ins, 2u, 0u, SG_VERIFY_ERR_REG, "dst register 11");

    /* src register 12. */
    ins[0] = ALU_X(SG_BPF_OP_MOV, 0u, 12u);
    ins[1] = EXIT_I();
    expect_verify(ins, 2u, 0u, SG_VERIFY_ERR_REG, "src register 12");

    /* Jump past the end of the program. */
    ins[0] = JMP_I(SG_BPF_JA, 0u, 5, 0);
    ins[1] = EXIT_I();
    expect_verify(ins, 2u, 0u, SG_VERIFY_ERR_TARGET, "jump past end");

    /* Backward jump (no loops). */
    ins[0] = ALU_K(SG_BPF_OP_MOV, 0u, SG_VERDICT_PASS);
    ins[1] = JMP_I(SG_BPF_JA, 0u, -2, 0);
    ins[2] = EXIT_I();
    expect_verify(ins, 3u, 0u, SG_VERIFY_ERR_BACKWARD, "backward jump");

    /* Last instruction is not EXIT. */
    ins[0] = ALU_K(SG_BPF_OP_MOV, 0u, SG_VERDICT_PASS);
    ins[1] = ALU_K(SG_BPF_OP_ADD, 0u, 1);
    expect_verify(ins, 2u, 0u, SG_VERIFY_ERR_NOEXIT, "last insn not EXIT");

    /* Unreachable instruction after EXIT. */
    ins[0] = ALU_K(SG_BPF_OP_MOV, 0u, SG_VERDICT_PASS);
    ins[1] = EXIT_I();
    ins[2] = ALU_K(SG_BPF_OP_MOV, 0u, SG_VERDICT_BLOCK);
    ins[3] = EXIT_I();
    expect_verify(ins, 4u, 0u, SG_VERIFY_ERR_REACH, "unreachable after EXIT");

    /* Store into the immutable frame context (r1). */
    /* STX W [r1+8], r2  — a store whose address register is the frame. */
    ins[0] = STORE_CTX(SG_BPF_W, 2u, SG_CTX_OFF_DATA);
    ins[1] = EXIT_I();
    expect_verify(ins, 2u, 0u, SG_VERIFY_ERR_WRITE_CTX, "STX into r1");

    /* Stack offset -520 is outside [-512, -1]. */
    ins[0] = STORE_STACK(SG_BPF_DW, 2u, -520);
    ins[1] = EXIT_I();
    expect_verify(ins, 2u, 0u, SG_VERIFY_ERR_STACK, "stack offset -520");

    /* Unaligned DW stack access: [r10-4] is 4-byte aligned, not 8. */
    ins[0] = STORE_STACK(SG_BPF_DW, 2u, -4);
    ins[1] = EXIT_I();
    expect_verify(ins, 2u, 0u, SG_VERIFY_ERR_STACK, "unaligned DW stack access");

    /* CALL to an unregistered helper id. 3 is above the highest registered
     * helper now that 2 is SG_HELPER_INGRESS (C7). */
    ins[0] = CALL_I(3);
    ins[1] = EXIT_I();
    expect_verify(ins, 2u, 0u, SG_VERIFY_ERR_HELPER, "CALL imm=3");

    /* Division by an immediate zero. */
    ins[0] = ALU_K(SG_BPF_OP_DIV, 0u, 0);
    ins[1] = EXIT_I();
    expect_verify(ins, 2u, 0u, SG_VERIFY_ERR_DIVZERO, "div by immediate 0");

    /* ...and modulo by an immediate zero. */
    ins[0] = ALU_K(SG_BPF_OP_MOD, 0u, 0);
    ins[1] = EXIT_I();
    expect_verify(ins, 2u, 0u, SG_VERIFY_ERR_DIVZERO, "mod by immediate 0");

    /* Shift count >= 64. */
    ins[0] = ALU_K(SG_BPF_OP_LSH, 0u, 64);
    ins[1] = EXIT_I();
    expect_verify(ins, 2u, 0u, SG_VERIFY_ERR_SHIFT, "lsh by 64");

    /* No frame read at all: grant rule. */
    ins[0] = ALU_K(SG_BPF_OP_MOV, 0u, SG_VERDICT_PASS);
    ins[1] = EXIT_I();
    expect_verify(ins, 2u, 0u, SG_VERIFY_ERR_GRANT, "no frame read");

    /* A CALL satisfies the grant even without an explicit load. */
    ins[0] = CALL_I((int)SG_HELPER_UNKNOWN_ID);
    ins[1] = EXIT_I();
    expect_verify(ins, 2u, 0u, SG_VERIFY_OK, "CALL helper 0 satisfies grant");

    /* A read-only LDX from [r10-N] is not a frame read either. */
    ins[0] = LOAD_STACK(SG_BPF_DW, 2u, -8);
    ins[1] = EXIT_I();
    expect_verify(ins, 2u, 0u, SG_VERIFY_ERR_GRANT, "stack-only read is no grant");

    /* Reading the context makes the same program legal. */
    ins[0] = LOAD_CTX(SG_BPF_DW, 2u, SG_CTX_OFF_DATA);
    ins[1] = ALU_K(SG_BPF_OP_MOV, 0u, SG_VERDICT_PASS);
    ins[2] = EXIT_I();
    expect_verify(ins, 3u, 0u, SG_VERIFY_OK, "ctx load satisfies grant");
}

/* ------------------------------------------------------------------------- */
/* Stage 3: sg_vm_exec                                                        */
/* ------------------------------------------------------------------------- */

static void test_exec_torque_guard(void)
{
    blob_t bl;
    sg_program_t prog;
    sg_can_frame_t f;
    sg_vm_result_t r1;
    sg_vm_result_t r2;

    torque_guard_image(&bl);
    CHECK_EQ_INT(sg_program_load(bl.b, bl.n, &prog), SG_LOAD_OK);
    CHECK_EQ_INT(sg_program_verify(&prog), SG_VERIFY_OK);

    /* Over the limit: data[0..1] = 2100 > 2000 -> BLOCK via rule 2.
     *
     * Attribution follows the CONDITIONAL edge that fired (CONTRACTS §5), not
     * the trailing EXIT: insn 1 is the `jgt` whose target is the block arm, and
     * rule_start[] = {0, 4} puts insn 1 inside rule 1. The rule id therefore
     * names the deciding test, which is what an incident report needs. */
    frame_set_u16(&f, SG_CAN_ID_STEERING, 2100u);
    memset(&r1, 0xff, sizeof r1);
    memset(&r2, 0xff, sizeof r2);
    CHECK_EQ_INT(sg_vm_exec(&prog, &f, &r1), 0);
    CHECK_EQ_INT(r1.verdict, SG_VERDICT_BLOCK);
    CHECK_EQ_INT(r1.rule, 1u);
    CHECK_EQ_INT(r1.insn_used, 4u);
    CHECK_EQ_INT(r1.fault_code, SG_VM_FAULT_NONE);

    /* Determinism: the same (program, frame) pair yields identical results. */
    CHECK_EQ_INT(sg_vm_exec(&prog, &f, &r2), 0);
    CHECK_EQ_INT(r2.verdict, r1.verdict);
    CHECK_EQ_INT(r2.rule, r1.rule);
    CHECK_EQ_INT(r2.insn_used, r1.insn_used);
    CHECK_EQ_INT(r2.fault_code, r1.fault_code);

    /* Exactly at the limit is not "over": 2000 -> PASS, and a PASS carries no
     * rule because nothing fired. */
    frame_set_u16(&f, SG_CAN_ID_STEERING, SG_STEER_TORQUE_LIMIT);
    CHECK_EQ_INT(sg_vm_exec(&prog, &f, &r1), 0);
    CHECK_EQ_INT(r1.verdict, SG_VERDICT_PASS);
    CHECK_EQ_INT(r1.rule, 0u);
    CHECK_EQ_INT(r1.insn_used, 4u);
    CHECK_EQ_INT(r1.fault_code, SG_VM_FAULT_NONE);

    /* One over the limit -> BLOCK again. */
    frame_set_u16(&f, SG_CAN_ID_STEERING, SG_STEER_TORQUE_LIMIT + 1u);
    CHECK_EQ_INT(sg_vm_exec(&prog, &f, &r1), 0);
    CHECK_EQ_INT(r1.verdict, SG_VERDICT_BLOCK);
    CHECK_EQ_INT(r1.rule, 1u);

    /* Zero torque -> PASS. */
    frame_set_u16(&f, SG_CAN_ID_STEERING, 0u);
    CHECK_EQ_INT(sg_vm_exec(&prog, &f, &r1), 0);
    CHECK_EQ_INT(r1.verdict, SG_VERDICT_PASS);
    CHECK_EQ_INT(r1.rule, 0u);

    /* A frame with dlc < 2 must still be handled (zero-padded read). */
    frame_set(&f, SG_CAN_ID_STEERING, 1u, NULL);
    CHECK_EQ_INT(sg_vm_exec(&prog, &f, &r1), 0);
    CHECK_EQ_INT(r1.verdict, SG_VERDICT_PASS);

    /* Maximum torque value 0xffff is a budget-respecting BLOCK. */
    frame_set_u16(&f, SG_CAN_ID_STEERING, 0xffffu);
    CHECK_EQ_INT(sg_vm_exec(&prog, &f, &r1), 0);
    CHECK_EQ_INT(r1.verdict, SG_VERDICT_BLOCK);
    CHECK_EQ_INT(r1.insn_used, 4u);
}

static void test_exec_budget(void)
{
    sg_bpf_insn_t ins[6];
    blob_t bl;
    sg_program_t prog;
    sg_can_frame_t f;

    ins[0] = LOAD_CTX(SG_BPF_H, 2u, SG_CTX_OFF_DATA);
    ins[1] = JMP_I(SG_BPF_JGT, 2u, 2, SG_STEER_TORQUE_LIMIT);
    ins[2] = ALU_K(SG_BPF_OP_MOV, 0u, SG_VERDICT_PASS);
    ins[3] = EXIT_I();
    ins[4] = ALU_K(SG_BPF_OP_MOV, 0u, SG_VERDICT_BLOCK);
    ins[5] = EXIT_I();
    frame_set_u16(&f, SG_CAN_ID_STEERING, 3000u);

    /* The executed path is exactly 4 instructions: budget 4 must be enough. */
    (void)blob_build_rules(&bl, ins, 6u, 4ul, 2u, 0u, 4u);
    CHECK_EQ_INT(sg_program_load(bl.b, bl.n, &prog), SG_LOAD_OK);
    CHECK_EQ_INT(sg_program_verify(&prog), SG_VERIFY_OK);
    {
        sg_vm_result_t r;
        CHECK_EQ_INT(sg_vm_exec(&prog, &f, &r), 0);
        CHECK_EQ_INT(r.verdict, SG_VERDICT_BLOCK);
        CHECK_EQ_INT(r.insn_used, 4u);
        CHECK_EQ_INT(r.fault_code, SG_VM_FAULT_NONE);
    }

    /* Budget 3 must exhaust, and a fault is never PASS. */
    (void)blob_build_rules(&bl, ins, 6u, 3ul, 2u, 0u, 4u);
    CHECK_EQ_INT(sg_program_load(bl.b, bl.n, &prog), SG_LOAD_OK);
    {
        sg_vm_result_t r;
        CHECK_EQ_INT(sg_vm_exec(&prog, &f, &r), 0);
        CHECK_EQ_INT(r.verdict, SG_VERDICT_FAULT);
        CHECK_EQ_INT(r.fault_code, SG_VM_FAULT_BUDGET);
        CHECK_EQ_INT(r.insn_used, 3u);
    }

    /* Budget 1 stops after the very first instruction. */
    (void)blob_build_rules(&bl, ins, 6u, 1ul, 2u, 0u, 4u);
    CHECK_EQ_INT(sg_program_load(bl.b, bl.n, &prog), SG_LOAD_OK);
    {
        sg_vm_result_t r;
        CHECK_EQ_INT(sg_vm_exec(&prog, &f, &r), 0);
        CHECK_EQ_INT(r.verdict, SG_VERDICT_FAULT);
        CHECK_EQ_INT(r.fault_code, SG_VM_FAULT_BUDGET);
    }
}

static void test_exec_divzero_runtime(void)
{
    sg_bpf_insn_t ins[5];
    blob_t bl;
    sg_program_t prog;
    sg_can_frame_t f;
    sg_vm_result_t r;
    unsigned char data[SG_CAN_MAX_DLC];

    /*
     * CONTRACTS §5 lists "ALU division by a runtime zero" as a *runtime*
     * fault, distinct from the verifier's "division/modulo by immediate 0".
     * That only exists if a register-source divisor is executable, so this
     * program is the minimal witness for the documented behaviour:
     *
     *   0 LDX H r2 = [r1+8]     the divisor, unknown at verify time
     *   1 JNE K r2, 0 -> 3      (a real policy would guard its divisor)
     *   2 MOV K r0 = 7
     *   3 DIV X r0, r2          -> SG_VM_FAULT_DIVZERO when r2 == 0
     *   4 EXIT
     *
     * If the engine refuses register-source ALU operations the runtime fault
     * is unreachable, and the contract's own wording cannot be satisfied --
     * which is exactly what the FAIL lines below report.
     */
    memset(data, 0, sizeof data);
    ins[0] = LOAD_CTX(SG_BPF_H, 2u, SG_CTX_OFF_DATA);
    ins[1] = JMP_I(SG_BPF_JNE, 2u, 2, 0);
    ins[2] = ALU_K(SG_BPF_OP_MOV, 0u, 7);
    ins[3] = ALU_X(SG_BPF_OP_DIV, 0u, 2u);
    ins[4] = EXIT_I();
    (void)blob_build(&bl, ins, 5u, 64ul, 1ul, NULL, 0u);
    CHECK_EQ_INT(sg_program_load(bl.b, bl.n, &prog), SG_LOAD_OK);
    CHECK_EQ_INT(sg_program_verify(&prog), SG_VERIFY_OK);

    /* Runtime zero divisor -> DIVZERO fault, never PASS (fail-closed). */
    frame_set(&f, SG_CAN_ID_THROTTLE, 8u, data);
    CHECK_EQ_INT(sg_vm_exec(&prog, &f, &r), 0);
    CHECK_EQ_INT(r.verdict, SG_VERDICT_FAULT);
    CHECK_EQ_INT(r.fault_code, SG_VM_FAULT_DIVZERO);

    /* 7 / 7 = 1 -> a legal BLOCK, proving the division path executes. */
    data[0] = 7u;
    frame_set(&f, SG_CAN_ID_THROTTLE, 8u, data);
    CHECK_EQ_INT(sg_vm_exec(&prog, &f, &r), 0);
    CHECK_EQ_INT(r.verdict, SG_VERDICT_BLOCK);
    CHECK_EQ_INT(r.fault_code, SG_VM_FAULT_NONE);

    /* 7 / 7 uses one operand value on both sides so the assertion does not
     * depend on which operand is the destination; the quotient is 1 -> BLOCK.
     * A divisor that yields a value outside {0,1} is covered by
     * test_exec_bad_return(), which sets r0 directly. */
}

static void test_exec_bad_return(void)
{
    sg_bpf_insn_t ins[3];
    blob_t bl;
    sg_program_t prog;
    sg_can_frame_t f;
    sg_vm_result_t r;

    /* r0 = 2 is outside {PASS, BLOCK}. */
    ins[0] = LOAD_CTX(SG_BPF_H, 2u, SG_CTX_OFF_DATA);
    ins[1] = ALU_K(SG_BPF_OP_MOV, 0u, 2);
    ins[2] = EXIT_I();
    (void)blob_build(&bl, ins, 3u, 64ul, 1ul, NULL, 0u);
    CHECK_EQ_INT(sg_program_load(bl.b, bl.n, &prog), SG_LOAD_OK);
    CHECK_EQ_INT(sg_program_verify(&prog), SG_VERIFY_OK);

    frame_set_u16(&f, SG_CAN_ID_STEERING, 0u);
    CHECK_EQ_INT(sg_vm_exec(&prog, &f, &r), 0);
    CHECK_EQ_INT(r.verdict, SG_VERDICT_FAULT);
    CHECK_EQ_INT(r.fault_code, SG_VM_FAULT_BADRETURN);

    /* r0 = 0xffffffff is also outside. */
    ins[1] = ALU_K(SG_BPF_OP_MOV, 0u, -1);
    (void)blob_build(&bl, ins, 3u, 64ul, 1ul, NULL, 0u);
    CHECK_EQ_INT(sg_program_load(bl.b, bl.n, &prog), SG_LOAD_OK);
    CHECK_EQ_INT(sg_vm_exec(&prog, &f, &r), 0);
    CHECK_EQ_INT(r.verdict, SG_VERDICT_FAULT);
    CHECK_EQ_INT(r.fault_code, SG_VM_FAULT_BADRETURN);
}

/* Helper 0 returns the can_id class of the frame under evaluation, so a
 * program that returns the helper result directly expresses the documented
 * SG_CAN_ID_CLASS_* values as verdicts/faults. */
static void test_exec_helper_unknown_id(void)
{
    sg_bpf_insn_t ins[2];
    blob_t bl;
    sg_program_t prog;
    sg_can_frame_t f;
    sg_vm_result_t r;

    ins[0] = CALL_I((int)SG_HELPER_UNKNOWN_ID);
    ins[1] = EXIT_I();
    (void)blob_build(&bl, ins, 2u, 64ul, 1ul, NULL, 0u);
    CHECK_EQ_INT(sg_program_load(bl.b, bl.n, &prog), SG_LOAD_OK);
    CHECK_EQ_INT(sg_program_verify(&prog), SG_VERIFY_OK);

    /* UNKNOWN -> 0 -> PASS; id 0 and the spoof id are both unknown. */
    frame_set(&f, 0u, 8u, NULL);
    CHECK_EQ_INT(sg_vm_exec(&prog, &f, &r), 0);
    CHECK_EQ_INT(r.verdict, SG_VERDICT_PASS);
    CHECK_EQ_INT(r.insn_used, 2u);
    CHECK_EQ_INT(r.fault_code, SG_VM_FAULT_NONE);

    frame_set(&f, SG_CAN_ID_SPOOF, 8u, NULL);
    CHECK_EQ_INT(sg_vm_exec(&prog, &f, &r), 0);
    CHECK_EQ_INT(r.verdict, SG_VERDICT_PASS);

    /* STEERING -> 1 -> BLOCK. */
    frame_set(&f, SG_CAN_ID_STEERING, 8u, NULL);
    CHECK_EQ_INT(sg_vm_exec(&prog, &f, &r), 0);
    CHECK_EQ_INT(r.verdict, SG_VERDICT_BLOCK);

    /* THROTTLE -> 2 and TELEMETRY -> 3 are not legal verdicts, so a program
     * that returns them raw must fault rather than silently pass. */
    frame_set(&f, SG_CAN_ID_THROTTLE, 8u, NULL);
    CHECK_EQ_INT(sg_vm_exec(&prog, &f, &r), 0);
    CHECK_EQ_INT(r.verdict, SG_VERDICT_FAULT);
    CHECK_EQ_INT(r.fault_code, SG_VM_FAULT_BADRETURN);

    frame_set(&f, SG_CAN_ID_TELEMETRY, 8u, NULL);
    CHECK_EQ_INT(sg_vm_exec(&prog, &f, &r), 0);
    CHECK_EQ_INT(r.verdict, SG_VERDICT_FAULT);
    CHECK_EQ_INT(r.fault_code, SG_VM_FAULT_BADRETURN);
}

/* payload_u64(0) returns data[0..8) as a little-endian u64, zero padded past
 * dlc. A crafted frame whose first byte is 1 therefore produces exactly the
 * verdict BLOCK, and an all-zero frame produces PASS. */
static void test_exec_helper_payload_u64(void)
{
    sg_bpf_insn_t ins[3];
    blob_t bl;
    sg_program_t prog;
    sg_can_frame_t f;
    sg_vm_result_t r;
    unsigned char data[SG_CAN_MAX_DLC];

    ins[0] = ALU_K(SG_BPF_OP_MOV, 1u, 0);   /* helper argument: offset 0 */
    ins[1] = CALL_I((int)SG_HELPER_PAYLOAD_U64);
    ins[2] = EXIT_I();
    (void)blob_build(&bl, ins, 3u, 64ul, 1ul, NULL, 0u);
    CHECK_EQ_INT(sg_program_load(bl.b, bl.n, &prog), SG_LOAD_OK);
    CHECK_EQ_INT(sg_program_verify(&prog), SG_VERIFY_OK);

    memset(data, 0, sizeof data);
    frame_set(&f, SG_CAN_ID_THROTTLE, 8u, data);
    CHECK_EQ_INT(sg_vm_exec(&prog, &f, &r), 0);
    CHECK_EQ_INT(r.verdict, SG_VERDICT_PASS);
    CHECK_EQ_INT(r.fault_code, SG_VM_FAULT_NONE);

    data[0] = 1u;
    frame_set(&f, SG_CAN_ID_THROTTLE, 8u, data);
    CHECK_EQ_INT(sg_vm_exec(&prog, &f, &r), 0);
    CHECK_EQ_INT(r.verdict, SG_VERDICT_BLOCK);

    /* Zero padding past dlc: a 1-byte frame whose data[0] is 1 still yields
     * the u64 value 1, so the verdict is BLOCK, not a context fault. */
    data[0] = 1u;
    frame_set(&f, SG_CAN_ID_THROTTLE, 1u, data);
    CHECK_EQ_INT(sg_vm_exec(&prog, &f, &r), 0);
    CHECK_EQ_INT(r.verdict, SG_VERDICT_BLOCK);

    /* A payload byte outside the low 8 bits makes the raw u64 an illegal
     * verdict, which must fault. */
    data[0] = 0u;
    data[1] = 0x01u;
    frame_set(&f, SG_CAN_ID_THROTTLE, 8u, data);
    CHECK_EQ_INT(sg_vm_exec(&prog, &f, &r), 0);
    CHECK_EQ_INT(r.verdict, SG_VERDICT_FAULT);
    CHECK_EQ_INT(r.fault_code, SG_VM_FAULT_BADRETURN);
}

/* ------------------------------------------------------------------------- */
/* Classification, hashing and rule mapping                                   */
/* ------------------------------------------------------------------------- */

static void test_can_id_class(void)
{
    CHECK_EQ_INT(sg_can_id_class(SG_CAN_ID_STEERING), SG_CAN_ID_CLASS_STEERING);
    CHECK_EQ_INT(sg_can_id_class(SG_CAN_ID_THROTTLE), SG_CAN_ID_CLASS_THROTTLE);
    CHECK_EQ_INT(sg_can_id_class(SG_CAN_ID_TELEMETRY), SG_CAN_ID_CLASS_TELEMETRY);
    CHECK_EQ_INT(sg_can_id_class(SG_CAN_ID_SPOOF), SG_CAN_ID_CLASS_UNKNOWN);
    /* Anything outside the synthetic DBC is unknown. */
    CHECK_EQ_INT(sg_can_id_class(0u), SG_CAN_ID_CLASS_UNKNOWN);
    CHECK_EQ_INT(sg_can_id_class(0x1fffffffu), SG_CAN_ID_CLASS_UNKNOWN);
    CHECK_EQ_INT(sg_can_id_class(SG_CAN_ID_STEERING + 1u),
                 SG_CAN_ID_CLASS_UNKNOWN);
    /* The four classes are distinct. */
    CHECK(SG_CAN_ID_CLASS_STEERING != SG_CAN_ID_CLASS_THROTTLE);
    CHECK(SG_CAN_ID_CLASS_TELEMETRY != SG_CAN_ID_CLASS_STEERING);
    CHECK(SG_CAN_ID_CLASS_UNKNOWN != SG_CAN_ID_CLASS_TELEMETRY);
    /* Determinism. */
    CHECK_EQ_INT(sg_can_id_class(SG_CAN_ID_STEERING),
                 sg_can_id_class(SG_CAN_ID_STEERING));
}

static void test_policy_hash32(void)
{
    unsigned char insn_bytes[48];
    unsigned char sha[32];
    uint32_t want;
    uint32_t got;

    CHECK_EQ_INT(SG_T_DECODE(insn_bytes, TORQUE_GUARD_INSNS_HEX), 48u);
    sg_sha256(insn_bytes, 48u, sha);
    want = (uint32_t)sha[0] | ((uint32_t)sha[1] << 8) |
           ((uint32_t)sha[2] << 16) | ((uint32_t)sha[3] << 24);
    CHECK_EQ_INT(want, TORQUE_GUARD_POLICY_HASH32);

    got = sg_policy_hash32((const sg_bpf_insn_t *)(const void *)insn_bytes, 6u);
    CHECK_EQ_INT(got, want);
    /* Stable across calls. */
    CHECK_EQ_INT(sg_policy_hash32((const sg_bpf_insn_t *)(const void *)insn_bytes,
                                  6u),
                 got);
    /* The packaged blob advertises the same identity through the loader. */
    {
        blob_t bl;
        sg_program_t prog;
        torque_guard_image(&bl);
        CHECK_EQ_INT(sg_program_load(bl.b, bl.n, &prog), SG_LOAD_OK);
        CHECK_EQ_INT(prog.policy_hash, got);
    }
    /* A single flipped instruction byte must change the hash. */
    {
        unsigned char tweaked[48];
        uint32_t other;
        memcpy(tweaked, insn_bytes, 48u);
        tweaked[47] ^= 0x01u;
        other = sg_policy_hash32((const sg_bpf_insn_t *)(const void *)tweaked,
                                 6u);
        CHECK(other != got);
    }
}

static void test_rules_check(void)
{
    static const uint16_t good[2] = {0u, 4u};
    static const uint16_t unsorted[2] = {4u, 0u};
    static const uint16_t oob[2] = {0u, 6u};
    static const uint16_t dup[2] = {2u, 2u};

    CHECK_EQ_INT(sg_rules_check(good, 2u, 6u), SG_LOAD_OK);
    CHECK_EQ_INT(sg_rules_check(NULL, 0u, 6u), SG_LOAD_OK);
    CHECK_EQ_INT(sg_rules_check(unsorted, 2u, 6u), SG_LOAD_ERR_RULES);
    CHECK_EQ_INT(sg_rules_check(oob, 2u, 6u), SG_LOAD_ERR_RULES);
    CHECK_EQ_INT(sg_rules_check(dup, 2u, 6u), SG_LOAD_ERR_RULES);
    CHECK_EQ_INT(sg_rules_check(good, SG_MAX_RULES + 1u, 6u),
                 SG_LOAD_ERR_RULES);
}

static void test_rule_for_insn(void)
{
    blob_t bl;
    sg_program_t prog;

    torque_guard_image(&bl);
    CHECK_EQ_INT(sg_program_load(bl.b, bl.n, &prog), SG_LOAD_OK);
    CHECK_EQ_INT(sg_rule_for_insn(&prog, 0u), 1u);
    CHECK_EQ_INT(sg_rule_for_insn(&prog, 1u), 1u);
    CHECK_EQ_INT(sg_rule_for_insn(&prog, 2u), 1u);
    CHECK_EQ_INT(sg_rule_for_insn(&prog, 3u), 1u);
    CHECK_EQ_INT(sg_rule_for_insn(&prog, 4u), 2u);
    CHECK_EQ_INT(sg_rule_for_insn(&prog, 5u), 2u);
    /* One below the end still maps to the last rule; past the end is not a
     * question the engine can be asked (CONTRACTS §5 defines the mapping only
     * for executed indices), so no assertion is made there. */
    CHECK_EQ_INT(sg_rule_for_insn(&prog, 5u), 2u);

    /* Without any rule table every instruction maps to rule 0. */
    {
        sg_bpf_insn_t ins[2];
        ins[0] = LOAD_CTX(SG_BPF_H, 2u, SG_CTX_OFF_DATA);
        ins[1] = EXIT_I();
        (void)blob_build(&bl, ins, 2u, 16ul, 1ul, NULL, 0u);
        CHECK_EQ_INT(sg_program_load(bl.b, bl.n, &prog), SG_LOAD_OK);
        CHECK_EQ_INT(prog.hdr.rule_count, 0u);
        CHECK_EQ_INT(sg_rule_for_insn(&prog, 0u), 0u);
        CHECK_EQ_INT(sg_rule_for_insn(&prog, 1u), 0u);
    }
}

static void test_names_and_abi(void)
{
    int i;

    CHECK_EQ_INT(SG_ABI_VERSION, 1u);
    CHECK_EQ_INT(SG_HEADER_BYTES, 20u);
    CHECK_EQ_INT(sizeof(sg_bpf_insn_t), 8u);
    CHECK_EQ_INT(sizeof(sg_bpf_hdr_t), 20u);
    CHECK_EQ_INT(SG_BPF_REG_COUNT, 11u);
    CHECK_EQ_INT(SG_BPF_STACK_SIZE, 512u);
    CHECK_EQ_INT(SG_MAX_INSN_PER_INVOCATION, 4096u);
    CHECK_EQ_INT(SG_MAX_PROGRAM_INSNS, 1024u);
    CHECK_EQ_INT(SG_MAX_RULES, 32u);
    CHECK_EQ_INT(SG_HELPER_COUNT, 3u);   /* + SG_HELPER_INGRESS (C7) */
    CHECK_EQ_INT(SG_SIGBLOCK_BYTES, 46u);

    for (i = SG_LOAD_OK; i <= SG_LOAD_ERR_TRAILER; i++) {
        const char *n = sg_load_status_name(i);
        char detail[64];
        snprintf(detail, sizeof detail, "load status %d", i);
        CHECK_MSG(n != NULL && n[0] != '\0', detail);
    }
    for (i = SG_VERIFY_OK; i <= SG_VERIFY_ERR_DEPTH; i++) {
        const char *n = sg_verify_status_name(i);
        char detail[64];
        snprintf(detail, sizeof detail, "verify status %d", i);
        CHECK_MSG(n != NULL && n[0] != '\0', detail);
    }
    CHECK(sg_vm_fault_name(SG_VM_FAULT_NONE) != NULL);
    CHECK(sg_vm_fault_name(SG_VM_FAULT_BUDGET) != NULL);
    CHECK(sg_vm_fault_name(SG_VM_FAULT_STACK) != NULL);
    CHECK(sg_vm_fault_name(SG_VM_FAULT_CTX) != NULL);
    CHECK(sg_vm_fault_name(SG_VM_FAULT_OPCODE) != NULL);
    CHECK(sg_vm_fault_name(SG_VM_FAULT_DIVZERO) != NULL);
    CHECK(sg_vm_fault_name(SG_VM_FAULT_BADRETURN) != NULL);
    CHECK(sg_vm_fault_name(SG_VM_FAULT_HELPER) != NULL);
    CHECK(sg_verdict_name(SG_VERDICT_PASS) != NULL);
    CHECK(sg_verdict_name(SG_VERDICT_BLOCK) != NULL);
    CHECK(sg_verdict_name(SG_VERDICT_FAULT) != NULL);
    /* Unknown inputs must still produce a non-NULL name. */
    CHECK(sg_load_status_name(999) != NULL);
    CHECK(sg_verify_status_name(999) != NULL);
    CHECK(sg_vm_fault_name(999u) != NULL);
    CHECK(sg_verdict_name(999u) != NULL);
}

/* The 46-byte trailer geometry: the last SG_SIGBLOCK_BYTES of the image. */
static void test_sigblock_geometry(void)
{
    blob_t bl;
    size_t t;

    torque_guard_image(&bl);
    t = blob_trailer_off(&bl);
    CHECK_EQ_INT(t, 72u);
    CHECK(memcmp(bl.b + t, SIGBLOCK_TAG, SG_SIGBLOCK_TAG_BYTES) == 0);
    CHECK_EQ_INT(bl.b[t + 8u], 1u);            /* trailer_version */
    CHECK_EQ_INT(sg_crc32(bl.b, bl.n - 4u), TORQUE_GUARD_CRC32);
    CHECK_EQ_INT(bl.n - 4u, 114u);
}

/* ------------------------------------------------------------------------- */
/* main                                                                       */
/* ------------------------------------------------------------------------- */

int main(int argc, char **argv)
{
    (void)argv;
    (void)argc;

    printf("== test_vm ==\n");

    test_load_accepts_canonical();
    test_load_rejections();
    test_verify_canonical();
    test_verify_fuel_bound();
    test_verify_rejections();
    test_exec_torque_guard();
    test_exec_budget();
    test_exec_divzero_runtime();
    test_exec_bad_return();
    test_exec_helper_unknown_id();
    test_exec_helper_payload_u64();
    test_can_id_class();
    test_policy_hash32();
    test_rules_check();
    test_rule_for_insn();
    test_names_and_abi();
    test_sigblock_geometry();

    return sg_t_finish("vm");
}
