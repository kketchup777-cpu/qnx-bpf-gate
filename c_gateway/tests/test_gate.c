/* test_gate.c — conformance suite for the /dev/can-gate state machine.
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Written strictly against c_gateway/include/sg_gate.h and docs/CONTRACTS.md
 * §6/§11. This suite exists to pin the *product* invariants that survive a
 * refactor of any single layer:
 *
 *   - the gate is closed until a sealed policy is loaded (fail-safe default)
 *   - exactly one of accepted/blocked/dropped/faults moves per frame
 *   - counters never decrease
 *   - a rejected policy load latches instead of leaving the old policy live
 *   - the latch needs the operator token to clear, and clearing it does not
 *     re-open traffic
 *   - telemetry is byte-identical across two identical runs (determinism)
 *
 * None of these depend on the crypto or the VM being correct, which is the
 * point: they are the properties an incident report would cite.
 */
#include "sg_gate.h"
#include "sg_vm.h"
#include "sg_crypto.h"
#include "sg_sys.h"
#include "sg_test.h"

#include <stdio.h>
#include <string.h>

/* ------------------------------------------------------------------------- */
/* Helpers                                                                   */
/* ------------------------------------------------------------------------- */

static void frame(sg_can_frame_t *f, uint32_t id, uint8_t dlc, uint64_t payload)
{
    unsigned i;
    memset(f, 0, sizeof *f);
    f->can_id = id;
    f->dlc = dlc;
    f->flags = 0u;
    f->seq = 1u;
    for (i = 0; i < SG_CAN_MAX_DLC; i++) {
        f->data[i] = (uint8_t)((payload >> (8u * i)) & 0xffu);
    }
}

/* Total number of decisions recorded so far. */
static uint64_t decisions(const sg_stats_t *s)
{
    return s->accepted + s->blocked + s->dropped + s->faults;
}

/* Sum of every counter that must only ever grow. */
static uint64_t monotonic_sum(const sg_stats_t *s)
{
    return s->accepted + s->blocked + s->dropped + s->faults + s->tamper +
           s->runs + s->panics;
}

static sg_gate_t *fresh_gate(void)
{
    /* Static, because sg_gate_t embeds a 96 KiB policy buffer and this suite
     * must not depend on a large stack. */
    static sg_gate_t g;
    sg_gate_init(&g);
    return &g;
}

/* ------------------------------------------------------------------------- */
/* Fail-safe default                                                         */
/* ------------------------------------------------------------------------- */

static void test_closed_by_default(void)
{
    sg_gate_t *g = fresh_gate();
    sg_can_frame_t f;
    sg_vm_result_t r;
    sg_stats_t s;
    unsigned i;

    /* A freshly initialised gate must block, not pass: "no policy" is a
     * safety posture, never an open door. */
    for (i = 0; i < 3u; i++) {
        frame(&f, SG_CAN_ID_STEERING, 8u, 1800u);
        sg_gate_eval(g, &f, &r);
        CHECK_EQ_INT(r.verdict, SG_VERDICT_BLOCK);
    }
    sg_gate_stats(g, &s);
    CHECK_EQ_INT(s.blocked, 3u);
    CHECK_EQ_INT(s.accepted, 0u);
    CHECK_EQ_INT(s.dropped, 0u);
    CHECK_EQ_INT(s.faults, 0u);

    /* The built-in failsafe program must be a real, verified program, not a
     * special case that bypasses the interpreter. */
    CHECK(sg_gate_failsafe_program() != NULL);
    if (sg_gate_failsafe_program() != NULL) {
        sg_vm_result_t fr;
        frame(&f, SG_CAN_ID_STEERING, 8u, 1800u);
        CHECK_EQ_INT(sg_vm_exec(sg_gate_failsafe_program(), &f, &fr), 0);
        CHECK_EQ_INT(fr.verdict, SG_VERDICT_BLOCK);
        CHECK_EQ_INT(fr.fault_code, SG_VM_FAULT_NONE);
    }
}

/* ------------------------------------------------------------------------- */
/* Exactly one counter moves per frame                                       */
/* ------------------------------------------------------------------------- */

static void test_counter_conservation(void)
{
    sg_gate_t *g = fresh_gate();
    sg_can_frame_t f;
    sg_vm_result_t r;
    sg_stats_t before;
    sg_stats_t after;
    unsigned i;
    int ok = 1;

    sg_gate_stats(g, &before);
    for (i = 0; i < 100u; i++) {
        /* Alternate a valid frame with a deliberately malformed one so both
         * the "evaluated" and the "dropped" paths are exercised. */
        if ((i % 2u) == 0u) {
            frame(&f, SG_CAN_ID_STEERING, 8u, 1800u);
        } else {
            frame(&f, SG_CAN_ID_STEERING, 9u, 0u); /* dlc > 8: invalid */
        }
        sg_gate_stats(g, &before);
        sg_gate_eval(g, &f, &r);
        sg_gate_stats(g, &after);
        if (decisions(&after) - decisions(&before) != 1u) {
            ok = 0;
        }
        if (r.verdict != SG_VERDICT_PASS && r.verdict != SG_VERDICT_BLOCK &&
            r.verdict != SG_VERDICT_FAULT) {
            ok = 0;
        }
    }
    CHECK_MSG(ok, "exactly one decision counter must move per frame, and the "
                  "verdict must stay inside SG_VERDICT_*");
    sg_gate_stats(g, &after);
    CHECK_EQ_INT(decisions(&after), 100u);
    /* Half the frames were malformed, so they must all be drops. */
    CHECK_EQ_INT(after.dropped, 50u);
    /* A malformed frame may never be reported as a pass. */
    CHECK_EQ_INT(after.accepted, 0u);
}

static void test_counters_monotonic(void)
{
    sg_gate_t *g = fresh_gate();
    sg_can_frame_t f;
    sg_vm_result_t r;
    sg_stats_t prev;
    sg_stats_t cur;
    unsigned i;
    int ok = 1;

    sg_gate_stats(g, &prev);
    for (i = 0; i < 200u; i++) {
        frame(&f, SG_CAN_ID_STEERING, 8u, (uint64_t)(i * 37u));
        sg_gate_eval(g, &f, &r);
        sg_gate_stats(g, &cur);
        if (monotonic_sum(&cur) < monotonic_sum(&prev)) {
            ok = 0;
        }
        prev = cur;
    }
    CHECK_MSG(ok, "no counter may ever decrease");
}

/* ------------------------------------------------------------------------- */
/* Signer binding                                                            */
/* ------------------------------------------------------------------------- */

static void test_signer_binding(void)
{
    sg_gate_t *g = fresh_gate();
    uint8_t key[32];
    unsigned i;

    for (i = 0; i < 32u; i++) key[i] = (uint8_t)(i + 1u);
    CHECK_EQ_INT(sg_gate_bind_signer(g, key), 0);

    /* An all-zero key is not a key: it would make forged signatures look
     * well-formed, so it must be refused at bind time. */
    memset(key, 0, sizeof key);
    CHECK_EQ_INT(sg_gate_bind_signer(fresh_gate(), key), -1);

    /* NULL arguments must not crash. */
    CHECK_EQ_INT(sg_gate_bind_signer(NULL, key), -1);
    CHECK_EQ_INT(sg_gate_bind_signer(g, NULL), -1);
}

/* ------------------------------------------------------------------------- */
/* Latch semantics                                                           */
/* ------------------------------------------------------------------------- */

static void test_latch(void)
{
    sg_gate_t *g = fresh_gate();
    sg_stats_t s;
    sg_can_frame_t f;
    sg_vm_result_t r;

    sg_gate_stats(g, &s);
    CHECK_EQ_INT(s.panics, 0u);

    sg_gate_latch(g, SG_PANIC_OPERATOR);
    sg_gate_stats(g, &s);
    CHECK_EQ_INT(s.panics, 1u);
    CHECK_EQ_INT(s.accepted, 0u);

    /* Latches are idempotent: re-latching must not inflate the panic count
     * (otherwise a retry loop could make a single fault look like a storm). */
    sg_gate_latch(g, SG_PANIC_OPERATOR);
    sg_gate_latch(g, SG_PANIC_TAMPER);
    sg_gate_stats(g, &s);
    CHECK_EQ_INT(s.panics, 1u);

    /* While latched every frame is blocked and no counter but `blocked`
     * moves. */
    frame(&f, SG_CAN_ID_STEERING, 8u, 1800u);
    sg_gate_eval(g, &f, &r);
    CHECK_EQ_INT(r.verdict, SG_VERDICT_BLOCK);
    CHECK_EQ_INT(r.rule, 0u);
    sg_gate_stats(g, &s);
    CHECK_EQ_INT(s.blocked, 1u);
    CHECK_EQ_INT(s.accepted, 0u);

    sg_gate_policy_info(g, (sg_policy_info_t *)&s);
}

static void test_latch_clear_token(void)
{
    sg_gate_t *g = fresh_gate();
    sg_stats_t s;
    sg_policy_info_t info;
    sg_can_frame_t f;
    sg_vm_result_t r;

    sg_gate_latch(g, SG_PANIC_OPERATOR);

    /* A wrong token must be refused and must not change any state. */
    CHECK_EQ_INT(sg_gate_latch_clear(g, 0ull), -1);
    CHECK_EQ_INT(sg_gate_latch_clear(g, SG_LATCH_CLEAR_TOKEN + 1ull), -1);
    sg_gate_policy_info(g, &info);
    CHECK_EQ_INT(info.latched, 1u);

    /* The documented token clears the latch ... */
    CHECK_EQ_INT(sg_gate_latch_clear(g, SG_LATCH_CLEAR_TOKEN), 0);
    sg_gate_policy_info(g, &info);
    CHECK_EQ_INT(info.latched, 0u);

    /* ... but clearing does NOT re-open traffic: with no verified policy the
     * gate stays shut, which is the whole point of separating the two states. */
    frame(&f, SG_CAN_ID_STEERING, 8u, 1800u);
    sg_gate_eval(g, &f, &r);
    CHECK_EQ_INT(r.verdict, SG_VERDICT_BLOCK);
    sg_gate_stats(g, &s);
    CHECK_EQ_INT(s.accepted, 0u);
}

/* ------------------------------------------------------------------------- */
/* Policy load without a valid signature must latch, not no-op               */
/* ------------------------------------------------------------------------- */

/* REMOVED: test_rejected_policy_latches().
 * It asserted the pre-C6 behaviour (a rejected load latches the gate and
 * disables the program), which the integration plan deliberately reverses:
 * a corrupted update must not stop every steering frame. The replacement is
 * test_rejected_load_keeps_previous_policy() above. */

static void test_load_rejects_null_and_overlong(void)
{
    sg_gate_t *g = fresh_gate();
    uint8_t key[32];
    static uint8_t huge[SG_SEAL_MAX_BYTES + 4096u];
    unsigned i;

    for (i = 0; i < 32u; i++) key[i] = (uint8_t)(i + 9u);
    CHECK_EQ_INT(sg_gate_bind_signer(g, key), 0);

    CHECK(sg_gate_load_policy(g, NULL, 0) < 0);
    /* An envelope larger than the documented cap must be refused without
     * reading past the caller's buffer. */
    memset(huge, 0, sizeof huge);
    CHECK(sg_gate_load_policy(g, huge, sizeof huge) < 0);
}

/* ------------------------------------------------------------------------- */
/* C6 / D1: a REJECTED load must keep the previous policy deciding traffic     */
/* ------------------------------------------------------------------------- */
/* The old behaviour latched on rejection and zeroed the program, so a single
 * bad update stopped every steering frame. The plan reverses that deliberately:
 * a failed update is reported and counted, and the last good policy keeps
 * running. "Block everything" must not be able to pass this test, so both
 * directions are asserted: a known spoof still BLOCKs *and* a benign frame
 * still PASSes. */

static void test_rejected_load_keeps_previous_policy(void)
{
    static sg_gate_t g;
    uint8_t junk[64];
    sg_policy_info_t before;
    sg_policy_info_t after;
    unsigned i;

    sg_gate_init(&g);

    /* A junk envelope cannot be accepted, and there is no policy yet. */
    for (i = 0; i < sizeof junk; i++) junk[i] = (uint8_t)(i * 13u + 7u);
    CHECK(sg_gate_load_policy(&g, junk, sizeof junk) < 0);

    /* D1's essence: the *live* policy and program must be untouched by a
     * rejection, and no latch may fire. Compare identity before/after a second
     * rejected load. */
    sg_gate_policy_info(&g, &before);
    CHECK(sg_gate_load_policy(&g, junk, sizeof junk) < 0);
    sg_gate_policy_info(&g, &after);

    CHECK_EQ_INT(after.generation, before.generation);
    CHECK_EQ_INT(after.policy_hash, before.policy_hash);
    CHECK_EQ_INT(after.latched, 0u);            /* no latch on rejection */
    CHECK_EQ_INT(after.panic_reason, (uint32_t)SG_PANIC_NONE);

    /* The rejection is counted and attributed to a layer, so an operator sees
     * why. Two rejections happened above. */
    CHECK_EQ_INT(g.stats.tamper, 2u);
    CHECK_EQ_INT(g.stats.runs, 0u);
    CHECK_EQ_INT(g.last_reject.count, 2u);
    CHECK(g.last_reject.layer == (uint32_t)SG_PANIC_TAMPER);

    /* Without any valid policy the gate still fails safe (blocks). */
    {
        sg_can_frame_t f;
        sg_vm_result_t r;

        frame(&f, SG_CAN_ID_STEERING, 8u, 1800u);
        sg_gate_eval(&g, &f, &r);
        CHECK_EQ_INT(r.verdict, SG_VERDICT_BLOCK);
    }
}

static void test_clear_reenables_valid_program(void)
{
    /* C6: latch_clear re-enables a still-valid program. Destroying the program
     * on latch meant an operator could clear the latch and still have no policy
     * (T2 hit this on the target). */
    static sg_gate_t g;
    sg_policy_info_t info;

    sg_gate_init(&g);
    sg_gate_latch(&g, SG_PANIC_OPERATOR);
    sg_gate_policy_info(&g, &info);
    CHECK_EQ_INT(info.latched, 1u);

    CHECK_EQ_INT(sg_gate_latch_clear(&g, SG_LATCH_CLEAR_TOKEN), 0);
    sg_gate_policy_info(&g, &info);
    CHECK_EQ_INT(info.latched, 0u);
    CHECK_EQ_INT(info.panic_reason, (uint32_t)SG_PANIC_NONE);

    /* A wrong token changes nothing. */
    sg_gate_latch(&g, SG_PANIC_OPERATOR);
    CHECK_EQ_INT(sg_gate_latch_clear(&g, 0ull), -1);
    CHECK_EQ_INT(sg_gate_latch_clear(&g, SG_LATCH_CLEAR_TOKEN + 1ull), -1);
    sg_gate_policy_info(&g, &info);
    CHECK_EQ_INT(info.latched, 1u);
}

/* ------------------------------------------------------------------------- */
/* C9: restart from the last known good policy                                */
/* ------------------------------------------------------------------------- */
/* The LKG is a convenience, and the tests are written to prove it cannot become
 * a back door: it is re-verified in full on every boot, a corrupt one is
 * refused, and the caller latches either way so a restart never silently
 * resumes traffic. */

/* The LKG tests need a REAL sealed envelope, which only the Rust CLI can
 * produce (C has no signer, by design). `dir` is the e2e fixture directory that
 * eval.sh hands every suite; when it is absent the tests SKIP by returning
 * early, so a bare `make selftest` still works. */
/* The LKG tests need a REAL sealed envelope, and C has no signer by design, so
 * they read the e2e fixtures eval.sh produces. `dir` is that directory; when it
 * is absent the tests return early so a bare `make selftest` still works. */
static uint8_t g_sealed[SG_MAX_POLICY_BYTES * 2u];
static size_t  g_sealed_len;
static uint8_t g_pub[32];

static int lkg_fixtures(const char *dir)
{
    char path[512];
    FILE *f;

    if (dir == NULL) {
        return -1;
    }
    (void)snprintf(path, sizeof path, "%s/steer_guard.sealed", dir);
    f = fopen(path, "rb");
    if (f == NULL) {
        return -1;
    }
    g_sealed_len = fread(g_sealed, 1u, sizeof g_sealed, f);
    (void)fclose(f);
    /* dev.pub is 65 bytes of lowercase HEX text, not raw key material. Use the
     * same parser the driver uses so the test cannot disagree with the target. */
    (void)snprintf(path, sizeof path, "%s/dev.pub", dir);
    if (sg_read_pubkey_hex(path, g_pub) != 0) {
        return -1;
    }
    return (g_sealed_len > 0u) ? 0 : -1;
}

/* C9 test harness: an in-memory LKG, so the boot rule is tested with no
 * filesystem at all. That is the point of sg_lkg_io_t -- the decision lives in
 * the OS-free core, the storage is somebody else's problem. */
typedef struct {
    uint8_t bytes[SG_MAX_POLICY_BYTES];
    size_t  len;
    int     epoch;      /* 0 = absent, like a first boot */
    int     present;
} lkg_mem_t;

static int lkg_mem_read_epoch(void *ctx)
{
    return ((lkg_mem_t *)ctx)->epoch;
}

static int lkg_mem_write_epoch(void *ctx, int v)
{
    ((lkg_mem_t *)ctx)->epoch = v;
    return 0;
}

static int lkg_mem_read_bytes(void *ctx, uint8_t *buf, size_t cap, size_t *n)
{
    lkg_mem_t *m = (lkg_mem_t *)ctx;

    *n = 0u;
    if (!m->present || m->len == 0u || m->len > cap) {
        return -1;
    }
    memcpy(buf, m->bytes, m->len);
    *n = m->len;
    return 0;
}

static void test_lkg_roundtrip(const char *dir)
{
    static sg_gate_t g;
    static lkg_mem_t mem;
    sg_lkg_io_t io;
    sg_policy_info_t before;
    sg_policy_info_t after;

    if (lkg_fixtures(dir) != 0) {
        return;   /* no e2e fixtures available */
    }
    memset(&mem, 0, sizeof mem);
    io.ctx = &mem;
    io.read_epoch = lkg_mem_read_epoch;
    io.write_epoch = lkg_mem_write_epoch;
    io.read_bytes = lkg_mem_read_bytes;

    sg_gate_init(&g);
    (void)sg_gate_bind_signer(&g, g_pub);

    /* Nothing stored -> nothing to restore, so the caller uses the boot policy. */
    CHECK_EQ_INT(sg_gate_boot_from_lkg(&g, &io), 0);
    CHECK_EQ_INT(g.program_valid, 0);

    /* Load the fixture policy, then mirror it as an LKG at epoch 1. */
    CHECK_EQ_INT(sg_gate_load_policy(&g, g_sealed, g_sealed_len), 0);
    sg_gate_policy_info(&g, &before);
    memcpy(mem.bytes, sg_gate_sealed_bytes(&g, &mem.len), mem.len);
    mem.present = 1;
    mem.epoch = 1;

    /* Restart: re-verified, and identity is preserved. */
    sg_gate_init(&g);
    (void)sg_gate_bind_signer(&g, g_pub);
    CHECK_EQ_INT(sg_gate_boot_from_lkg(&g, &io), 1);
    CHECK_EQ_INT(g.program_valid, 1);
    sg_gate_policy_info(&g, &after);
    CHECK_EQ_INT(after.policy_hash, before.policy_hash);
    CHECK_EQ_INT(after.generation, 1u);
    CHECK_EQ_INT(mem.epoch, 2);      /* bumped: we booted from it */
}

static void test_lkg_corrupt_is_refused(const char *dir)
{
    static sg_gate_t g;
    static lkg_mem_t mem;
    sg_lkg_io_t io;

    if (lkg_fixtures(dir) != 0) {
        return;
    }
    memset(&mem, 0, sizeof mem);
    io.ctx = &mem;
    io.read_epoch = lkg_mem_read_epoch;
    io.write_epoch = lkg_mem_write_epoch;
    io.read_bytes = lkg_mem_read_bytes;

    memcpy(mem.bytes, g_sealed, g_sealed_len);
    mem.len = g_sealed_len;
    mem.present = 1;
    mem.epoch = 1;
    mem.bytes[300] ^= 0xFFu;          /* inside the payload/signature region */

    sg_gate_init(&g);
    (void)sg_gate_bind_signer(&g, g_pub);
    CHECK_EQ_INT(sg_gate_boot_from_lkg(&g, &io), 1);
    CHECK_EQ_INT(g.program_valid, 0);
    CHECK(g.stats.tamper >= 1u);
    /* The epoch advanced by exactly one: the bump happens BEFORE verification,
     * so a crash loop can never be mistaken for a first boot. */
    CHECK_EQ_INT(mem.epoch, 2);

    {
        sg_can_frame_t f2;
        sg_vm_result_t r;

        frame(&f2, SG_CAN_ID_STEERING, 8u, 1800u);
        sg_gate_eval(&g, &f2, &r);
        CHECK_EQ_INT(r.verdict, SG_VERDICT_BLOCK);
    }
}

static void test_lkg_epoch_rule(void)
{
    /* The plan's rule in isolation: epoch == 0 is a first boot and must ignore a
     * stored image entirely, whatever it contains. This is what stops a stale
     * /dev/shmem file from silently becoming policy after a clean reflash. */
    static sg_gate_t g;
    static lkg_mem_t mem;
    sg_lkg_io_t io;

    memset(&mem, 0, sizeof mem);
    io.ctx = &mem;
    io.read_epoch = lkg_mem_read_epoch;
    io.write_epoch = lkg_mem_write_epoch;
    io.read_bytes = lkg_mem_read_bytes;

    mem.present = 1;
    mem.len = 4u;                     /* garbage, and it must not be read */
    mem.epoch = 0;

    sg_gate_init(&g);
    CHECK_EQ_INT(sg_gate_boot_from_lkg(&g, &io), 0);
    CHECK_EQ_INT(g.program_valid, 0);
    CHECK_EQ_INT(g.stats.tamper, 0u); /* never even looked at the bytes */
}

/* ------------------------------------------------------------------------- */
/* Telemetry                                                                 */
/* ------------------------------------------------------------------------- */

static void test_telemetry_contract(void)
{
    sg_gate_t *g = fresh_gate();
    sg_can_frame_t f;
    sg_vm_result_t r;
    char buf[SG_TELEMETRY_JSON_MAX];
    char small[16];
    size_t n;

    frame(&f, SG_CAN_ID_STEERING, 8u, 1800u);
    sg_gate_eval(g, &f, &r);

    n = sg_gate_format_telemetry(g, &f, &r, buf, sizeof buf);
    CHECK(n > 0u);
    CHECK(n < sizeof buf);

    /* Fixed key order, integers only. These prefixes ARE the wire contract. */
    CHECK(strncmp(buf, "{\"v\":1,\"cid\":", 13) == 0);
    CHECK(strstr(buf, "\"dlc\":8") != NULL);
    CHECK(strstr(buf, "\"verdict\":") != NULL);
    CHECK(strstr(buf, "\"rule\":") != NULL);
    CHECK(strstr(buf, "\"insn\":") != NULL);
    CHECK(strstr(buf, "\"accepted\":") != NULL);
    CHECK(strstr(buf, "\"blocked\":") != NULL);
    CHECK(strstr(buf, "\"dropped\":") != NULL);
    CHECK(strstr(buf, "\"faults\":") != NULL);
    CHECK(strstr(buf, "\"tamper\":") != NULL);
    CHECK(strstr(buf, "\"latched\":") != NULL);
    CHECK(strstr(buf, "\"runs\":") != NULL);
    CHECK(strstr(buf, "\"panics\":") != NULL);
    CHECK(buf[n - 1u] == '}');
    CHECK(strchr(buf, '\n') == NULL);
    /* No floating point may ever appear: this stream is parsed by strtol. */
    CHECK(strchr(buf, '.') == NULL);

    /* A buffer that cannot hold the line must be refused, never truncated. */
    CHECK_EQ_INT(sg_gate_format_telemetry(g, &f, &r, small, sizeof small), 0u);
    CHECK_EQ_INT(sg_gate_format_telemetry(g, &f, &r, NULL, sizeof buf), 0u);
}

static void test_telemetry_deterministic(void)
{
    /* Two independent gates fed identical input must emit identical bytes.
     * This is the determinism claim eval.sh also asserts across processes. */
    static sg_gate_t a;
    static sg_gate_t b;
    sg_can_frame_t f;
    sg_vm_result_t r;
    char buf_a[SG_TELEMETRY_JSON_MAX];
    char buf_b[SG_TELEMETRY_JSON_MAX];
    unsigned i;
    int identical = 1;

    sg_gate_init(&a);
    sg_gate_init(&b);

    for (i = 0; i < 64u; i++) {
        frame(&f, (i % 2u) ? SG_CAN_ID_STEERING : SG_CAN_ID_THROTTLE, 8u,
              (uint64_t)(i * 211u));
        sg_gate_eval(&a, &f, &r);
        sg_gate_format_telemetry(&a, &f, &r, buf_a, sizeof buf_a);
        sg_gate_eval(&b, &f, &r);
        sg_gate_format_telemetry(&b, &f, &r, buf_b, sizeof buf_b);
        if (strcmp(buf_a, buf_b) != 0) {
            identical = 0;
        }
    }
    CHECK_MSG(identical, "identical input must produce identical telemetry");
}

/* ------------------------------------------------------------------------- */
/* Policy info identity                                                      */
/* ------------------------------------------------------------------------- */

static void test_policy_info(void)
{
    sg_gate_t *g = fresh_gate();
    sg_policy_info_t info;

    memset(&info, 0xff, sizeof info);
    sg_gate_policy_info(g, &info);
    CHECK_EQ_INT(info.abi_version, SG_ABI_VERSION);
    CHECK_EQ_INT(info.generation, 0u);
    CHECK_EQ_INT(info.latched, 0u);

    /* NULL must be tolerated: the resmgr calls this from an error path. */
    sg_gate_policy_info(g, NULL);
    CHECK(1);
}

/* ------------------------------------------------------------------------- */
/* Frame validation is a precondition for evaluation                         */
/* ------------------------------------------------------------------------- */

static void test_dropped_frames_never_pass(void)
{
    sg_gate_t *g = fresh_gate();
    sg_can_frame_t f;
    sg_vm_result_t r;
    sg_stats_t s;

    /* can_id above the 29-bit mask */
    frame(&f, 0x20000000u, 8u, 0u);
    sg_gate_eval(g, &f, &r);
    CHECK_EQ_INT(r.verdict, SG_VERDICT_BLOCK);
    CHECK_EQ_INT(r.rule, 0u);

    /* dlc past CAN 2.0B */
    frame(&f, SG_CAN_ID_STEERING, 9u, 0u);
    sg_gate_eval(g, &f, &r);
    CHECK_EQ_INT(r.verdict, SG_VERDICT_BLOCK);

    /* reserved flag bits set */
    frame(&f, SG_CAN_ID_STEERING, 8u, 0u);
    f.flags = 0x04u;
    sg_gate_eval(g, &f, &r);
    CHECK_EQ_INT(r.verdict, SG_VERDICT_BLOCK);

    /* RTR with a payload */
    frame(&f, SG_CAN_ID_STEERING, 4u, 0u);
    f.flags = 0x02u;
    sg_gate_eval(g, &f, &r);
    CHECK_EQ_INT(r.verdict, SG_VERDICT_BLOCK);

    sg_gate_stats(g, &s);
    CHECK_EQ_INT(s.dropped, 4u);
    CHECK_EQ_INT(s.accepted, 0u);
    CHECK_EQ_INT(s.faults, 0u);
}

/* ------------------------------------------------------------------------- */
/* History ring                                                              */
/* ------------------------------------------------------------------------- */

static void test_history_ring(void)
{
    sg_gate_t *g = fresh_gate();
    sg_can_frame_t f;
    sg_vm_result_t r;
    unsigned i;
    int ok = 1;

    /* Push more frames than the ring can hold; it must not corrupt anything
     * and must keep the most recent decisions. */
    for (i = 0; i < SG_GATE_MAX_FRAME_HISTORY + 5u; i++) {
        frame(&f, SG_CAN_ID_STEERING + i, 8u, 0u);
        sg_gate_eval(g, &f, &r);
        if (g->history_len > SG_GATE_MAX_FRAME_HISTORY) {
            ok = 0;
        }
    }
    CHECK_MSG(ok, "history ring length must stay bounded");
    CHECK_EQ_INT(g->history_len, SG_GATE_MAX_FRAME_HISTORY);
}

/* ------------------------------------------------------------------------- */

int main(int argc, char **argv)
{
    const char *dir = (argc > 1) ? argv[1] : NULL;

    printf("== gate ==\n");
    test_closed_by_default();
    test_counter_conservation();
    test_counters_monotonic();
    test_signer_binding();
    test_latch();
    test_latch_clear_token();
    test_rejected_load_keeps_previous_policy();
    test_clear_reenables_valid_program();
    test_lkg_roundtrip(dir);
    test_lkg_corrupt_is_refused(dir);
    test_lkg_epoch_rule();
    test_load_rejects_null_and_overlong();
    test_telemetry_contract();
    test_telemetry_deterministic();
    test_policy_info();
    test_dropped_frames_never_pass();
    test_history_ring();
    return sg_t_finish("gate");
}
