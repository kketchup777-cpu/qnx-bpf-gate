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

static void test_rejected_policy_latches(void)
{
    sg_gate_t *g = fresh_gate();
    uint8_t key[32];
    uint8_t junk[64];
    sg_stats_t s;
    sg_policy_info_t info;
    sg_can_frame_t f;
    sg_vm_result_t r;
    unsigned i;

    for (i = 0; i < 32u; i++) key[i] = (uint8_t)(0x40u + i);
    CHECK_EQ_INT(sg_gate_bind_signer(g, key), 0);

    /* Random bytes are not a SGSEALv1 envelope. */
    for (i = 0; i < sizeof junk; i++) junk[i] = (uint8_t)(i * 7u + 3u);
    CHECK(sg_gate_load_policy(g, junk, sizeof junk) < 0);

    /* A failed safety update is a safety event: the gate must latch. */
    sg_gate_stats(g, &s);
    CHECK_EQ_INT(s.tamper, 1u);
    CHECK_EQ_INT(s.runs, 0u);
    CHECK_EQ_INT(s.panics, 1u);
    sg_gate_policy_info(g, &info);
    CHECK_EQ_INT(info.latched, 1u);
    CHECK(info.panic_reason == (uint32_t)SG_PANIC_TAMPER);

    /* And it must not keep serving: every frame is blocked. */
    frame(&f, SG_CAN_ID_STEERING, 8u, 1800u);
    sg_gate_eval(g, &f, &r);
    CHECK_EQ_INT(r.verdict, SG_VERDICT_BLOCK);
    sg_gate_stats(g, &s);
    CHECK_EQ_INT(s.accepted, 0u);
}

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

int main(void)
{
    printf("== gate ==\n");
    test_closed_by_default();
    test_counter_conservation();
    test_counters_monotonic();
    test_signer_binding();
    test_latch();
    test_latch_clear_token();
    test_rejected_policy_latches();
    test_load_rejects_null_and_overlong();
    test_telemetry_contract();
    test_telemetry_deterministic();
    test_policy_info();
    test_dropped_frames_never_pass();
    test_history_ring();
    return sg_t_finish("gate");
}
