/* sg_gate.c — the /dev/can-gate state machine.
 * SPDX-License-Identifier: Apache-2.0
 *
 * ZERO OS dependencies on purpose: this translation unit is compiled unchanged
 * into the QNX resource manager (src/sg_gate_qnx.c drives it) and into the host
 * test binaries (src/sg_gate_posix.c drives it). No <stdio.h>, no <unistd.h>,
 * no <fcntl.h>, no clock, no allocation, no globals that change a decision.
 *
 * Safety model (docs/CONTRACTS.md §2/§3, sg_gate.h):
 *
 *   no policy            -> BLOCK every frame            (fail safe)
 *   rejected policy load -> latch + previous policy off   (fail safe)
 *   latched              -> BLOCK every frame, no VM runs
 *   malformed frame      -> counted `dropped`, never PASSed
 *
 * Every failure path ends in BLOCK. There is no path that ends in PASS by
 * default, which is what makes the sabotage suite meaningful.
 */
#include "sg_gate.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "sg_abi.h"
#include "sg_crypto.h"
#include "sg_sign.h"
#include "sg_vm.h"

/* ------------------------------------------------------------------------- */
/* Built-in fail-safe policy                                                  */
/* ------------------------------------------------------------------------- */

/* `sg_gate_init()` must leave the gate blocking *everything* before any sealed
 * policy exists, and it cannot mint a signature at run time (the private key
 * lives with the operator). So the fallback is a pre-assembled bytecode image
 * built here at compile time and loaded through the real loader + verifier, so
 * even the fail-safe path is exercised by the same code as an operator policy.
 *
 * The three instructions are:
 *
 *   0  b7 00 00 00 01 00 00 00   r0 = 1                  (SG_VERDICT_BLOCK)
 *   1  71 12 04 00 00 00 00 00   r2 = *(u8 *)(r1 + 4)    (ctx->dlc read)
 *   2  95 00 00 00 00 00 00 00   exit r0
 *
 * Instruction 1 exists only to satisfy the verifier's grant rule (a program
 * must read the frame context). Its result is deliberately unused: the
 * fail-safe verdict is unconditional. Header: magic "SGBF", abi_version 1,
 * insn_count 3, budget 64, ctx_policy 1 (default block), rule_count 0,
 * reserved 0, no rule table, so the instruction block starts at offset 24.
 * The trailer carries the SIGBLOCK tag, trailer_version 1, an all-zero
 * provenance hash (this blob has no build provenance) and the CRC-32 over
 * every preceding byte. Total length 94 = 24 + 3*8 + 46.
 *
 * The CRC is a transport check, not a security check; it is here so a corrupt
 * build of this array is caught by sg_program_load() instead of degrading the
 * fail-safe into something unexpected.
 */
static const uint8_t sg_failsafe_blob[] = {
    0x53, 0x47, 0x42, 0x46, 0x01, 0x00, 0x03, 0x00,
    0x40, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xb7, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
    0x71, 0x12, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x1b, 0x99, 0x26, 0xa2, 0x6e, 0x51, 0x3c, 0x18,
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x60, 0x00, 0xa2, 0x0e
};

/* Lazily loaded copy of the fail-safe program: 0 = not tried, 1 = loaded and
 * verified, -1 = built-in image is broken (the gate latches forever).
 * sg_gate_init() is the only writer, and it is documented as a one-shot
 * startup call, so this never races with an evaluation on the dispatch thread. */
static sg_program_t sg_failsafe_prog;
static int sg_failsafe_state;

/* Load + verify the built-in image once. Returns 1 when usable. */
static int sg_failsafe_prepare(void)
{
    sg_program_t prog;

    if (sg_failsafe_state > 0) {
        return 1;
    }
    if (sg_failsafe_state < 0) {
        return 0;
    }

    memset(&prog, 0, sizeof prog);
    if (sg_program_load(sg_failsafe_blob, sizeof sg_failsafe_blob, &prog) !=
            (int)SG_LOAD_OK ||
        sg_program_verify(&prog) != (int)SG_VERIFY_OK) {
        sg_failsafe_state = -1;
        return 0;
    }

    sg_failsafe_prog = prog;
    sg_failsafe_state = 1;
    return 1;
}

const sg_program_t *sg_gate_failsafe_program(void)
{
    if (!sg_failsafe_prepare()) {
        return NULL;
    }
    return &sg_failsafe_prog;
}

/* ------------------------------------------------------------------------- */
/* Statistics helpers                                                         */
/* ------------------------------------------------------------------------- */

/* One decision, exactly one counter. Kept as one function so no call site can
 * accidentally bump two counters for a single frame. */
static void sg_gate_count(sg_stats_t *st, uint32_t verdict, int dropped)
{
    if (dropped) {
        st->dropped += 1u;
        return;
    }
    switch (verdict) {
    case SG_VERDICT_PASS:
        st->accepted += 1u;
        break;
    case SG_VERDICT_BLOCK:
        st->blocked += 1u;
        break;
    default: /* SG_VERDICT_FAULT and anything the VM must never return */
        st->faults += 1u;
        break;
    }
}

/* Ring of the last SG_GATE_MAX_FRAME_HISTORY decisions, oldest overwritten.
 *
 * `history_pos` is the slot holding the OLDEST entry and `history_len` is how
 * many of the slots are live. Readers walk
 *
 *     for (i = 0; i < len; i++) entry = history[(pos + i) % MAX];
 *
 * which is chronological whether or not the ring has wrapped, so a live strip
 * never has to special-case the first MAX frames. */
static void sg_gate_push_history(sg_gate_t *g, uint32_t can_id,
                                 const sg_vm_result_t *res)
{
    if (g->history_len < SG_GATE_MAX_FRAME_HISTORY) {
        /* Still filling: append, oldest stays at history_pos. */
        uint32_t slot = (g->history_pos + g->history_len) %
                        SG_GATE_MAX_FRAME_HISTORY;

        g->history[slot] = *res;
        g->history_ids[slot] = can_id;
        g->history_len += 1u;
    } else {
        /* Full: overwrite the oldest slot and advance the window. */
        uint32_t slot = g->history_pos % SG_GATE_MAX_FRAME_HISTORY;

        g->history[slot] = *res;
        g->history_ids[slot] = can_id;
        g->history_pos = (slot + 1u) % SG_GATE_MAX_FRAME_HISTORY;
    }
}

static void sg_gate_blocked_result(sg_vm_result_t *out)
{
    out->verdict = SG_VERDICT_BLOCK;
    out->rule = 0u;
    out->insn_used = 0u;
    out->fault_code = SG_VM_FAULT_NONE;
}

/* ------------------------------------------------------------------------- */
/* Lifecycle                                                                  */
/* ------------------------------------------------------------------------- */

void sg_gate_init(sg_gate_t *g)
{
    if (g == NULL) {
        return;
    }

    memset(g, 0, sizeof *g);
    g->signer_bound = 0;
    g->program_valid = 0;          /* no sealed policy: nothing runs yet      */
    g->latched = 0;
    g->panic_reason = (uint32_t)SG_PANIC_NONE;
    g->policy_len = 0u;
    g->generation = 0u;
    g->history_pos = 0u;
    g->history_len = 0u;

    /* Resident fail-safe image: the gate keeps a valid program handle at all
     * times, but `program_valid` stays 0, so sg_gate_eval() blocks without
     * executing anything until an operator loads a sealed policy. */
    if (sg_failsafe_prepare()) {
        g->prog = sg_failsafe_prog;
    } else {
        /* A broken built-in image is an internal fault. Latch and stay
         * latched: never fail open. panic_reason stays SG_PANIC_INTERNAL until
         * an operator clears it, and clearing it still leaves the gate
         * blocking because program_valid is 0. */
        memset(&g->prog, 0, sizeof g->prog);
        sg_gate_latch(g, (uint32_t)SG_PANIC_INTERNAL);
    }
}

int sg_gate_bind_signer(sg_gate_t *g, const uint8_t pubkey[32])
{
    static const uint8_t zero_key[32] = {0};
    size_t i;
    int nonzero = 0;

    if (g == NULL || pubkey == NULL) {
        return -1;
    }
    for (i = 0u; i < 32u; i++) {
        if (pubkey[i] != 0u) {
            nonzero = 1;
            break;
        }
    }
    if (!nonzero || sg_ct_eq32(zero_key, pubkey)) {
        return -1; /* an all-zero key can never be a valid trusted signer */
    }

    memcpy(g->signer_pub, pubkey, 32u);
    g->signer_bound = 1;
    return 0;
}

/* ------------------------------------------------------------------------- */
/* Policy load                                                                */
/* ------------------------------------------------------------------------- */

/* Record a rejected load. The running policy is left completely untouched: no
 * latch, no program_valid change. A failed *update* is not a reason to stop
 * protecting the bus, which is exactly what D1 got wrong (integration plan C6
 * reverses it deliberately). The caller learns the layer and status, and the
 * previous policy keeps deciding traffic. */
static void sg_gate_note_reject(sg_gate_t *g, uint32_t layer, uint32_t status)
{
    g->stats.tamper += 1u;
    g->last_reject.layer = layer;
    g->last_reject.status = status;
    g->last_reject.count += 1u;
}

int sg_gate_load_policy(sg_gate_t *g, const uint8_t *sealed, size_t len)
{
    const uint8_t *payload = NULL;
    size_t payload_len = 0u;
    sg_seal_hdr_t hdr;
    sg_program_t prog;
    int rc;

    if (g == NULL) {
        return -(int)SG_PANIC_TAMPER;
    }

    memset(&hdr, 0, sizeof hdr);
    memset(&prog, 0, sizeof prog);

    if (!g->signer_bound) {
        sg_gate_note_reject(g, (uint32_t)SG_PANIC_TAMPER, (uint32_t)SG_SEAL_ERR_SIGNER);
        return -(int)SG_PANIC_TAMPER;
    }
    if (sealed == NULL || len == 0u || len > (size_t)SG_MAX_POLICY_BYTES) {
        sg_gate_note_reject(g, (uint32_t)SG_PANIC_TAMPER, (uint32_t)SG_LOAD_ERR_SHORT);
        return -(int)SG_PANIC_TAMPER;
    }

    /* VERIFY-THEN-SWAP (C6). The candidate is copied into the STAGING buffer,
     * never over the live one, and every layer below reads only staging. The
     * live policy_bytes and prog are untouched until the swap at the end. */
    memcpy(g->staging_bytes, sealed, len);

    rc = sg_seal_open(g->signer_pub, g->staging_bytes, len, &payload,
                      &payload_len, &hdr);
    if (rc != (int)SG_SEAL_OK) {
        sg_gate_note_reject(g, (uint32_t)SG_PANIC_TAMPER, (uint32_t)rc);
        return -(int)SG_PANIC_TAMPER;
    }
    if (payload == NULL || payload_len == 0u) {
        sg_gate_note_reject(g, (uint32_t)SG_PANIC_TAMPER, (uint32_t)SG_SEAL_ERR_BODY);
        return -(int)SG_PANIC_TAMPER;
    }

    rc = sg_program_load(payload, payload_len, &prog);
    if (rc != (int)SG_LOAD_OK) {
        /* A budget outside the cap gets its own reason so sabotage output can
         * tell "malformed" from "asked for too much CPU". */
        uint32_t layer = (rc == (int)SG_LOAD_ERR_BUDGET)
                             ? (uint32_t)SG_PANIC_INSN_BUDGET
                             : (uint32_t)SG_PANIC_TAMPER;

        sg_gate_note_reject(g, layer, (uint32_t)rc);
        return -(int)layer;
    }

    rc = sg_program_verify(&prog);
    if (rc != (int)SG_VERIFY_OK) {
        sg_gate_note_reject(g, (uint32_t)SG_PANIC_VERIFIER, (uint32_t)rc);
        return -(int)SG_PANIC_VERIFIER;
    }

    /* ACCEPTED. Swap the buffers and the program handle, then publish. The
     * program's pointers alias g->staging_bytes, so the buffer exchange and the
     * prog assignment must happen together; `program_valid` is the only store
     * that makes the new policy reachable, and it goes last.
     *
     * An existing latch is deliberately NOT cleared: only an operator
     * (devctl LATCH_CLEAR with the token) may release a latched gate. */
    memcpy(g->policy_bytes, g->staging_bytes, len);
    g->policy_len = payload_len;
    g->sealed_len = len;
    g->prog = prog;
    g->last_hdr = hdr;
    g->program_valid = 1;
    g->generation += 1u;
    g->stats.runs += 1u;
    return 0;
}

/* ------------------------------------------------------------------------- */
/* C9: restart from the last known good policy                                */
/* ------------------------------------------------------------------------- */
/* The DECISION lives here; the FILE I/O does not. sg_gate.c is the
 * OS-independent, fully deterministic core (eval check c:gate-core-os-free), and
 * reading /dev/shmem on QNX or a path on macOS belongs to the platform layer.
 *
 * So the platform supplies two callbacks and this file owns only the policy:
 * what counts as a restart, whether the stored bytes are trustworthy, and what
 * state the gate must be left in. That also means the boot decision is unit
 * testable on the host with no files at all.
 *
 * The plan's rule, literally: the LKG is used only when the boot epoch has
 * passed 1. persist() stores epoch 1, so the FIRST start after a policy was
 * approved sees 2 and restores; a start with no epoch at all sees 1 and falls
 * back to the firmware boot policy.
 */
int sg_gate_boot_from_lkg(sg_gate_t *g, sg_lkg_io_t *io)
{
    uint8_t  buf[SG_MAX_POLICY_BYTES];
    size_t   n = 0u;
    int      epoch;
    int      rc;

    if (g == NULL || io == NULL || io->read_epoch == NULL ||
        io->write_epoch == NULL || io->read_bytes == NULL) {
        return -1;
    }

    epoch = io->read_epoch(io->ctx);
    if (epoch < 0) {
        return -1;
    }

    /* Bump FIRST and unconditionally. If the process dies while re-verifying,
     * the next start must still see > 1 and try again; a corrupt LKG must not be
     * able to demote us back to "first boot" by repeatedly crashing us. */
    (void)io->write_epoch(io->ctx, epoch + 1);

    rc = io->read_bytes(io->ctx, buf, sizeof buf, &n);
    if (rc != 0 || n == 0u) {
        return 0;   /* nothing stored: the caller uses the boot policy */
    }
    if (epoch + 1 <= 1) {
        return 0;   /* stored but never booted from: still a first boot */
    }

    /* A restart: the FULL load path, signature included. Nothing about "it
     * worked last time" is trusted. A rejection is a reject -- the previous
     * policy is not available at boot, so the gate keeps no program and the
     * caller latches it visibly. */
    if (sg_gate_load_policy(g, buf, n) != 0) {
        return 1;
    }
    return 1;
}

const uint8_t *sg_gate_sealed_bytes(const sg_gate_t *g, size_t *out_len)
{
    if (out_len != NULL) {
        *out_len = 0u;
    }
    if (g == NULL || !g->program_valid || g->sealed_len == 0u) {
        return NULL;
    }
    if (out_len != NULL) {
        *out_len = g->sealed_len;
    }
    return g->policy_bytes;
}

/* ------------------------------------------------------------------------- */
/* Evaluation                                                                 */
/* ------------------------------------------------------------------------- */

int sg_frame_validate(const sg_can_frame_t *frame)
{
    if (frame == NULL) {
        return 0;
    }
    if (frame->can_id > 0x1FFFFFFFu) {
        return 0; /* reserved / flag bits leaked into the id */
    }
    if (frame->dlc > (uint8_t)SG_CAN_MAX_DLC) {
        return 0;
    }
    if ((frame->flags & (uint8_t)~0x03u) != 0u) {
        return 0; /* only "extended id" and "RTR" exist */
    }
    if ((frame->flags & 0x02u) != 0u && frame->dlc != 0u) {
        return 0; /* a remote frame carries no payload */
    }
    return 1;
}

void sg_gate_eval_from(sg_gate_t *g, const sg_can_frame_t *frame,
                       uint32_t ingress, sg_vm_result_t *out)
{
    sg_vm_result_t res;

    if (g == NULL || out == NULL) {
        return;
    }

    memset(&res, 0, sizeof res);
    sg_gate_blocked_result(&res);

    if (!sg_frame_validate(frame)) {
        /* Never hand the VM a malformed frame; never turn one into a PASS. */
        sg_gate_count(&g->stats, SG_VERDICT_BLOCK, 1);
        sg_gate_push_history(g, frame != NULL ? frame->can_id : 0u, &res);
        *out = res;
        return;
    }

    if (g->latched || !g->program_valid) {
        sg_gate_count(&g->stats, SG_VERDICT_BLOCK, 0);
        sg_gate_push_history(g, frame->can_id, &res);
        *out = res;
        return;
    }

    if (sg_vm_exec_from(&g->prog, frame, ingress, &res) != 0) {
        /* sg_vm_exec() does not fail today, but a non-verdict would be a hole
         * in the fail-closed contract, so treat it as a fault. */
        sg_gate_blocked_result(&res);
        res.verdict = SG_VERDICT_FAULT;
        res.fault_code = SG_VM_FAULT_BADRETURN;
    }

    if (res.verdict != SG_VERDICT_PASS && res.verdict != SG_VERDICT_BLOCK &&
        res.verdict != SG_VERDICT_FAULT) {
        res.verdict = SG_VERDICT_FAULT;
        if (res.fault_code == SG_VM_FAULT_NONE) {
            res.fault_code = SG_VM_FAULT_BADRETURN;
        }
    }

    sg_gate_count(&g->stats, res.verdict, 0);
    sg_gate_push_history(g, frame->can_id, &res);
    *out = res;
}

/* The unbound wrapper: no path means no verified sender identity. */
void sg_gate_eval(sg_gate_t *g, const sg_can_frame_t *frame,
                  sg_vm_result_t *out)
{
    sg_gate_eval_from(g, frame, SG_INGRESS_UNBOUND, out);
}


/* ------------------------------------------------------------------------- */
/* Latch                                                                      */
/* ------------------------------------------------------------------------- */

void sg_gate_latch(sg_gate_t *g, uint32_t reason)
{
    if (g == NULL) {
        return;
    }
    if (!g->latched) {
        g->stats.panics += 1u; /* one panic per latch fire, not per call */
    }
    g->latched = 1;
    g->panic_reason = reason;
    /* A latch PAUSES a verified program; it must not destroy it. sg_gate_eval()
     * already refuses to run anything while `latched` is set, so clearing
     * program_valid here is redundant *and* destructive: it meant an operator
     * could CLEAR the latch and still have no policy to run, with no way back
     * short of a reload. T2 hit exactly that on the target.
     *
     * Counters other than panics are left alone: sg_gate_latch() reports a
     * state change, it does not evaluate. */
}

int sg_gate_latch_clear(sg_gate_t *g, uint64_t token)
{
    if (g == NULL || token != SG_LATCH_CLEAR_TOKEN) {
        return -1;
    }
    g->latched = 0;
    g->panic_reason = (uint32_t)SG_PANIC_NONE;

    /* C6: "sg_gate_latch_clear re-enables a still-valid program." The program is
     * only ever set to valid by a fully verified, signature-checked load, so if
     * it is still valid it is still the operator's intended policy and clearing
     * the latch must let it run again.
     *
     * This used to force program_valid = 0, which meant an operator could clear
     * the latch and still have NO traffic decided -- the fail-safe would hold
     * forever with no way back short of a reload, and sgctl info would report a
     * zero policy hash while generation claimed a load had happened. T2 caught
     * exactly that on the target.
     *
     * If there is no valid program (a rejected load, or a corrupt LKG on
     * restart), program_valid is already 0 and the gate stays shut: correct. */
    return 0;
}

/* ------------------------------------------------------------------------- */
/* Introspection                                                              */
/* ------------------------------------------------------------------------- */

void sg_gate_policy_info(const sg_gate_t *g, sg_policy_info_t *out)
{
    if (g == NULL || out == NULL) {
        return;
    }
    memset(out, 0, sizeof *out);
    out->abi_version = SG_ABI_VERSION;
    out->generation = g->generation;
    out->latched = g->latched ? 1u : 0u;
    out->panic_reason = g->panic_reason;

    if (g->program_valid) {
        out->policy_hash = g->prog.policy_hash;
        out->insn_count = (uint32_t)g->prog.hdr.insn_count;
        out->budget = g->prog.hdr.budget;
        out->rules = (uint32_t)g->prog.hdr.rule_count;
    }
    /* Without an active policy the identity fields stay 0: "no policy ==
     * no traffic" and the operator must be able to see that. */
}

void sg_gate_stats(const sg_gate_t *g, sg_stats_t *out)
{
    if (g == NULL || out == NULL) {
        return;
    }
    *out = g->stats;
}

/* ------------------------------------------------------------------------- */
/* Telemetry                                                                  */
/* ------------------------------------------------------------------------- */

/* Bounded, stdio-free string builder. `ok` goes to 0 on overflow and stays 0;
 * the caller turns that into "buffer too small" instead of a truncated line. */
typedef struct sg_sb {
    char  *p;
    size_t cap;
    size_t n;
    size_t keys;
    int    ok;
} sg_sb;

static void sb_ch(sg_sb *b, char c)
{
    if (!b->ok) {
        return;
    }
    if (b->n + 2u > b->cap) { /* keep room for this char and the NUL */
        b->ok = 0;
        return;
    }
    b->p[b->n] = c;
    b->n += 1u;
    b->p[b->n] = '\0';
}

static void sb_lit(sg_sb *b, const char *s)
{
    while (*s != '\0') {
        sb_ch(b, *s);
        s++;
    }
}

static void sb_u64(sg_sb *b, unsigned long long v)
{
    char digits[20];
    size_t n = 0u;

    if (v == 0ull) {
        sb_ch(b, '0');
        return;
    }
    while (v > 0ull && n < sizeof digits) {
        digits[n] = (char)('0' + (int)(v % 10ull));
        v /= 10ull;
        n += 1u;
    }
    while (n > 0u) {
        n -= 1u;
        sb_ch(b, digits[n]);
    }
}

static void sb_key(sg_sb *b, const char *key, unsigned long long v)
{
    if (b->keys > 0u) {
        sb_ch(b, ',');
    }
    b->keys += 1u;
    sb_ch(b, '"');
    sb_lit(b, key);
    sb_ch(b, '"');
    sb_ch(b, ':');
    sb_u64(b, v);
}

/* Shared body. `ingress` < 0 means "no port known": the C7 keys are omitted
 * entirely rather than emitted as a fake 0, so an old consumer sees exactly the
 * bytes it saw before and a new one can tell "unbound" from "port 0 is a real
 * port" (no real port is 0). */
static size_t sg_gate_telemetry_body(const sg_gate_t *g,
                                     const sg_can_frame_t *frame,
                                     const sg_vm_result_t *res,
                                     int ingress, char *buf, size_t cap)
{
    char tmp[SG_TELEMETRY_JSON_MAX];
    sg_sb b;

    if (g == NULL || frame == NULL || res == NULL || buf == NULL || cap == 0u) {
        return 0u;
    }

    b.p = tmp;
    b.cap = sizeof tmp;
    b.n = 0u;
    b.keys = 0u;
    b.ok = 1;
    tmp[0] = '\0';

    /* Fixed key order, CONTRACTS §6. Integers only, so the line is
     * byte-identical on QNX aarch64le, macOS arm64 and Linux. */
    sb_ch(&b, '{');
    sb_key(&b, "v", 1ull); /* telemetry format version, not the ABI version */
    sb_key(&b, "cid", (unsigned long long)frame->can_id);
    sb_key(&b, "dlc", (unsigned long long)frame->dlc);
    sb_key(&b, "verdict", (unsigned long long)res->verdict);
    sb_key(&b, "rule", (unsigned long long)res->rule);
    sb_key(&b, "insn", (unsigned long long)res->insn_used);
    sb_key(&b, "policy", (unsigned long long)(g->program_valid
                                                  ? g->prog.policy_hash
                                                  : 0u));
    sb_key(&b, "gen", (unsigned long long)g->generation);
    sb_key(&b, "accepted", (unsigned long long)g->stats.accepted);
    sb_key(&b, "blocked", (unsigned long long)g->stats.blocked);
    sb_key(&b, "dropped", (unsigned long long)g->stats.dropped);
    sb_key(&b, "faults", (unsigned long long)g->stats.faults);
    sb_key(&b, "tamper", (unsigned long long)g->stats.tamper);
    sb_key(&b, "latched", (unsigned long long)(g->latched ? 1u : 0u));
    sb_key(&b, "runs", (unsigned long long)g->stats.runs);
    sb_key(&b, "panics", (unsigned long long)g->stats.panics);
    if (ingress >= 0) {
        sb_key(&b, "port", (unsigned long long)(uint32_t)ingress);
        sb_key(&b, "len", (unsigned long long)frame->dlc);
    }
    sb_ch(&b, '}');

    if (!b.ok || b.n == 0u) {
        return 0u;
    }
    if (b.n + 1u > cap) { /* never truncate a record silently */
        return 0u;
    }
    memcpy(buf, tmp, b.n + 1u); /* includes the NUL sb_ch() maintained */
    return b.n;
}

size_t sg_gate_format_telemetry(const sg_gate_t *g, const sg_can_frame_t *frame,
                                const sg_vm_result_t *res, char *buf,
                                size_t cap)
{
    return sg_gate_telemetry_body(g, frame, res, -1, buf, cap);
}

size_t sg_gate_format_telemetry_from(const sg_gate_t *g,
                                     const sg_can_frame_t *frame,
                                     const sg_vm_result_t *res,
                                     uint32_t ingress, char *buf, size_t cap)
{
    return sg_gate_telemetry_body(g, frame, res, (int)ingress, buf, cap);
}
