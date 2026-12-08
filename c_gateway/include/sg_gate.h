/* sg_gate.h — the /dev/can-gate state machine, independent of the OS binding.
 * SPDX-License-Identifier: Apache-2.0
 *
 * This file is the whole product logic: policy acceptance, frame evaluation,
 * fail-safe latching, telemetry accounting. It has ZERO OS dependencies so it
 * compiles and runs identically under:
 *
 *   __QNX__    -> src/sg_gate.c is driven by src/sg_gate_qnx.c
 *                 (resmgr_attach + io_write + devctl + SCHED_FIFO + ham)
 *   POSIX/mac  -> the same src/sg_gate.c is driven by src/sg_gate_posix.c
 *                 (plain read/write on a character device or a FILE*)
 *
 * Nothing here is QNX-conditional: the safety behaviour under test on macOS is
 * the exact code path that runs on the target.
 */
#ifndef SG_GATE_H
#define SG_GATE_H

#include "sg_abi.h"
#include "sg_crypto.h"
#include "sg_sign.h"
#include "sg_vm.h"

#ifdef __cplusplus
extern "C" {
#endif

#define SG_GATE_MAX_FRAME_HISTORY 8u

typedef struct sg_gate {
    /* Identity of the pinned signer. Set once by sg_gate_bind_signer(). */
    uint8_t  signer_pub[32];
    int      signer_bound;

    /* The immutable policy image. Copied once at load, never mutated, so a
     * hot-swap cannot tear a program that is mid-evaluation. The evaluator is
     * single-threaded by construction (one resmgr thread, SCHED_FIFO), which
     * is the same discipline QNX resource managers use for io_write(). */
    uint8_t  policy_bytes[SG_MAX_POLICY_BYTES];
    size_t   policy_len;      /* payload bytes, i.e. the SGBF image          */
    size_t   sealed_len;      /* whole envelope incl. prefix + signature     */

    /* Staging buffer for C6 verify-then-swap. A candidate envelope is validated
     * entirely inside `staging_bytes`; only after every layer passes are the
     * two buffers exchanged. This is what lets a REJECTED load keep the running
     * policy (integration plan C6, fixing defect D1), instead of the old
     * behaviour where the memcpy happened before any check and a rejection had
     * already destroyed the live policy. */
    uint8_t  staging_bytes[SG_MAX_POLICY_BYTES];

    /* The most recent rejected load, for incident reporting. `layer` is the
     * SG_PANIC_* reason, `status` the precise sub-status within that layer. */
    struct {
        uint32_t layer;
        uint32_t status;
        uint32_t count;
    } last_reject;

    sg_program_t prog;
    int      program_valid;

    /* Provenance: last accepted sealed-policy header (hash of payload, SBOM,
     * DBC, toolchain manifest). Kept for the JSON report. */
    sg_seal_hdr_t last_hdr;

    /* Counters. Monotonic; never reset by a policy load. */
    sg_stats_t stats;
    uint32_t   generation;
    uint32_t   panic_reason;

    /* Fail-safe latch. While latched, every frame is BLOCKed with
     * rule == 0 and fault_code == SG_VM_FAULT_NONE; no policy runs. */
    int        latched;

    /* Last N decisions, so the host can display a live strip without
     * re-deriving anything. Ring buffer, oldest overwritten. */
    sg_vm_result_t history[SG_GATE_MAX_FRAME_HISTORY];
    uint32_t       history_ids[SG_GATE_MAX_FRAME_HISTORY];
    uint32_t       history_pos;
    uint32_t       history_len;
} sg_gate_t;

/* Lifecycle. sg_gate_init() zeroes the object and installs the built-in
 * fail-safe policy: everything is BLOCKed until an operator loads a sealed
 * policy. This is the "no policy == no traffic" default. */
void sg_gate_init(sg_gate_t *g);

/* Bind the pinned signer public key. Must be called before any load.
 * Returns 0 on success, -1 on bad arguments. */
int sg_gate_bind_signer(sg_gate_t *g, const uint8_t pubkey[32]);

/* Hot-swap a sealed policy. This is the ONLY path that changes behaviour:
 *   - verify signature (Ed25519 over the domain-separated digest)
 *   - verify payload hash
 *   - framing (magic/ABI/sizes/CRC)          -> SG_PANIC_TAMPER on failure
 *   - static verification (opcodes/grants)   -> SG_PANIC_VERIFIER
 *   - then, atomically, replace the program and bump generation
 * A rejected load NEVER leaves the gate without a working policy: on failure
 * the latch fires (fail-safe) and the previous policy stays inactive. This is
 * deliberate: a failed safety-policy update is a safety event, not a no-op.
 *
 * Returns 0 on success; on failure returns the negative reason code
 * (-SG_PANIC_TAMPER / -SG_PANIC_VERIFIER / -SG_PANIC_INSN_BUDGET) so the caller
 * can report exactly which layer rejected it.
 */
int sg_gate_load_policy(sg_gate_t *g, const uint8_t *sealed, size_t len);

/* Evaluate one CAN frame. Never returns a verdict outside SG_VERDICT_*.
 * The gate's counters and history are updated exactly once per call. */
void sg_gate_eval(sg_gate_t *g, const sg_can_frame_t *frame, sg_vm_result_t *out);

/* C7: evaluate a frame that arrived on a known ingress port. sg_gate_eval() is
 * the SG_INGRESS_UNBOUND wrapper, so every existing call site keeps its old
 * meaning and a policy that requires a real port rejects an unbound frame. */
void sg_gate_eval_from(sg_gate_t *g, const sg_can_frame_t *frame,
                       uint32_t ingress, sg_vm_result_t *out);

/* ------------------------------------------------------------------------- */
/* C9: restart from the last known good policy                                */
/* ------------------------------------------------------------------------- */

/* The gate core is deliberately OS-free (eval check c:gate-core-os-free), so it
 * cannot open a file. The platform supplies these three callbacks and the CORE
 * owns the decision: what counts as a restart, whether the stored bytes are
 * trustworthy, and what state the gate is left in. That keeps the boot rule unit
 * testable on the host with no filesystem at all.
 *
 *   read_epoch(ctx)                  -> the stored boot epoch, 0 if absent, <0 error
 *   write_epoch(ctx, v)              -> 0 on success
 *   read_bytes(ctx, buf, cap, &n)    -> 0 and n>0 when an image was read
 */
typedef struct sg_lkg_io {
    void *ctx;
    int (*read_epoch)(void *ctx);
    int (*write_epoch)(void *ctx, int value);
    int (*read_bytes)(void *ctx, uint8_t *buf, size_t cap, size_t *out_len);
} sg_lkg_io_t;

/* Returns 1 when a restart was detected and handled (the caller MUST latch the
 * gate with SG_PANIC_RESTART), 0 when there is nothing to restore (use the boot
 * policy), and -1 on a hard I/O error. */
int sg_gate_boot_from_lkg(sg_gate_t *g, sg_lkg_io_t *io);

/* The gate's current envelope, for the platform to mirror to its LKG file. NULL
 * or 0 when no verified program is installed. */
const uint8_t *sg_gate_sealed_bytes(const sg_gate_t *g, size_t *out_len);

/* Fail-safe latch. Idempotent: a second call increments stats.panics only if
 * the gate was not already latched. */
void sg_gate_latch(sg_gate_t *g, uint32_t reason);

/* Operator recovery: only clears the latch when `token` matches
 * SG_LATCH_CLEAR_TOKEN. Returns 0 on success, -1 on wrong token.
 * Clearing the latch does NOT restore traffic: the policy is still inactive,
 * so the gate keeps blocking until a fresh sealed policy is loaded. */
int sg_gate_latch_clear(sg_gate_t *g, uint64_t token);

/* Fill *out with the current advertised policy identity. */
void sg_gate_policy_info(const sg_gate_t *g, sg_policy_info_t *out);
void sg_gate_stats(const sg_gate_t *g, sg_stats_t *out);

/* Render one telemetry JSON line for a frame decision into `buf`
 * (SG_TELEMETRY_JSON_MAX bytes). Returns the number of bytes written, or 0
 * if the buffer is too small or arguments are invalid. The output is stable
 * and byte-identical across platforms (integers only, fixed key order). */
size_t sg_gate_format_telemetry(const sg_gate_t *g, const sg_can_frame_t *frame,
                                const sg_vm_result_t *res,
                                char *buf, size_t cap);

/* C7: the same line, plus the ingress port and the payload in hex. Kept as a
 * separate entry point so every existing golden telemetry vector stays valid
 * and byte-identical; the resmgr (which is the only thing that knows a port)
 * calls this one. */
size_t sg_gate_format_telemetry_from(const sg_gate_t *g,
                                     const sg_can_frame_t *frame,
                                     const sg_vm_result_t *res,
                                     uint32_t ingress, char *buf, size_t cap);

/* Strict frame validation before the VM sees anything (the resmgr must never
 * hand the VM a malformed frame). Returns 1 if acceptable, 0 if it must be
 * counted as `dropped` and never evaluated. */
int sg_frame_validate(const sg_can_frame_t *frame);

/* Fail-safe program used when no sealed policy is loaded (blocks everything).
 * Exposed for tests and for the CLI's `simulate` default. */
const sg_program_t *sg_gate_failsafe_program(void);

#ifdef __cplusplus
}
#endif

#endif /* SG_GATE_H */
