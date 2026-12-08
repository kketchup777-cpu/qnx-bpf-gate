/* sg_gate.h — the /dev/can-gate state machine, independent of the OS binding.
 * SPDX-License-Identifier: Apache-2.0
 *
 * The QNX resource manager and POSIX host driver share this interface for
 * policy loading, frame evaluation, latch control and telemetry.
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
    /* Pinned signer used to verify candidate policies. */
    uint8_t  signer_pub[32];
    int      signer_bound;

    /* Last accepted envelope; only a successful load replaces it. Callers
     * serialize loads and evaluations on the same gate. */
    uint8_t  policy_bytes[SG_MAX_POLICY_BYTES];
    size_t   policy_len;      /* payload bytes, i.e. the SGBF image          */
    size_t   sealed_len;      /* whole envelope incl. prefix + signature     */

    /* Candidate storage only. After validation the envelope is copied to
     * policy_bytes; every borrowed pointer in the accepted prog refers there. */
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

/* Install a sealed policy:
 *   - verify signature (Ed25519 over the domain-separated digest)
 *   - verify payload hash
 *   - framing (magic/ABI/sizes/CRC)          -> SG_PANIC_TAMPER on failure
 *   - static verification (opcodes/grants)   -> SG_PANIC_VERIFIER
 *   - replace the program and increment generation after all checks pass
 * A rejected load records the failure without changing the latch or the live
 * policy. If there was no accepted policy, the gate continues to block.
 *
 * Returns 0 on success; on failure returns the negative reason code
 * (-SG_PANIC_TAMPER / -SG_PANIC_VERIFIER / -SG_PANIC_INSN_BUDGET) so the caller
 * can report exactly which layer rejected it.
 */
int sg_gate_load_policy(sg_gate_t *g, const uint8_t *sealed, size_t len);

/* Evaluate one CAN frame. Never returns a verdict outside SG_VERDICT_*.
 * The gate's counters and history are updated exactly once per call. */
void sg_gate_eval(sg_gate_t *g, const sg_can_frame_t *frame, sg_vm_result_t *out);

/* Evaluate using the supplied ingress identity. sg_gate_eval() passes
 * SG_INGRESS_UNBOUND when no ingress identity is available. */
void sg_gate_eval_from(sg_gate_t *g, const sg_can_frame_t *frame,
                       uint32_t ingress, sg_vm_result_t *out);

/* ------------------------------------------------------------------------- */
/* Restart from the last known good policy                                   */
/* ------------------------------------------------------------------------- */

/* Platform callbacks for the persisted boot epoch and sealed policy:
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

/* Returns 1 after attempting to load a stored policy on restart; the caller
 * must latch with SG_PANIC_RESTART even if verification failed. Returns 0 on
 * first boot or when no image was read, and -1 for invalid arguments or an
 * epoch read error. */
int sg_gate_boot_from_lkg(sg_gate_t *g, sg_lkg_io_t *io);

/* The gate's current envelope, for the platform to mirror to its LKG file. NULL
 * or 0 when no verified program is installed. */
const uint8_t *sg_gate_sealed_bytes(const sg_gate_t *g, size_t *out_len);

/* Record the reason and suspend evaluation. Only the transition into the
 * latched state increments stats.panics. */
void sg_gate_latch(sg_gate_t *g, uint32_t reason);

/* Operator recovery: only clears the latch when `token` matches
 * SG_LATCH_CLEAR_TOKEN. Returns 0 on success, -1 on wrong token.
 * Clearing resumes evaluation of an installed policy. With no verified
 * policy, the gate continues to block. */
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

/* Resource manager: report the node's ingress and frame length, not payload. */
size_t sg_gate_format_telemetry_from(const sg_gate_t *g,
                                     const sg_can_frame_t *frame,
                                     const sg_vm_result_t *res,
                                     uint32_t ingress, char *buf, size_t cap);

/* Host replay: also report the validated frame payload, as lowercase hex. */
size_t sg_gate_format_telemetry_sim(const sg_gate_t *g,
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
