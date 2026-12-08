/* sg_vm.h — deterministic, non-JIT eBPF bytecode engine.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Three strictly separated stages, each with its own failure namespace so a
 * sabotage test can prove *which* layer rejected an attack:
 *
 *   sg_program_load()    framing/transport: magic, ABI, sizes, sigblock CRC
 *   sg_program_verify()  static safety: opcodes, bounds, no loops, grants
 *   sg_vm_exec()         runtime: deterministic interpretation, no JIT,
 *                        no host memory writes outside the VM stack, hard
 *                        instruction budget, no syscalls, no clock, no RNG
 *
 * The VM never allocates, never calls into the OS, and produces identical
 * results on QNX 8.0 aarch64le and on a macOS/Linux host. That determinism is
 * what makes `eval.sh` a trustworthy gate.
 */
#ifndef SG_VM_H
#define SG_VM_H

#include "sg_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Loaded, verified program handle. All pointers alias the caller's blob;
 * nothing is copied, so the blob must outlive the handle. */
typedef struct sg_program {
    sg_bpf_hdr_t      hdr;
    const sg_bpf_insn_t *insns;
    const uint16_t   *rule_start;   /* hdr.rule_count entries */
    uint32_t          policy_hash;  /* LE prefix of SHA-256(payload) */
    const uint8_t    *blob;
    size_t            blob_len;
} sg_program_t;

typedef struct sg_vm_result {
    uint32_t verdict;      /* SG_VERDICT_PASS / _BLOCK / _FAULT */
    uint32_t rule;         /* 1-based rule id, or 0 */
    uint32_t insn_used;    /* instructions actually executed */
    uint32_t fault_code;   /* SG_VM_FAULT_* when verdict == SG_VERDICT_FAULT */
} sg_vm_result_t;

/* Runtime fault codes (fail-closed, never silently pass a frame). */
#define SG_VM_FAULT_NONE 0u
#define SG_VM_FAULT_BUDGET 1u     /* instruction budget exhausted            */
#define SG_VM_FAULT_STACK 2u      /* stack access outside [-512, 0)          */
#define SG_VM_FAULT_CTX 3u        /* out-of-range frame context read         */
#define SG_VM_FAULT_OPCODE 4u     /* opcode that passed verify but not exec  */
#define SG_VM_FAULT_DIVZERO 5u    /* division by a runtime zero              */
#define SG_VM_FAULT_BADRETURN 6u  /* return value outside SG_VERDICT_*       */
#define SG_VM_FAULT_HELPER 7u     /* helper id out of range at runtime       */

/* Stage 1: framing + CRC. Returns enum sg_load_status. */
int sg_program_load(const uint8_t *blob, size_t len, sg_program_t *out);

/* Stage 2: static verification. Returns enum sg_verify_status.
 * Must be called after a successful sg_program_load() on the same handle.
 *
 * Integration plan C8 (fuel bound): the verifier also computes the LONGEST
 * execution path through the control-flow graph and refuses the program when
 * that exceeds `budget`. Backward jumps are already rejected, so the CFG is a
 * DAG and the longest path is a sound upper bound on instructions executed --
 * i.e. an admitted program provably cannot exhaust its budget at run time. A
 * helper CALL counts as one instruction, like any other. The runtime budget
 * check stays as defence in depth against a handle that skipped verification. */
int sg_program_verify(const sg_program_t *prog);

/* Longest path length found by the last successful sg_program_verify(), in
 * instructions, or 0 when the verifier has not run on this handle. Exposed so
 * the compiler/CLI can print "max path N of budget B" (C8 acceptance). */
uint32_t sg_program_max_path(const sg_program_t *prog);

/* Stage 3: execute against one CAN frame.
 * `res` must be non-NULL. Always returns 0 (execution cannot abort the
 * process); inspect res->verdict and res->fault_code. Deterministic: the same
 * (program, frame) pair always yields the same (verdict, rule, insn_used).
 */
int sg_vm_exec(const sg_program_t *prog, const sg_can_frame_t *frame,
               sg_vm_result_t *res);

/* C7: the same interpreter, told which ingress port the frame arrived on.
 * `ingress` is returned by helper SG_HELPER_INGRESS and is never derived from
 * frame contents, so it cannot be forged by whoever wrote the bytes.
 *
 * sg_vm_exec() is now a sg_vm_exec_from(..., SG_INGRESS_UNBOUND, ...) wrapper,
 * so the call sites that have no path keep compiling and keep the old meaning:
 * "this frame has no verified sender identity". A policy that requires
 * ingress == SG_INGRESS_CHASSIS therefore BLOCKS an unbound frame. */
int sg_vm_exec_from(const sg_program_t *prog, const sg_can_frame_t *frame,
                    uint32_t ingress, sg_vm_result_t *res);

/* Tell a would-be helper what an id maps to. Exposed for the test suite and
 * the CLI's simulation mode; the VM calls exactly this function. */
int sg_can_id_class(uint32_t can_id);

/* Human-readable names, used by eval output and the JSON report. Never NULL. */
const char *sg_load_status_name(int status);
const char *sg_verify_status_name(int status);
const char *sg_vm_fault_name(uint32_t code);
const char *sg_verdict_name(uint32_t verdict);

/* ------------------------------------------------------------------------- */
/* Policy container: rules + program, plus the canonical hash                 */
/* ------------------------------------------------------------------------- */

/* Compute the 32-bit policy hash advertised in telemetry: the little-endian
 * first four bytes of SHA-256 over the instruction block bytes (not the
 * header and not the rule table), so a no-op re-pack cannot change identity. */
uint32_t sg_policy_hash32(const sg_bpf_insn_t *insns, uint32_t insn_count);

/* Validate the rule table: strictly ascending, within [0, insn_count),
 * capped at SG_MAX_RULES, and rule_count implied by the blob. Returns
 * SG_LOAD_ERR_RULES on any violation (also used by the loader). */
int sg_rules_check(const uint16_t *rule_start, uint32_t rule_count,
                   uint32_t insn_count);

/* Map an executed instruction to the 1-based rule that contains it. */
uint32_t sg_rule_for_insn(const sg_program_t *prog, uint32_t insn_index);

#ifdef __cplusplus
}
#endif

#endif /* SG_VM_H */
