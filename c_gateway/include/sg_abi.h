/* Sealed-SDV / qnx-bpf-gate — stable host/gateway ABI.
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * This header is the single source of truth shared by:
 *   - c_gateway/   the QNX resource manager + deterministic eBPF VM
 *   - rust_cli/    the sealed-gate-cli host tool
 *   - eval.sh / sabotage.py   the frozen verification suite
 *
 * Every structure here is fixed-width, explicitly little-endian on the wire,
 * and has a golden-encoded byte sequence asserted by BOTH the C and the Rust
 * test suites.  Never reorder or resize a field: append a versioned variant.
 *
 * On-disk policy blob layout ("a .bpf policy image"):
 *
 *   [0 .. 19]                       sg_bpf_hdr_t
 *   [20 .. 20+2*rule_count)         uint16 rule_start[rule_count]  (LE,
 *                                   ascending instruction indices, 0 allowed)
 *   [align8 .. ]                    sg_bpf_insn_t[insn_count]
 *   [end - 46 .. end)               sigblock trailer (see below)
 *
 * rule_start[k] is the instruction index at which rule (k+1) begins, so the
 * evaluator can attribute a blocked frame to a human-readable rule id.  The
 * offset of the instruction block is the first 8-byte aligned offset at or
 * after the rule table, which keeps aarch64 faulting-align behaviour free of
 * unaligned 8-byte loads on the interpreter hot path.
 */
#ifndef SG_ABI_H
#define SG_ABI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SG_ABI_VERSION 1u

/* ------------------------------------------------------------------------- */
/* Limits                                                                     */
/* ------------------------------------------------------------------------- */

/* Classic CAN 2.0B: at most 8 payload bytes. CAN FD is out of scope. */
#define SG_CAN_MAX_DLC 8

/* Hard instruction budget cap. A policy may ask for less, never more. */
#define SG_MAX_INSN_PER_INVOCATION 4096u

#define SG_MAX_PROGRAM_INSNS 1024u
#define SG_MAX_RULES 32u
#define SG_MAX_POLICY_BYTES (96u * 1024u)

#define SG_HEADER_BYTES ((uint32_t)sizeof(sg_bpf_hdr_t))
#define SG_ALIGN8(x) (((x) + 7u) & ~7u)

/* ------------------------------------------------------------------------- */
/* Deterministic eBPF subset (uBPF ABI compatible)                            */
/* ------------------------------------------------------------------------- */

/* opcode == operation | source | class, exactly as in uBPF / Linux eBPF. */
#define SG_BPF_CLASS_MASK 0x07u
#define SG_BPF_LD 0x00u
#define SG_BPF_LDX 0x01u
#define SG_BPF_ST 0x02u
#define SG_BPF_STX 0x03u
#define SG_BPF_ALU 0x04u
#define SG_BPF_JMP 0x05u
#define SG_BPF_JMP32 0x06u
#define SG_BPF_ALU64 0x07u

#define SG_BPF_OP_ADD 0x00u
#define SG_BPF_OP_SUB 0x10u
#define SG_BPF_OP_MUL 0x20u
#define SG_BPF_OP_DIV 0x30u
#define SG_BPF_OP_OR 0x40u
#define SG_BPF_OP_AND 0x50u
#define SG_BPF_OP_LSH 0x60u
#define SG_BPF_OP_RSH 0x70u
#define SG_BPF_OP_NEG 0x80u
#define SG_BPF_OP_MOD 0x90u
#define SG_BPF_OP_XOR 0xa0u
#define SG_BPF_OP_MOV 0xb0u
#define SG_BPF_OP_ARSH 0xc0u
#define SG_BPF_OP_END 0xd0u

#define SG_BPF_JA 0x00u
#define SG_BPF_JEQ 0x10u
#define SG_BPF_JGT 0x20u
#define SG_BPF_JGE 0x30u
#define SG_BPF_JSET 0x40u
#define SG_BPF_JNE 0x50u
#define SG_BPF_JSGT 0x60u
#define SG_BPF_JSGE 0x70u
#define SG_BPF_CALL 0x80u
#define SG_BPF_EXIT 0x90u
#define SG_BPF_JLT 0xa0u
#define SG_BPF_JLE 0xb0u
#define SG_BPF_JSLT 0xc0u
#define SG_BPF_JSLE 0xd0u

#define SG_BPF_SRC_K 0x00u
#define SG_BPF_SRC_X 0x08u

#define SG_BPF_W 0x00u
#define SG_BPF_H 0x08u
#define SG_BPF_B 0x10u
#define SG_BPF_DW 0x18u
#define SG_BPF_IMM 0x00u
#define SG_BPF_MEM 0x60u

/* The only relative-call helpers the loader allows; imm == helper id, exactly
 * like uBPF's external helper dispatch. Anything else fails the verifier. */
#define SG_HELPER_UNKNOWN_ID 0u   /* (can_id)  -> SG_VERDICT_*                */
#define SG_HELPER_PAYLOAD_U64 1u  /* (offset)  -> 8 payload bytes             */
#define SG_HELPER_INGRESS 2u     /* ()         -> ingress port (C7)          */
#define SG_HELPER_COUNT 3u

/* Ingress ports (integration plan C7). The identity of a sender is the PATH its
 * frames arrive on, not anything inside the frame, so a compromised producer
 * cannot forge it by writing different bytes. Port 0 means "unbound": a
 * call site that has no path (the POSIX sim, unit tests) reports 0, which no
 * real port ever is, so a policy that checks for chassis (1) fails closed on an
 * unbound sender rather than passing it. */
#define SG_INGRESS_UNBOUND 0u
#define SG_INGRESS_CHASSIS 1u
#define SG_INGRESS_INFOTAINMENT 2u

#define SG_BPF_REG_COUNT 11u
#define SG_BPF_REG_FP 10u
#define SG_BPF_STACK_SIZE 512u    /* bytes */
#define SG_BPF_STACK_SLOTS (SG_BPF_STACK_SIZE / 8u)

/* Classification of a CAN id: shared by the helper and the host CLI so the
 * "unknown id" policy can be written without a per-id table. */
#define SG_CAN_ID_CLASS_UNKNOWN 0u
#define SG_CAN_ID_CLASS_STEERING 1u
#define SG_CAN_ID_CLASS_THROTTLE 2u
#define SG_CAN_ID_CLASS_TELEMETRY 3u

typedef struct __attribute__((packed)) sg_bpf_insn {
    uint8_t  opcode;
    uint8_t  dst_src;   /* low nibble = dst, high nibble = src */
    int16_t  offset;
    int32_t  imm;
} sg_bpf_insn_t;

typedef struct __attribute__((packed)) sg_bpf_hdr {
    uint8_t  magic[4];      /* "SGBF" */
    uint16_t abi_version;   /* SG_ABI_VERSION */
    uint16_t insn_count;    /* 1..SG_MAX_PROGRAM_INSNS */
    uint32_t budget;        /* 1..SG_MAX_INSN_PER_INVOCATION */
    uint32_t ctx_policy;    /* 0 = default pass, 1 = default block (fail-safe) */
    uint16_t rule_count;    /* 0..SG_MAX_RULES */
    uint16_t reserved;      /* must be 0 */
} sg_bpf_hdr_t;

/* ------------------------------------------------------------------------- */
/* Sigblock trailer                                                           */
/* ------------------------------------------------------------------------- */

/* The trailer is the last SG_SIGBLOCK_BYTES of every policy blob:
 *
 *   [0..8)   0x1b 0x99 0x26 0xa2 0x6e 0x51 0x3c 0x18   ("SIGBLOCK" tag)
 *   [8..10)  trailer_version : uint16 LE (== SG_SIGBLOCK_VERSION)
 *   [10..42) initial_hash    : uint8[32] (host-supplied policy provenance)
 *   [42..46) crc32           : uint32 LE (zlib/IEEE 802.3 over bytes[0..42)
 *                                          of the trailer region AND every
 *                                          preceding byte of the blob;
 *                                          see sg_crc32_span() in sg_sign.h)
 */
#define SG_SIGBLOCK_VERSION 1u
#define SG_SIGBLOCK_TAG 0x183c516ea226991bull
#define SG_SIGBLOCK_TAG_BYTES 8u
#define SG_SIGBLOCK_BYTES (8u + 2u + 32u + 4u)

#define SG_MAX_BYTECODE_BYTES \
    (SG_HEADER_BYTES + (2u * SG_MAX_RULES) + \
     (SG_MAX_PROGRAM_INSNS * (uint32_t)sizeof(sg_bpf_insn_t)) + SG_SIGBLOCK_BYTES)

/* sg_program_load() result codes. 0 is success; every other value is a
 * human-readable distinct failure so sabotage tests can name the exact layer
 * that rejected a crafted blob. */
enum sg_load_status {
    SG_LOAD_OK = 0,
    SG_LOAD_ERR_SHORT = 1,     /* blob too short for header/insns/trailer    */
    SG_LOAD_ERR_MAGIC = 2,     /* bad "SGBF" magic                           */
    SG_LOAD_ERR_ABI = 3,       /* abi_version mismatch                       */
    SG_LOAD_ERR_INSNS = 4,     /* insn_count out of range                    */
    SG_LOAD_ERR_RULES = 5,     /* rule_count / rule_start[] invalid          */
    SG_LOAD_ERR_BUDGET = 6,    /* budget 0 or > SG_MAX_INSN_PER_INVOCATION   */
    SG_LOAD_ERR_CRC = 7,       /* sigblock CRC mismatch                      */
    SG_LOAD_ERR_TRAILER = 8    /* sigblock tag/version mismatch              */
};

/* Static verifier result codes (a loaded blob must also pass these). */
enum sg_verify_status {
    SG_VERIFY_OK = 0,
    SG_VERIFY_ERR_OPCODE = 1,    /* unknown opcode/class                      */
    SG_VERIFY_ERR_REG = 2,       /* register index out of range               */
    SG_VERIFY_ERR_TARGET = 3,    /* jump/call target outside program          */
    SG_VERIFY_ERR_BACKWARD = 4,  /* backward jump: no loops, guaranteed exit  */
    SG_VERIFY_ERR_NOEXIT = 5,    /* last instruction is not EXIT              */
    SG_VERIFY_ERR_REACH = 6,     /* unreachable instruction                   */
    SG_VERIFY_ERR_STACK = 7,     /* stack access out of bounds/alignment      */
    SG_VERIFY_ERR_HELPER = 8,    /* call to unregistered helper               */
    SG_VERIFY_ERR_WRITE_CTX = 9, /* store into immutable frame context        */
    SG_VERIFY_ERR_DIVZERO = 10,  /* division/modulo by immediate zero         */
    SG_VERIFY_ERR_SHIFT = 11,    /* shift count >= 64 for an immediate        */
    SG_VERIFY_ERR_GRANT = 12,    /* policy never reads the frame (grant deny) */
    SG_VERIFY_ERR_DEPTH = 13,    /* call/subprogram depth exhausted           */
    SG_VERIFY_ERR_FUEL = 14      /* longest CFG path exceeds the budget (C8)  */
};

/* ------------------------------------------------------------------------- */
/* CAN frame (userspace ingestion + VM context; 16 packed bytes)              */
/* ------------------------------------------------------------------------- */

typedef struct __attribute__((packed)) sg_can_frame {
    uint32_t can_id;    /* 0..0x1FFFFFFF; no flag bits */
    uint8_t  dlc;       /* 0..SG_CAN_MAX_DLC */
    uint8_t  flags;     /* bit0 = extended id, bit1 = RTR, rest must be 0 */
    uint16_t seq;       /* sender sequence number, informational only */
    uint8_t  data[SG_CAN_MAX_DLC];
} sg_can_frame_t;

#define SG_CTX_OFF_ID 0u
#define SG_CTX_OFF_DLC 4u
#define SG_CTX_OFF_FLAGS 5u
#define SG_CTX_OFF_SEQ 6u
#define SG_CTX_OFF_DATA 8u
#define SG_CTX_SIZE ((uint32_t)sizeof(sg_can_frame_t))

/* ------------------------------------------------------------------------- */
/* Verdicts                                                                   */
/* ------------------------------------------------------------------------- */

#define SG_VERDICT_PASS 0u
#define SG_VERDICT_BLOCK 1u
#define SG_VERDICT_FAULT 2u

/* ------------------------------------------------------------------------- */
/* devctl interface                                                           */
/* ------------------------------------------------------------------------- */

#define SG_DCMD_CANGATE_POLICY_LOAD 0xD001u /* write bytes, returns info     */
#define SG_DCMD_CANGATE_POLICY_INFO 0xD002u /* read sg_policy_info_t         */
#define SG_DCMD_CANGATE_PANIC_LATCH 0xD003u /* write u64 reason; idempotent  */
#define SG_DCMD_CANGATE_LATCH_CLEAR 0xD004u /* write u64 token               */
#define SG_DCMD_CANGATE_STATS 0xD005u       /* read sg_stats_t               */

#define SG_LATCH_CLEAR_TOKEN 0x53474c4154434852ull /* "SGLATCHR" */

enum sg_panic_reason {
    SG_PANIC_NONE = 0,
    SG_PANIC_TAMPER = 1,      /* CRC/tag/magic/ABI rejection               */
    SG_PANIC_VERIFIER = 2,    /* static verifier rejection                 */
    SG_PANIC_INSN_BUDGET = 3, /* runtime budget exhausted                  */
    SG_PANIC_MEMORY = 4,      /* VM memory violation                       */
    SG_PANIC_INTERNAL = 5,
    SG_PANIC_OPERATOR = 6,    /* explicit operator latch                   */
    SG_PANIC_RESTART = 7      /* boot after a restart: policy re-verified,
                               * gate latched until an operator clears (C9)  */
};

typedef struct __attribute__((packed)) sg_policy_info {
    uint32_t abi_version;
    uint32_t policy_hash;   /* first 4 bytes of SHA-256(insn block), LE */
    uint32_t insn_count;
    uint32_t budget;
    uint32_t rules;
    uint32_t generation;    /* increments per accepted load */
    uint32_t latched;
    uint32_t panic_reason;
} sg_policy_info_t;

typedef struct __attribute__((packed)) sg_stats {
    uint64_t accepted;
    uint64_t blocked;
    uint64_t dropped;
    uint64_t faults;
    uint64_t tamper;
    uint64_t runs;      /* accepted policy loads */
    uint64_t panics;    /* latch fires           */
    uint64_t nonce;     /* chain nonce, docs/ARCHITECTURE.md */
} sg_stats_t;

/* ------------------------------------------------------------------------- */
/* Telemetry wire format                                                      */
/* ------------------------------------------------------------------------- */

/* One JSON object per line, fixed key order, integers only, no floats:
 *
 * {"v":1,"cid":291,"dlc":8,"verdict":1,"rule":2,"insn":37,
 *  "policy":3735928559,"gen":4,"accepted":12,"blocked":3,"dropped":0,
 *  "faults":0,"tamper":0,"latched":0,"runs":4,"panics":0}
 *
 * Exactly one of accepted/blocked/dropped/faults increments per record, so a
 * reader can cross-check the counters without trusting the verdict field.
 * Everything is an application counter of our own gateway; nothing here is a
 * measurement of QNX-provided software (QNX License §4.6(i)).
 */
#define SG_TELEMETRY_JSON_MAX 320u

/* ------------------------------------------------------------------------- */
/* Fixed protocol identifiers used by both sides                              */
/* ------------------------------------------------------------------------- */

/* CAN ids of the synthetic DBC in dbc/sealed_sdv.dbc. */
#define SG_CAN_ID_STEERING 0x120u
#define SG_CAN_ID_THROTTLE 0x130u
#define SG_CAN_ID_TELEMETRY 0x1A0u
#define SG_CAN_ID_SPOOF 0x7FFu

/* Steering torque limits (raw counts) shared with the DBC description. */
#define SG_STEER_TORQUE_LIMIT 2000

#ifdef __cplusplus
}
#endif

#endif /* SG_ABI_H */
