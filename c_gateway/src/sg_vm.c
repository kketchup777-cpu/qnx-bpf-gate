/* sg_vm.c — deterministic, non-JIT eBPF bytecode engine of the Sealed-SDV
 * gateway. SPDX-License-Identifier: Apache-2.0
 *
 * Three strictly separated stages (docs/CONTRACTS.md §2 and §5):
 *
 *   sg_program_load()    framing/transport: length, magic, ABI, sizes, rule
 *                        table, sigblock tag/version, CRC-32
 *   sg_program_verify()  static safety: opcode whitelist, register bounds,
 *                        forward-only control flow, reachability, stack
 *                        discipline, helper ids, grants
 *   sg_vm_exec()         runtime: interpretation, hard instruction budget,
 *                        bounded memory model, no JIT, no host calls
 *
 * Style rules for this file, because the same object file is linked into the
 * QNX 8.0 aarch64le resource manager and into the host test binaries:
 *
 *   - C99 only, no allocation, no globals, no OS headers, no threads, no
 *     clock, no RNG, no floating point. Every decision is a pure function of
 *     the blob and the frame, so QNX and macOS/Linux agree byte for byte.
 *   - Every multi-byte read out of the blob goes through memcpy or through an
 *     explicit little-endian byte decoder: the packed structs in sg_abi.h are
 *     not 8-aligned by construction and aarch64 faults on unaligned accesses.
 *   - Memory safety does not depend on the caller having run the verifier.
 *     sg_vm_exec() re-checks the handle, the program counter, the register
 *     indices, the helper ids and every memory access it performs.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "sg_abi.h"
#include "sg_crypto.h"
#include "sg_vm.h"

/* ------------------------------------------------------------------------- */
/* On-disk layout guards (docs/CONTRACTS.md §2)                              */
/*                                                                           */
/* The framing arithmetic below assumes these three sizes. If a contract    */
/* change ever resizes them the build fails here instead of mis-parsing a    */
/* policy blob at runtime.                                                   */
/* ------------------------------------------------------------------------- */

typedef char sg_vm_hdr_size_check[(sizeof(sg_bpf_hdr_t) == 20u) ? 1 : -1];
typedef char sg_vm_insn_size_check[(sizeof(sg_bpf_insn_t) == 8u) ? 1 : -1];
typedef char sg_vm_ctx_size_check[(sizeof(sg_can_frame_t) == 16u) ? 1 : -1];

/* Bit fields of an eBPF opcode byte, spelled out once. */
#define SG_VM_OPCODE_MASK 0xf0u  /* operation nibble                       */
#define SG_VM_SRC_BIT 0x08u      /* source bit: 0 = immediate, 1 = register */
#define SG_VM_MODE_MASK 0xe0u    /* memory mode bits (MEM == 0x60)          */
#define SG_VM_SIZE_MASK 0x18u    /* B / H / W / DW selector                 */
#define SG_VM_REG_MASK 0x0fu
#define SG_VM_REG_SHIFT 4u
#define SG_VM_REG_CTX 1u         /* r1: read-only frame context             */

/* Sigblock tag bytes, docs/CONTRACTS.md §2 (little endian 0x183c516ea226991b). */
static const uint8_t sg_vm_sigblock_tag[SG_SIGBLOCK_TAG_BYTES] = {
    0x1bu, 0x99u, 0x26u, 0xa2u, 0x6eu, 0x51u, 0x3cu, 0x18u
};

/* ------------------------------------------------------------------------- */
/* Small, alignment-safe helpers                                             */
/* ------------------------------------------------------------------------- */

static uint16_t sg_peek_u16(const uint8_t *p)
{
    return (uint16_t)(((uint32_t)p[0] | ((uint32_t)p[1] << 8u)) & 0xffffu);
}

static uint32_t sg_peek_u32(const uint8_t *p)
{
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8u) |
           ((uint32_t)p[2] << 16u) |
           ((uint32_t)p[3] << 24u);
}

/* Bit-cast helpers. memcpy instead of a pointer cast keeps the conversion
 * well defined and warning-clean under -Wconversion / -Wcast-qual. */
static int32_t sg_as_i32(uint32_t v)
{
    int32_t s;
    memcpy(&s, &v, sizeof s);
    return s;
}

static int64_t sg_as_i64(uint64_t v)
{
    int64_t s;
    memcpy(&s, &v, sizeof s);
    return s;
}

/* Is `ptr .. ptr+need` inside the loaded blob? When the handle carries no blob
 * span (a caller built sg_program_t by hand) we cannot attribute the pointer
 * and treat the caller's promise as authoritative. */
static int sg_bytes_within(const uint8_t *blob, size_t blob_len,
                           const void *ptr, size_t need)
{
    uintptr_t base;
    uintptr_t addr;
    size_t off;

    if (blob == NULL || blob_len == 0u) {
        return 1;
    }
    if (ptr == NULL) {
        return 0;
    }
    base = (uintptr_t)(const void *)blob;
    addr = (uintptr_t)ptr;
    if (addr < base) {
        return 0;
    }
    off = (size_t)(addr - base);
    if (off > blob_len) {
        return 0;
    }
    return (need <= blob_len - off) ? 1 : 0;
}

static uint32_t sg_ldst_size(uint8_t opcode)
{
    switch ((uint32_t)opcode & SG_VM_SIZE_MASK) {
    case SG_BPF_W:
        return 4u;
    case SG_BPF_H:
        return 2u;
    case SG_BPF_B:
        return 1u;
    case SG_BPF_DW:
        return 8u;
    default:
        return 0u;
    }
}

/* LDX/ST/STX only exist in BPF_MEM mode in this subset. */
static int sg_ldst_mode_ok(uint8_t opcode)
{
    return ((uint32_t)opcode & SG_VM_MODE_MASK) == (uint32_t)SG_BPF_MEM;
}

static int sg_alu_op_ok(uint32_t op)
{
    switch (op) {
    case SG_BPF_OP_ADD:
    case SG_BPF_OP_SUB:
    case SG_BPF_OP_MUL:
    case SG_BPF_OP_DIV:
    case SG_BPF_OP_OR:
    case SG_BPF_OP_AND:
    case SG_BPF_OP_LSH:
    case SG_BPF_OP_RSH:
    case SG_BPF_OP_NEG:
    case SG_BPF_OP_MOD:
    case SG_BPF_OP_XOR:
    case SG_BPF_OP_MOV:
    case SG_BPF_OP_ARSH:
        return 1;
    default:
        return 0;
    }
}

static int sg_jmp_op_ok(uint32_t op)
{
    switch (op) {
    case SG_BPF_JEQ:
    case SG_BPF_JGT:
    case SG_BPF_JGE:
    case SG_BPF_JSET:
    case SG_BPF_JNE:
    case SG_BPF_JSGT:
    case SG_BPF_JSGE:
    case SG_BPF_JLT:
    case SG_BPF_JLE:
    case SG_BPF_JSLT:
    case SG_BPF_JSLE:
        return 1;
    default:
        return 0;
    }
}

/* ------------------------------------------------------------------------- */
/* Instruction decoding, shared by the verifier and the interpreter           */
/* ------------------------------------------------------------------------- */

typedef struct sg_insn_decoded {
    uint32_t cls;      /* SG_BPF_* class                                    */
    uint32_t op;       /* operation nibble                                  */
    uint32_t src_form; /* zero when the source is an immediate              */
    uint32_t dst;      /* 0..10                                             */
    uint32_t src;      /* 0..10 (base register for LDX, value for STX)      */
    int16_t  offset;
    int32_t  imm;
    uint32_t size;     /* bytes for LDX/ST/STX, else 0                      */
} sg_insn_decoded_t;

static int sg_decode(const sg_bpf_insn_t *insn, sg_insn_decoded_t *d)
{
    const uint8_t *raw = (const uint8_t *)(const void *)insn;
    uint8_t opcode;
    uint8_t regs;
    uint16_t off16;
    uint32_t imm32;

    /* Field-by-field little-endian decode of the 8-byte wire format
     * (opcode, dst_src, offset i16 LE, imm i32 LE). memcpy plus sg_peek_u*()
     * keeps this fault-free on aarch64, which cannot serve an unaligned
     * 16/32-bit load, and free of any host-endianness assumption. */
    memcpy(&opcode, raw, 1u);
    memcpy(&regs, raw + 1, 1u);
    off16 = sg_peek_u16(raw + 2);
    imm32 = sg_peek_u32(raw + 4);
    memcpy(&d->offset, &off16, sizeof d->offset);
    memcpy(&d->imm, &imm32, sizeof d->imm);

    d->dst = (uint32_t)(regs & (uint8_t)SG_VM_REG_MASK);
    d->src = (uint32_t)((uint32_t)(regs >> SG_VM_REG_SHIFT) &
                        (uint32_t)SG_VM_REG_MASK);
    d->cls = (uint32_t)opcode & (uint32_t)SG_BPF_CLASS_MASK;
    d->op = (uint32_t)opcode & SG_VM_OPCODE_MASK;
    d->src_form = (uint32_t)opcode & SG_VM_SRC_BIT;
    d->size = 0u;

    if (d->dst >= (uint32_t)SG_BPF_REG_COUNT || d->src >= (uint32_t)SG_BPF_REG_COUNT) {
        return SG_VERIFY_ERR_REG;
    }
    if (d->cls == SG_BPF_LDX || d->cls == SG_BPF_ST || d->cls == SG_BPF_STX) {
        if (sg_ldst_mode_ok(opcode)) {
            d->size = sg_ldst_size(opcode);
        }
    }
    return SG_VERIFY_OK;
}

/* ------------------------------------------------------------------------- */
/* Static bounds predicates (verifier side)                                   */
/* ------------------------------------------------------------------------- */

/* Stack: base r10 only, negative offsets inside [-512, -1], DW 8-aligned,
 * H 2-aligned, and the last accessed byte must stay below r10. */
static int sg_stack_ok(int16_t offset, uint32_t size)
{
    int64_t off = (int64_t)offset;

    if (size == 0u || size > 8u) {
        return 0;
    }
    if (off >= 0) {
        return 0;
    }
    if (off < -(int64_t)SG_BPF_STACK_SIZE) {
        return 0;
    }
    if (off + (int64_t)size > 0) {
        return 0;
    }
    if (size == 8u && (off % 8) != 0) {
        return 0;
    }
    if (size == 2u && (off % 2) != 0) {
        return 0;
    }
    return 1;
}

/* Frame context: base r1, non-negative offset, [off, off+size) <= 16 bytes. */
static int sg_ctx_ok(int16_t offset, uint32_t size)
{
    int64_t off = (int64_t)offset;

    if (size == 0u || size > 8u) {
        return 0;
    }
    if (off < 0) {
        return 0;
    }
    return (off + (int64_t)size <= (int64_t)SG_CTX_SIZE) ? 1 : 0;
}

/* Strictly forward jump, target inside [0, insn_count). */
static int sg_forward_ok(uint32_t index, int16_t offset, uint32_t count)
{
    int64_t target;

    if (offset <= 0) {
        return SG_VERIFY_ERR_BACKWARD;
    }
    target = (int64_t)index + 1 + (int64_t)offset;
    if (target < 0 || target >= (int64_t)count) {
        return SG_VERIFY_ERR_TARGET;
    }
    return SG_VERIFY_OK;
}

/* ------------------------------------------------------------------------- */
/* Per-instruction verification (docs/CONTRACTS.md §5)                        */
/* ------------------------------------------------------------------------- */

static int sg_verify_insn(const sg_insn_decoded_t *d, uint32_t index,
                          uint32_t count, int *grant)
{
    switch (d->cls) {
    case SG_BPF_LD:
        /* No absolute / 64-bit-immediate load class in this subset. */
        return SG_VERIFY_ERR_OPCODE;

    case SG_BPF_LDX:
        if (d->size == 0u) {
            return SG_VERIFY_ERR_OPCODE;
        }
        if (d->dst == (uint32_t)SG_BPF_REG_FP) {
            /* The frame pointer is read-only: no load may retarget it. */
            return SG_VERIFY_ERR_REG;
        }
        if (d->src == SG_VM_REG_CTX) {
            *grant = 1;
            return sg_ctx_ok(d->offset, d->size) ? SG_VERIFY_OK : SG_VERIFY_ERR_STACK;
        }
        if (d->src == (uint32_t)SG_BPF_REG_FP) {
            return sg_stack_ok(d->offset, d->size) ? SG_VERIFY_OK : SG_VERIFY_ERR_STACK;
        }
        /* Every other base would be an unverifiable pointer. */
        return SG_VERIFY_ERR_STACK;

    case SG_BPF_ST:
        if (d->size == 0u) {
            return SG_VERIFY_ERR_OPCODE;
        }
        /* ST is the immediate form; the register form is STX. */
        if (d->src != 0u) {
            return SG_VERIFY_ERR_OPCODE;
        }
        if (d->dst == SG_VM_REG_CTX) {
            return SG_VERIFY_ERR_WRITE_CTX;
        }
        if (d->dst != (uint32_t)SG_BPF_REG_FP) {
            return SG_VERIFY_ERR_STACK;
        }
        return sg_stack_ok(d->offset, d->size) ? SG_VERIFY_OK : SG_VERIFY_ERR_STACK;

    case SG_BPF_STX:
        if (d->size == 0u) {
            return SG_VERIFY_ERR_OPCODE;
        }
        if (d->dst == SG_VM_REG_CTX) {
            return SG_VERIFY_ERR_WRITE_CTX;
        }
        if (d->dst != (uint32_t)SG_BPF_REG_FP) {
            return SG_VERIFY_ERR_STACK;
        }
        if (d->src == SG_VM_REG_CTX) {
            *grant = 1;
        }
        return sg_stack_ok(d->offset, d->size) ? SG_VERIFY_OK : SG_VERIFY_ERR_STACK;

    case SG_BPF_ALU:
    case SG_BPF_ALU64:
        if (!sg_alu_op_ok(d->op)) {
            return SG_VERIFY_ERR_OPCODE; /* includes SG_BPF_OP_END */
        }
        if (d->dst == (uint32_t)SG_BPF_REG_FP) {
            /* r10 may only be read, as a store/load base. */
            return SG_VERIFY_ERR_REG;
        }
        if (d->src_form == (uint32_t)SG_BPF_SRC_X) {
            /* d->src was range-checked by sg_decode(). */
            if (d->src == (uint32_t)SG_BPF_REG_FP) {
                /* Reading r10 as an arithmetic operand is the only way to
                 * synthesise a pointer, so it is not a legal source either. */
                return SG_VERIFY_ERR_REG;
            }
        } else if (d->src != 0u) {
            return SG_VERIFY_ERR_OPCODE;
        }
        if (d->op == SG_BPF_OP_NEG) {
            return (d->src_form == (uint32_t)SG_BPF_SRC_K) ? SG_VERIFY_OK
                                                           : SG_VERIFY_ERR_OPCODE;
        }
        if (d->src_form == (uint32_t)SG_BPF_SRC_K) {
            if ((d->op == SG_BPF_OP_DIV || d->op == SG_BPF_OP_MOD) && d->imm == 0) {
                return SG_VERIFY_ERR_DIVZERO;
            }
            if (d->op == SG_BPF_OP_LSH || d->op == SG_BPF_OP_RSH ||
                d->op == SG_BPF_OP_ARSH) {
                if (d->imm < 0 || d->imm >= 64) {
                    return SG_VERIFY_ERR_SHIFT;
                }
            }
        }
        return SG_VERIFY_OK;

    case SG_BPF_JMP:
    case SG_BPF_JMP32:
        if (d->op == SG_BPF_CALL) {
            if (d->cls == SG_BPF_JMP32) {
                return SG_VERIFY_ERR_OPCODE;
            }
            if (d->src_form != (uint32_t)SG_BPF_SRC_K || d->src != 0u) {
                return SG_VERIFY_ERR_OPCODE;
            }
            if (d->imm < 0 || (uint32_t)d->imm >= (uint32_t)SG_HELPER_COUNT) {
                return SG_VERIFY_ERR_HELPER;
            }
            *grant = 1;
            return SG_VERIFY_OK;
        }
        if (d->op == SG_BPF_EXIT) {
            if (d->cls == SG_BPF_JMP32) {
                return SG_VERIFY_ERR_OPCODE;
            }
            if (d->src_form != (uint32_t)SG_BPF_SRC_K || d->src != 0u) {
                return SG_VERIFY_ERR_OPCODE;
            }
            return SG_VERIFY_OK;
        }
        if (d->op == SG_BPF_JA) {
            if (d->src_form != (uint32_t)SG_BPF_SRC_K || d->src != 0u) {
                return SG_VERIFY_ERR_OPCODE;
            }
            return sg_forward_ok(index, d->offset, count);
        }
        if (!sg_jmp_op_ok(d->op)) {
            return SG_VERIFY_ERR_OPCODE;
        }
        if (d->src_form != (uint32_t)SG_BPF_SRC_X && d->src != 0u) {
            return SG_VERIFY_ERR_OPCODE;
        }
        return sg_forward_ok(index, d->offset, count);

    default:
        return SG_VERIFY_ERR_OPCODE;
    }
}

/* Mark a successor in the reachability bitmap (out-of-range = program falls
 * off the end, which the NOEXIT rule rejects). */
static void sg_mark(uint8_t *reachable, uint32_t target, uint32_t count)
{
    if (target < count) {
        reachable[target] = 1u;
    }
}

/* ------------------------------------------------------------------------- */
/* Stage 3 helpers: bounded memory model                                     */
/* ------------------------------------------------------------------------- */

/* Load `size` little-endian bytes from a register base.
 *
 * The VM owns two addressable regions: the 16-byte read-only copy of the frame
 * (r1) and the 512-byte stack below r10. Anything else is a fault. Addresses
 * are compared by identity against the two region pointers, so a bogus base
 * cannot be silently redirected to a valid region. */
static int sg_mem_read(uint64_t ctx_addr, const uint8_t *ctx,
                       uint64_t stack_addr, const uint8_t *stack,
                       uint64_t base, int16_t offset, uint32_t size,
                       uint64_t *out, uint32_t *fault)
{
    int64_t off = (int64_t)offset;
    const uint8_t *region;
    size_t index;
    uint32_t i;
    uint64_t value = 0u;

    *out = 0u;
    if (size == 0u || size > 8u) {
        *fault = SG_VM_FAULT_OPCODE;
        return 0;
    }
    if (base == ctx_addr) {
        if (off < 0 || off + (int64_t)size > (int64_t)SG_CTX_SIZE) {
            *fault = SG_VM_FAULT_CTX;
            return 0;
        }
        region = ctx;
        index = (size_t)off;
    } else if (base == stack_addr) {
        if (off >= 0 || off < -(int64_t)SG_BPF_STACK_SIZE ||
            off + (int64_t)size > 0) {
            *fault = SG_VM_FAULT_STACK;
            return 0;
        }
        region = stack;
        index = (size_t)((int64_t)SG_BPF_STACK_SIZE + off);
    } else {
        *fault = SG_VM_FAULT_STACK;
        return 0;
    }
    for (i = 0u; i < size; i++) {
        value |= (uint64_t)region[index + (size_t)i] << (8u * i);
    }
    *out = value;
    return 1;
}

/* Store `size` little-endian bytes into the stack. The frame context is
 * read-only, so a store that resolves to r1 is a fault, not a write. */
static int sg_mem_write(uint64_t ctx_addr, uint64_t stack_addr, uint8_t *stack,
                        uint64_t base, int16_t offset, uint32_t size,
                        uint64_t value, uint32_t *fault)
{
    int64_t off = (int64_t)offset;
    size_t index;
    uint32_t i;

    if (size == 0u || size > 8u) {
        *fault = SG_VM_FAULT_OPCODE;
        return 0;
    }
    if (base == ctx_addr) {
        *fault = SG_VM_FAULT_STACK; /* immutable frame context */
        return 0;
    }
    if (base != stack_addr) {
        *fault = SG_VM_FAULT_STACK;
        return 0;
    }
    if (off >= 0 || off < -(int64_t)SG_BPF_STACK_SIZE ||
        off + (int64_t)size > 0) {
        *fault = SG_VM_FAULT_STACK;
        return 0;
    }
    index = (size_t)((int64_t)SG_BPF_STACK_SIZE + off);
    for (i = 0u; i < size; i++) {
        stack[index + (size_t)i] = (uint8_t)((value >> (8u * i)) & 0xffu);
    }
    return 1;
}

/* Helper 0: SG_HELPER_UNKNOWN_ID. The contract calls it "unknown_id(can_id)"
 * while the VM's register convention is r1 = frame context pointer, so both
 * call styles are honoured deterministically: when r1 still holds the context
 * pointer the id is read from the frame, otherwise the low 32 bits of r1 are
 * the id. */
static uint64_t sg_helper_id_class(uint64_t arg, uint64_t ctx_addr,
                                   const uint8_t *ctx)
{
    uint32_t can_id;

    if (arg == ctx_addr) {
        can_id = sg_peek_u32(ctx + SG_CTX_OFF_ID);
    } else {
        can_id = (uint32_t)(arg & 0xffffffffu);
    }
    return (uint64_t)(uint32_t)sg_can_id_class(can_id);
}

/* Helper 1: SG_HELPER_PAYLOAD_U64. Argument in r1 is a byte offset 0..=7; the
 * result is the little-endian 8-byte window data[off..8], zero past dlc. */
static uint64_t sg_helper_payload_u64(uint64_t arg, const uint8_t *ctx,
                                      uint32_t *fault)
{
    uint32_t off;
    uint32_t dlc;
    uint32_t i;
    uint64_t value = 0u;

    if (arg > 7u) {
        *fault = SG_VM_FAULT_HELPER;
        return 0u;
    }
    off = (uint32_t)arg;
    dlc = (uint32_t)ctx[SG_CTX_OFF_DLC];
    if (dlc > (uint32_t)SG_CAN_MAX_DLC) {
        dlc = (uint32_t)SG_CAN_MAX_DLC;
    }
    for (i = 0u; i < 8u; i++) {
        if (off + i < dlc) {
            value |= (uint64_t)ctx[SG_CTX_OFF_DATA + off + i] << (8u * i);
        }
    }
    return value;
}

/* Conditional jump evaluation. Returns 1 when the opcode is understood. */
static int sg_jmp_take(uint32_t op, uint64_t lhs, uint64_t rhs, int is32,
                       int *take)
{
    uint64_t a = is32 ? (lhs & 0xffffffffu) : lhs;
    uint64_t b = is32 ? (rhs & 0xffffffffu) : rhs;
    int32_t sa;
    int32_t sb;
    int64_t la;
    int64_t lb;

    switch (op) {
    case SG_BPF_JEQ:
        *take = (a == b) ? 1 : 0;
        return 1;
    case SG_BPF_JNE:
        *take = (a != b) ? 1 : 0;
        return 1;
    case SG_BPF_JGT:
        *take = (a > b) ? 1 : 0;
        return 1;
    case SG_BPF_JGE:
        *take = (a >= b) ? 1 : 0;
        return 1;
    case SG_BPF_JLT:
        *take = (a < b) ? 1 : 0;
        return 1;
    case SG_BPF_JLE:
        *take = (a <= b) ? 1 : 0;
        return 1;
    case SG_BPF_JSET:
        *take = ((a & b) != 0u) ? 1 : 0;
        return 1;
    case SG_BPF_JSGT:
    case SG_BPF_JSGE:
    case SG_BPF_JSLT:
    case SG_BPF_JSLE:
        if (is32) {
            sa = sg_as_i32((uint32_t)a);
            sb = sg_as_i32((uint32_t)b);
            la = (int64_t)sa;
            lb = (int64_t)sb;
        } else {
            la = sg_as_i64(a);
            lb = sg_as_i64(b);
        }
        if (op == SG_BPF_JSGT) {
            *take = (la > lb) ? 1 : 0;
        } else if (op == SG_BPF_JSGE) {
            *take = (la >= lb) ? 1 : 0;
        } else if (op == SG_BPF_JSLT) {
            *take = (la < lb) ? 1 : 0;
        } else {
            *take = (la <= lb) ? 1 : 0;
        }
        return 1;
    default:
        return 0;
    }
}

/* ------------------------------------------------------------------------- */
/* Stage 1: framing + CRC                                                     */
/* ------------------------------------------------------------------------- */

int sg_program_load(const uint8_t *blob, size_t len, sg_program_t *out)
{
    sg_bpf_hdr_t hdr;
    uint32_t insn_count;
    uint32_t rule_count;
    uint32_t budget;
    size_t rule_off;
    size_t rule_end;
    size_t insn_off;
    size_t need;
    size_t i;
    const uint8_t *trailer;

    if (blob == NULL || out == NULL) {
        return SG_LOAD_ERR_SHORT;
    }
    if (len < (size_t)SG_HEADER_BYTES + (size_t)SG_SIGBLOCK_BYTES) {
        return SG_LOAD_ERR_SHORT;
    }

    memcpy(&hdr, blob, sizeof hdr);

    if (hdr.magic[0] != (uint8_t)'S' || hdr.magic[1] != (uint8_t)'G' ||
        hdr.magic[2] != (uint8_t)'B' || hdr.magic[3] != (uint8_t)'F') {
        return SG_LOAD_ERR_MAGIC;
    }
    if ((uint32_t)hdr.abi_version != (uint32_t)SG_ABI_VERSION) {
        return SG_LOAD_ERR_ABI;
    }
    if (hdr.reserved != 0u) {
        /* A non-zero reserved field is a header variant this build does not
         * know how to frame, i.e. an ABI mismatch rather than a size error. */
        return SG_LOAD_ERR_ABI;
    }

    insn_count = (uint32_t)hdr.insn_count;
    if (insn_count < 1u || insn_count > (uint32_t)SG_MAX_PROGRAM_INSNS) {
        return SG_LOAD_ERR_INSNS;
    }
    budget = hdr.budget;
    if (budget < 1u || budget > (uint32_t)SG_MAX_INSN_PER_INVOCATION) {
        return SG_LOAD_ERR_BUDGET;
    }
    rule_count = (uint32_t)hdr.rule_count;
    if (rule_count > (uint32_t)SG_MAX_RULES) {
        return SG_LOAD_ERR_RULES;
    }

    rule_off = (size_t)SG_HEADER_BYTES;
    rule_end = rule_off + (size_t)rule_count * 2u;
    insn_off = (size_t)SG_ALIGN8((uint32_t)rule_end);
    need = insn_off + (size_t)insn_count * sizeof(sg_bpf_insn_t) +
           (size_t)SG_SIGBLOCK_BYTES;

    /* Exact framing: truncated blobs and trailing bytes are both rejected. */
    if (len != need) {
        return SG_LOAD_ERR_SHORT;
    }

    /* Padding between the rule table and the 8-aligned instruction block. */
    for (i = rule_end; i < insn_off; i++) {
        if (blob[i] != 0u) {
            return SG_LOAD_ERR_RULES;
        }
    }

    if (sg_rules_check((const uint16_t *)(const void *)(blob + rule_off),
                       rule_count, insn_count) != (int)SG_LOAD_OK) {
        return SG_LOAD_ERR_RULES;
    }

    trailer = blob + (len - (size_t)SG_SIGBLOCK_BYTES);
    if (memcmp(trailer, sg_vm_sigblock_tag, (size_t)SG_SIGBLOCK_TAG_BYTES) != 0) {
        return SG_LOAD_ERR_TRAILER;
    }
    if (sg_peek_u16(trailer + (size_t)SG_SIGBLOCK_TAG_BYTES) !=
        (uint16_t)SG_SIGBLOCK_VERSION) {
        return SG_LOAD_ERR_TRAILER;
    }
    if (sg_crc32(blob, len - 4u) !=
        sg_peek_u32(trailer + (size_t)SG_SIGBLOCK_TAG_BYTES + 2u + 32u)) {
        return SG_LOAD_ERR_CRC;
    }

    out->hdr = hdr;
    out->insns = (const sg_bpf_insn_t *)(const void *)(blob + insn_off);
    out->rule_start = (const uint16_t *)(const void *)(blob + rule_off);
    out->policy_hash = sg_policy_hash32(out->insns, insn_count);
    out->blob = blob;
    out->blob_len = len;
    return SG_LOAD_OK;
}

/* ------------------------------------------------------------------------- */
/* Stage 2: static verification                                               */
/* ------------------------------------------------------------------------- */

/* C8 scratch: 1024 instructions x 4 bytes. Static for allocation-freedom. */
static uint32_t maxpath[SG_MAX_PROGRAM_INSNS];
static uint32_t sg_max_path_cache;

int sg_program_verify(const sg_program_t *prog)
{
    uint8_t reachable[SG_MAX_PROGRAM_INSNS];
    uint32_t count;
    uint32_t rule_count;
    uint32_t i;
    int grant = 0;

    if (prog == NULL || prog->insns == NULL) {
        return SG_VERIFY_ERR_OPCODE;
    }
    count = (uint32_t)prog->hdr.insn_count;
    if (count < 1u || count > (uint32_t)SG_MAX_PROGRAM_INSNS) {
        return SG_VERIFY_ERR_OPCODE;
    }
    if (!sg_bytes_within(prog->blob, prog->blob_len, (const void *)prog->insns,
                         (size_t)count * sizeof(sg_bpf_insn_t))) {
        return SG_VERIFY_ERR_OPCODE;
    }
    rule_count = (uint32_t)prog->hdr.rule_count;
    if (rule_count > (uint32_t)SG_MAX_RULES) {
        return SG_VERIFY_ERR_OPCODE;
    }
    if (rule_count > 0u) {
        if (prog->rule_start == NULL) {
            return SG_VERIFY_ERR_OPCODE;
        }
        if (!sg_bytes_within(prog->blob, prog->blob_len,
                             (const void *)prog->rule_start,
                             (size_t)rule_count * 2u)) {
            return SG_VERIFY_ERR_OPCODE;
        }
        if (sg_rules_check(prog->rule_start, rule_count, count) !=
            (int)SG_LOAD_OK) {
            return SG_VERIFY_ERR_OPCODE;
        }
    }

    memset(reachable, 0, sizeof reachable);
    reachable[0] = 1u;

    /* Every legal edge points forward, so a single ascending pass over the
     * program both validates the instruction and propagates reachability:
     * when we reach index i, every possible predecessor has been processed. */
    for (i = 0u; i < count; i++) {
        sg_bpf_insn_t insn;
        sg_insn_decoded_t d;
        int status;

        memcpy(&insn, prog->insns + i, sizeof insn);
        status = sg_decode(&insn, &d);
        if (status != (int)SG_VERIFY_OK) {
            return status;
        }
        status = sg_verify_insn(&d, i, count, &grant);
        if (status != (int)SG_VERIFY_OK) {
            return status;
        }
        if (reachable[i] == 0u) {
            continue;
        }
        if (d.cls == SG_BPF_JMP || d.cls == SG_BPF_JMP32) {
            if (d.op == SG_BPF_EXIT) {
                continue;
            }
            if (d.op == SG_BPF_JA) {
                sg_mark(reachable, (uint32_t)((int64_t)i + 1 + (int64_t)d.offset),
                        count);
                continue;
            }
            if (d.op != SG_BPF_CALL) {
                sg_mark(reachable,
                        (uint32_t)((int64_t)i + 1 + (int64_t)d.offset), count);
            }
        }
        sg_mark(reachable, i + 1u, count);
    }

    /* The trailing instruction must be the program's verdict. */
    {
        sg_bpf_insn_t last;
        sg_insn_decoded_t d;

        memcpy(&last, prog->insns + (count - 1u), sizeof last);
        if (sg_decode(&last, &d) != (int)SG_VERIFY_OK) {
            return SG_VERIFY_ERR_NOEXIT;
        }
        if (d.cls != SG_BPF_JMP || d.op != SG_BPF_EXIT) {
            return SG_VERIFY_ERR_NOEXIT;
        }
    }

    for (i = 0u; i < count; i++) {
        if (reachable[i] == 0u) {
            return SG_VERIFY_ERR_REACH;
        }
    }

    if (grant == 0) {
        return SG_VERIFY_ERR_GRANT;
    }

    /* C8 fuel bound. Backward jumps and forward-only call targets are already
     * rejected above, so the CFG is a DAG and the longest path through it is a
     * sound upper bound on how many instructions any execution can run. If that
     * bound exceeds `budget`, the program is refused here instead of faulting
     * later: an admitted program provably cannot exhaust its budget.
     *
     * One descending pass suffices -- every successor of instruction i has an
     * index > i, so walking i from count-1 down to 0 finds all successors solved.
     *
     * `maxpath` is static (4 KB) because the verifier must stay allocation-free
     * (CONTRACTS §11); single-threaded dispatch makes that safe (C2).
     */
    {
        uint32_t i2;
        uint32_t longest = 0u;

        memset(maxpath, 0, sizeof maxpath);
        /* DESCENDING: every successor of i2 is at a higher index (backward jumps
         * are rejected), so solving high indices first means maxpath[i2 + 1] and
         * every jump target are already known. */
        for (i2 = count; i2 > 0u; i2--) {
            sg_bpf_insn_t ins_i;
            sg_insn_decoded_t di;
            uint32_t best = 0u;

            (void)memcpy(&ins_i, prog->insns + (i2 - 1u), sizeof ins_i);
            if (sg_decode(&ins_i, &di) != (int)SG_VERIFY_OK) {
                continue;                       /* already rejected above */
            }
            {
                int is_jmp = (di.cls == (uint32_t)SG_BPF_JMP ||
                              di.cls == (uint32_t)SG_BPF_JMP32);
                int is_exit = is_jmp && di.op == (uint32_t)SG_BPF_EXIT;

                if (!is_exit) {
                    /* Every non-EXIT instruction falls through to i+1. A JA has
                     * ONLY its target; a conditional or a CALL has both. */
                    if (is_jmp && di.op == (uint32_t)SG_BPF_JA) {
                        int64_t target =
                            (int64_t)(i2 - 1u) + 1 + (int64_t)di.offset;

                        if (target >= 0 && target < (int64_t)count) {
                            best = maxpath[target];
                        }
                    } else {
                        if (i2 < count) {
                            best = maxpath[i2];
                        }
                        if (is_jmp) {
                            int64_t target =
                                (int64_t)(i2 - 1u) + 1 + (int64_t)di.offset;

                            if (target >= 0 && target < (int64_t)count &&
                                maxpath[target] > best) {
                                best = maxpath[target];
                            }
                        }
                    }
                }
            }
            maxpath[i2 - 1u] = 1u + best;
            if (maxpath[i2 - 1u] > longest) {
                longest = maxpath[i2 - 1u];
            }
        }

        sg_max_path_cache = longest;
        if (longest > (uint32_t)prog->hdr.budget) {
            return SG_VERIFY_ERR_FUEL;
        }
    }
    return SG_VERIFY_OK;
}

/* C8: the longest path the last successful verification proved, so the CLI can
 * print "max path N of budget B". Kept out of sg_program_t so the handle stays a
 * pure view over the caller's bytes (CONTRACTS §5). */
uint32_t sg_program_max_path(const sg_program_t *prog)
{
    (void)prog;
    return sg_max_path_cache;
}

/* ------------------------------------------------------------------------- */
/* Stage 3: interpretation                                                    */
/* ------------------------------------------------------------------------- */

/* C7 keeps one interpreter: the port is a parameter, not a second code path.
 * (The wrapper is appended after the definition, see below.) */
int sg_vm_exec_from(const sg_program_t *prog, const sg_can_frame_t *frame,
                    uint32_t ingress, sg_vm_result_t *res)
{
    uint64_t reg[SG_BPF_REG_COUNT];
    uint8_t stack_bytes[SG_BPF_STACK_SIZE];
    uint8_t ctx_bytes[SG_CTX_SIZE];
    uint64_t ctx_addr;
    uint64_t stack_addr;
    uint32_t count;
    uint32_t budget;
    uint32_t pc = 0u;
    uint32_t used = 0u;
    uint32_t stop_index = 0u;
    /* Rule attribution. `stop_index` is where execution ended, which for a
     * folded verdict tree is always the single trailing EXIT -- attributing to
     * that index reports the LAST rule for every frame, which is worse than
     * useless in an incident report. Instead we remember the last conditional
     * jump that was actually taken: in a rule tree that jump is the edge out of
     * the rule that decided the frame, so its index names the guilty rule. */
    uint32_t rule_index = 0u;
    int rule_index_set = 0;
    uint32_t verdict = SG_VERDICT_FAULT;
    uint32_t fault = SG_VM_FAULT_NONE;

    if (res == NULL) {
        return 0;
    }
    res->verdict = SG_VERDICT_FAULT;
    res->rule = 0u;
    res->insn_used = 0u;
    res->fault_code = SG_VM_FAULT_NONE;

    if (prog == NULL || prog->insns == NULL) {
        res->fault_code = SG_VM_FAULT_OPCODE;
        return 0;
    }
    if (frame == NULL) {
        res->fault_code = SG_VM_FAULT_CTX;
        return 0;
    }
    count = (uint32_t)prog->hdr.insn_count;
    if (count < 1u || count > (uint32_t)SG_MAX_PROGRAM_INSNS) {
        res->fault_code = SG_VM_FAULT_OPCODE;
        return 0;
    }
    if (!sg_bytes_within(prog->blob, prog->blob_len, (const void *)prog->insns,
                         (size_t)count * sizeof(sg_bpf_insn_t))) {
        res->fault_code = SG_VM_FAULT_OPCODE;
        return 0;
    }
    /* Load already clamped this; the clamp here keeps a hand-built handle
     * from turning the budget into an unbounded loop. */
    budget = prog->hdr.budget;
    if (budget > (uint32_t)SG_MAX_INSN_PER_INVOCATION) {
        budget = (uint32_t)SG_MAX_INSN_PER_INVOCATION;
    }

    memset(reg, 0, sizeof reg);
    memset(stack_bytes, 0, sizeof stack_bytes);
    memcpy(ctx_bytes, frame, (size_t)SG_CTX_SIZE);

    ctx_addr = (uint64_t)(uintptr_t)(const void *)ctx_bytes;
    stack_addr = (uint64_t)(uintptr_t)(const void *)(stack_bytes + SG_BPF_STACK_SIZE);

    /* Fail-closed initial return value: a program that never writes r0 does
     * not get to pass a frame by accident. */
    reg[0] = (uint64_t)SG_VERDICT_BLOCK;
    reg[SG_VM_REG_CTX] = ctx_addr;
    reg[SG_BPF_REG_FP] = stack_addr;

    for (;;) {
        sg_bpf_insn_t insn;
        sg_insn_decoded_t d;
        int done = 0;

        if (pc >= count) {
            /* Only reachable through a disagreement with the verifier. */
            verdict = SG_VERDICT_FAULT;
            fault = SG_VM_FAULT_OPCODE;
            break;
        }
        stop_index = pc;
        if (used >= budget) {
            verdict = SG_VERDICT_FAULT;
            fault = SG_VM_FAULT_BUDGET;
            break;
        }
        memcpy(&insn, prog->insns + pc, sizeof insn);
        if (sg_decode(&insn, &d) != (int)SG_VERIFY_OK) {
            verdict = SG_VERDICT_FAULT;
            fault = SG_VM_FAULT_OPCODE;
            break;
        }
        used += 1u; /* every executed instruction counts, the EXIT included */

        switch (d.cls) {
        case SG_BPF_LDX: {
            uint64_t value = 0u;
            uint32_t mfault = SG_VM_FAULT_NONE;

            if (d.size == 0u) {
                verdict = SG_VERDICT_FAULT;
                fault = SG_VM_FAULT_OPCODE;
                done = 1;
                break;
            }
            if (!sg_mem_read(ctx_addr, ctx_bytes, stack_addr, stack_bytes,
                             reg[d.src], d.offset, d.size, &value, &mfault)) {
                verdict = SG_VERDICT_FAULT;
                fault = mfault;
                done = 1;
                break;
            }
            reg[d.dst] = value;
            pc += 1u;
            break;
        }

        case SG_BPF_ST:
        case SG_BPF_STX: {
            uint64_t value;
            uint32_t mfault = SG_VM_FAULT_NONE;

            if (d.size == 0u) {
                verdict = SG_VERDICT_FAULT;
                fault = SG_VM_FAULT_OPCODE;
                done = 1;
                break;
            }
            value = (d.cls == SG_BPF_ST) ? (uint64_t)(int64_t)d.imm
                                         : reg[d.src];
            if (!sg_mem_write(ctx_addr, stack_addr, stack_bytes, reg[d.dst],
                              d.offset, d.size, value, &mfault)) {
                verdict = SG_VERDICT_FAULT;
                fault = mfault;
                done = 1;
                break;
            }
            pc += 1u;
            break;
        }

        case SG_BPF_ALU:
        case SG_BPF_ALU64: {
            int is32 = (d.cls == SG_BPF_ALU) ? 1 : 0;
            uint64_t lhs = reg[d.dst];
            uint64_t rhs = (d.src_form == (uint32_t)SG_BPF_SRC_X)
                               ? reg[d.src]
                               : (uint64_t)(int64_t)d.imm;
            uint64_t b = is32 ? (rhs & 0xffffffffu) : rhs;

            if (!sg_alu_op_ok(d.op)) {
                verdict = SG_VERDICT_FAULT;
                fault = SG_VM_FAULT_OPCODE;
                done = 1;
                break;
            }
            if ((d.op == SG_BPF_OP_DIV || d.op == SG_BPF_OP_MOD) && b == 0u) {
                /* Never perform the division: no CPU trap, ever. */
                verdict = SG_VERDICT_FAULT;
                fault = SG_VM_FAULT_DIVZERO;
                done = 1;
                break;
            }
            if (is32) {
                uint32_t a32 = (uint32_t)(lhs & 0xffffffffu);
                uint32_t b32 = (uint32_t)b;
                uint32_t r32 = 0u;

                switch (d.op) {
                case SG_BPF_OP_ADD:
                    r32 = (uint32_t)(a32 + b32);
                    break;
                case SG_BPF_OP_SUB:
                    r32 = (uint32_t)(a32 - b32);
                    break;
                case SG_BPF_OP_MUL:
                    r32 = (uint32_t)(a32 * b32);
                    break;
                case SG_BPF_OP_DIV:
                    r32 = (uint32_t)(a32 / b32);
                    break;
                case SG_BPF_OP_MOD:
                    r32 = (uint32_t)(a32 % b32);
                    break;
                case SG_BPF_OP_OR:
                    r32 = (uint32_t)(a32 | b32);
                    break;
                case SG_BPF_OP_AND:
                    r32 = (uint32_t)(a32 & b32);
                    break;
                case SG_BPF_OP_XOR:
                    r32 = (uint32_t)(a32 ^ b32);
                    break;
                case SG_BPF_OP_LSH:
                    r32 = (uint32_t)(a32 << (b32 & 31u));
                    break;
                case SG_BPF_OP_RSH:
                    r32 = (uint32_t)(a32 >> (b32 & 31u));
                    break;
                case SG_BPF_OP_ARSH:
                    r32 = (uint32_t)(sg_as_i32(a32) >> (int32_t)(b32 & 31u));
                    break;
                case SG_BPF_OP_NEG:
                    r32 = (uint32_t)(0u - a32);
                    break;
                case SG_BPF_OP_MOV:
                    r32 = b32;
                    break;
                default:
                    verdict = SG_VERDICT_FAULT;
                    fault = SG_VM_FAULT_OPCODE;
                    done = 1;
                    break;
                }
                if (done != 0) {
                    break;
                }
                reg[d.dst] = (uint64_t)r32;
            } else {
                uint64_t r64 = 0u;

                switch (d.op) {
                case SG_BPF_OP_ADD:
                    r64 = lhs + b;
                    break;
                case SG_BPF_OP_SUB:
                    r64 = lhs - b;
                    break;
                case SG_BPF_OP_MUL:
                    r64 = lhs * b;
                    break;
                case SG_BPF_OP_DIV:
                    r64 = lhs / b;
                    break;
                case SG_BPF_OP_MOD:
                    r64 = lhs % b;
                    break;
                case SG_BPF_OP_OR:
                    r64 = lhs | b;
                    break;
                case SG_BPF_OP_AND:
                    r64 = lhs & b;
                    break;
                case SG_BPF_OP_XOR:
                    r64 = lhs ^ b;
                    break;
                case SG_BPF_OP_LSH:
                    r64 = lhs << (b & 63u);
                    break;
                case SG_BPF_OP_RSH:
                    r64 = lhs >> (b & 63u);
                    break;
                case SG_BPF_OP_ARSH:
                    r64 = (uint64_t)(sg_as_i64(lhs) >> (b & 63u));
                    break;
                case SG_BPF_OP_NEG:
                    r64 = 0u - lhs;
                    break;
                case SG_BPF_OP_MOV:
                    r64 = b;
                    break;
                default:
                    verdict = SG_VERDICT_FAULT;
                    fault = SG_VM_FAULT_OPCODE;
                    done = 1;
                    break;
                }
                if (done != 0) {
                    break;
                }
                reg[d.dst] = r64;
            }
            pc += 1u;
            break;
        }

        case SG_BPF_JMP:
        case SG_BPF_JMP32: {
            int64_t target;
            int take = 0;

            if (d.op == SG_BPF_EXIT) {
                if (d.cls == SG_BPF_JMP32) {
                    verdict = SG_VERDICT_FAULT;
                    fault = SG_VM_FAULT_OPCODE;
                } else if (reg[0] == (uint64_t)SG_VERDICT_PASS) {
                    verdict = SG_VERDICT_PASS;
                } else if (reg[0] == (uint64_t)SG_VERDICT_BLOCK) {
                    verdict = SG_VERDICT_BLOCK;
                } else {
                    verdict = SG_VERDICT_FAULT;
                    fault = SG_VM_FAULT_BADRETURN;
                }
                done = 1;
                break;
            }
            if (d.op == SG_BPF_CALL) {
                uint32_t hid;
                uint32_t hfault = SG_VM_FAULT_NONE;

                if (d.cls == SG_BPF_JMP32 || d.imm < 0) {
                    verdict = SG_VERDICT_FAULT;
                    fault = SG_VM_FAULT_HELPER;
                    done = 1;
                    break;
                }
                hid = (uint32_t)d.imm;
                if (hid == (uint32_t)SG_HELPER_UNKNOWN_ID) {
                    reg[0] = sg_helper_id_class(reg[SG_VM_REG_CTX], ctx_addr,
                                                ctx_bytes);
                } else if (hid == (uint32_t)SG_HELPER_INGRESS) {
                    /* C7: the port comes from the call site's dispatch table,
                     * never from the frame, so identical bytes written to two
                     * paths are distinguishable and the producer cannot forge
                     * it. Takes no argument and deliberately does not satisfy
                     * the grant rule: reading ingress says who sent the frame,
                     * not that the frame was inspected. */
                    reg[0] = (uint64_t)(uint32_t)ingress;
                } else if (hid == (uint32_t)SG_HELPER_PAYLOAD_U64) {
                    reg[0] = sg_helper_payload_u64(reg[SG_VM_REG_CTX], ctx_bytes,
                                                   &hfault);
                    if (hfault != SG_VM_FAULT_NONE) {
                        verdict = SG_VERDICT_FAULT;
                        fault = hfault;
                        done = 1;
                        break;
                    }
                } else {
                    verdict = SG_VERDICT_FAULT;
                    fault = SG_VM_FAULT_HELPER;
                    done = 1;
                    break;
                }
                pc += 1u;
                break;
            }
            if (d.op != SG_BPF_JA && !sg_jmp_op_ok(d.op)) {
                verdict = SG_VERDICT_FAULT;
                fault = SG_VM_FAULT_OPCODE;
                done = 1;
                break;
            }
            target = (int64_t)pc + 1 + (int64_t)d.offset;
            if (target < 0 || target >= (int64_t)count) {
                verdict = SG_VERDICT_FAULT;
                fault = SG_VM_FAULT_OPCODE;
                done = 1;
                break;
            }
            if (d.op == SG_BPF_JA) {
                take = 1;
            } else {
                uint64_t rhs = (d.src_form == (uint32_t)SG_BPF_SRC_X)
                                   ? reg[d.src]
                                   : (uint64_t)(int64_t)d.imm;
                if (!sg_jmp_take(d.op, reg[d.dst], rhs,
                                 (d.cls == SG_BPF_JMP32) ? 1 : 0, &take)) {
                    verdict = SG_VERDICT_FAULT;
                    fault = SG_VM_FAULT_OPCODE;
                    done = 1;
                    break;
                }
            }
            if (take != 0 && d.op != SG_BPF_JA) {
                /* Only *conditional* edges carry rule identity. An unconditional
                 * JA is how every action block funnels into the single trailing
                 * EXIT, so counting it would overwrite the real decision edge
                 * with the last rule's epilogue -- the exact bug that made every
                 * frame report rule 4.
                 *
                 * `pc` indexes the jump itself, i.e. the instruction whose test
                 * fired, which is what `rule_start[]` brackets. */
                rule_index = pc;
                rule_index_set = 1;
            }
            pc = (take != 0) ? (uint32_t)target : pc + 1u;
            break;
        }

        default:
            verdict = SG_VERDICT_FAULT;
            fault = SG_VM_FAULT_OPCODE;
            done = 1;
            break;
        }

        if (done != 0) {
            break;
        }
    }

    if (verdict == SG_VERDICT_FAULT && fault == SG_VM_FAULT_NONE) {
        fault = SG_VM_FAULT_OPCODE;
    }
    res->verdict = verdict;
    /* `rule` answers "which rule blocked this frame", so a PASS carries 0:
     * nothing fired. Programmeers read this field in incident reports, and a
     * PASS that names a rule would be actively misleading. */
    if (verdict == SG_VERDICT_PASS) {
        res->rule = 0u;
    } else {
        res->rule = sg_rule_for_insn(prog, rule_index_set != 0 ? rule_index
                                                             : stop_index);
    }
    res->insn_used = used;
    res->fault_code = fault;
    return 0;
}

/* The unbound wrapper: a call site with no path (POSIX sim, unit tests) reports
 * SG_INGRESS_UNBOUND, which a policy requiring a concrete port will reject. */
int sg_vm_exec(const sg_program_t *prog, const sg_can_frame_t *frame,
               sg_vm_result_t *res)
{
    return sg_vm_exec_from(prog, frame, SG_INGRESS_UNBOUND, res);
}


/* ------------------------------------------------------------------------- */
/* CAN id classification                                                      */
/* ------------------------------------------------------------------------- */

int sg_can_id_class(uint32_t can_id)
{
    switch (can_id) {
    case SG_CAN_ID_STEERING:
        return SG_CAN_ID_CLASS_STEERING;
    case SG_CAN_ID_THROTTLE:
        return SG_CAN_ID_CLASS_THROTTLE;
    case SG_CAN_ID_TELEMETRY:
        return SG_CAN_ID_CLASS_TELEMETRY;
    default:
        return SG_CAN_ID_CLASS_UNKNOWN;
    }
}

/* ------------------------------------------------------------------------- */
/* Policy container helpers                                                   */
/* ------------------------------------------------------------------------- */

uint32_t sg_policy_hash32(const sg_bpf_insn_t *insns, uint32_t insn_count)
{
    sg_sha256_ctx sha;
    uint8_t digest[32];

    sg_sha256_init(&sha);
    if (insns != NULL && insn_count > 0u) {
        if (insn_count > (uint32_t)SG_MAX_PROGRAM_INSNS) {
            insn_count = (uint32_t)SG_MAX_PROGRAM_INSNS;
        }
        sg_sha256_update(&sha, (const void *)insns,
                         (size_t)insn_count * sizeof(sg_bpf_insn_t));
    }
    sg_sha256_final(&sha, digest);

    /* Little-endian first four bytes: identical on aarch64le and arm64. */
    return sg_peek_u32(digest);
}

int sg_rules_check(const uint16_t *rule_start, uint32_t rule_count,
                   uint32_t insn_count)
{
    const uint8_t *base = (const uint8_t *)(const void *)rule_start;
    uint32_t previous = 0u;
    uint32_t i;

    if (rule_count > (uint32_t)SG_MAX_RULES) {
        return SG_LOAD_ERR_RULES;
    }
    if (rule_count == 0u) {
        return SG_LOAD_OK;
    }
    if (rule_start == NULL) {
        return SG_LOAD_ERR_RULES;
    }
    for (i = 0u; i < rule_count; i++) {
        uint32_t value = (uint32_t)sg_peek_u16(base + (size_t)i * 2u);

        if (value >= insn_count) {
            return SG_LOAD_ERR_RULES;
        }
        if (i > 0u && value <= previous) {
            return SG_LOAD_ERR_RULES;
        }
        previous = value;
    }
    return SG_LOAD_OK;
}

uint32_t sg_rule_for_insn(const sg_program_t *prog, uint32_t insn_index)
{
    uint32_t rule_count;
    uint32_t found = 0u;
    uint32_t i;

    if (prog == NULL || prog->rule_start == NULL) {
        return 0u;
    }
    rule_count = (uint32_t)prog->hdr.rule_count;
    if (rule_count > (uint32_t)SG_MAX_RULES) {
        rule_count = (uint32_t)SG_MAX_RULES;
    }
    if (rule_count == 0u) {
        return 0u;
    }
    if (!sg_bytes_within(prog->blob, prog->blob_len, (const void *)prog->rule_start,
                         (size_t)rule_count * 2u)) {
        return 0u;
    }
    {
        const uint8_t *base = (const uint8_t *)(const void *)prog->rule_start;

        for (i = 0u; i < rule_count; i++) {
            uint32_t start = (uint32_t)sg_peek_u16(base + (size_t)i * 2u);

            if (start <= insn_index) {
                found = i + 1u;
            } else {
                break;
            }
        }
    }
    return found;
}

/* ------------------------------------------------------------------------- */
/* Human-readable names (never NULL, no allocation)                           */
/* ------------------------------------------------------------------------- */

const char *sg_load_status_name(int status)
{
    switch (status) {
    case SG_LOAD_OK:
        return "SG_LOAD_OK";
    case SG_LOAD_ERR_SHORT:
        return "SG_LOAD_ERR_SHORT";
    case SG_LOAD_ERR_MAGIC:
        return "SG_LOAD_ERR_MAGIC";
    case SG_LOAD_ERR_ABI:
        return "SG_LOAD_ERR_ABI";
    case SG_LOAD_ERR_INSNS:
        return "SG_LOAD_ERR_INSNS";
    case SG_LOAD_ERR_RULES:
        return "SG_LOAD_ERR_RULES";
    case SG_LOAD_ERR_BUDGET:
        return "SG_LOAD_ERR_BUDGET";
    case SG_LOAD_ERR_CRC:
        return "SG_LOAD_ERR_CRC";
    case SG_LOAD_ERR_TRAILER:
        return "SG_LOAD_ERR_TRAILER";
    default:
        return "SG_LOAD_ERR_UNKNOWN";
    }
}

const char *sg_verify_status_name(int status)
{
    switch (status) {
    case SG_VERIFY_OK:
        return "SG_VERIFY_OK";
    case SG_VERIFY_ERR_OPCODE:
        return "SG_VERIFY_ERR_OPCODE";
    case SG_VERIFY_ERR_REG:
        return "SG_VERIFY_ERR_REG";
    case SG_VERIFY_ERR_TARGET:
        return "SG_VERIFY_ERR_TARGET";
    case SG_VERIFY_ERR_BACKWARD:
        return "SG_VERIFY_ERR_BACKWARD";
    case SG_VERIFY_ERR_NOEXIT:
        return "SG_VERIFY_ERR_NOEXIT";
    case SG_VERIFY_ERR_REACH:
        return "SG_VERIFY_ERR_REACH";
    case SG_VERIFY_ERR_STACK:
        return "SG_VERIFY_ERR_STACK";
    case SG_VERIFY_ERR_HELPER:
        return "SG_VERIFY_ERR_HELPER";
    case SG_VERIFY_ERR_WRITE_CTX:
        return "SG_VERIFY_ERR_WRITE_CTX";
    case SG_VERIFY_ERR_DIVZERO:
        return "SG_VERIFY_ERR_DIVZERO";
    case SG_VERIFY_ERR_SHIFT:
        return "SG_VERIFY_ERR_SHIFT";
    case SG_VERIFY_ERR_GRANT:
        return "SG_VERIFY_ERR_GRANT";
    case SG_VERIFY_ERR_DEPTH:
        return "SG_VERIFY_ERR_DEPTH";
    default:
        return "SG_VERIFY_ERR_UNKNOWN";
    }
}

const char *sg_vm_fault_name(uint32_t code)
{
    switch (code) {
    case SG_VM_FAULT_NONE:
        return "SG_VM_FAULT_NONE";
    case SG_VM_FAULT_BUDGET:
        return "SG_VM_FAULT_BUDGET";
    case SG_VM_FAULT_STACK:
        return "SG_VM_FAULT_STACK";
    case SG_VM_FAULT_CTX:
        return "SG_VM_FAULT_CTX";
    case SG_VM_FAULT_OPCODE:
        return "SG_VM_FAULT_OPCODE";
    case SG_VM_FAULT_DIVZERO:
        return "SG_VM_FAULT_DIVZERO";
    case SG_VM_FAULT_BADRETURN:
        return "SG_VM_FAULT_BADRETURN";
    case SG_VM_FAULT_HELPER:
        return "SG_VM_FAULT_HELPER";
    default:
        return "SG_VM_FAULT_UNKNOWN";
    }
}

const char *sg_verdict_name(uint32_t verdict)
{
    switch (verdict) {
    case SG_VERDICT_PASS:
        return "PASS";
    case SG_VERDICT_BLOCK:
        return "BLOCK";
    case SG_VERDICT_FAULT:
        return "FAULT";
    default:
        return "UNKNOWN";
    }
}
