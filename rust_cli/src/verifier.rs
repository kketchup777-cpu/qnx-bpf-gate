//! Static verifier: the Rust mirror of `sg_program_verify()` (CONTRACTS §5).
//!
//! SPDX-License-Identifier: Apache-2.0
//!
//! `compile` runs this before writing a blob, so the host tool can never emit
//! an image the gateway will refuse. The checks and their order mirror the C
//! side; each rejection names the exact `sg_verify_status` value a sabotage test
//! would see from `sgate`.
//!
//! Rules, in order:
//! 1. `SG_VERIFY_ERR_OPCODE`   unknown opcode/class/mode/size/source bits
//! 2. `SG_VERIFY_ERR_REG`      register index > 10
//! 3. `SG_VERIFY_ERR_NOEXIT`   last instruction is not `EXIT`
//! 4. `SG_VERIFY_ERR_TARGET`   jump/call target outside the program
//! 5. `SG_VERIFY_ERR_BACKWARD` any backward jump or call target
//! 6. `SG_VERIFY_ERR_STACK`    stack access outside [-512, -1] or misaligned
//! 7. `SG_VERIFY_ERR_HELPER`   CALL with an unregistered helper id
//! 8. `SG_VERIFY_ERR_WRITE_CTX`store into the immutable frame context
//! 9. `SG_VERIFY_ERR_DIVZERO`  division/modulo by immediate zero
//! 10. `SG_VERIFY_ERR_SHIFT`   shift count >= 64
//! 11. `SG_VERIFY_ERR_REACH`   unreachable instruction
//! 12. `SG_VERIFY_ERR_GRANT`   program never reads the frame
//! 13. `SG_VERIFY_ERR_DEPTH`   call/subprogram depth exhausted
//! 14. `SG_VERIFY_ERR_FUEL`    longest CFG path exceeds the budget (C8)
//!
//! No loops is a consequence of rule 5: every jump is forward, and the last
//! instruction is an unconditional `EXIT`, so the program terminates.

use crate::bpf::{
    alu_op, class, jmp_op, size, Insn, Loaded, CTX_SIZE, MAX_INSN_PER_INVOCATION, REG_COUNT,
    REG_FP,
};

/// Stack depth limit, `SG_BPF_STACK_SIZE`.
pub const STACK_SIZE: i32 = 512;
/// Maximum nested CALL depth.
pub const MAX_CALL_DEPTH: u32 = 4;

/// `enum sg_verify_status`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum VerifyStatus {
    Ok,
    Opcode,
    Reg,
    Target,
    Backward,
    NoExit,
    Reach,
    Stack,
    Helper,
    WriteCtx,
    DivZero,
    Shift,
    Grant,
    Depth,
    /// C8: the longest path through the CFG exceeds the declared budget, so the
    /// program could not be proven to finish inside it.
    Fuel,
}

impl VerifyStatus {
    pub fn code(self) -> u32 {
        match self {
            VerifyStatus::Ok => 0,
            VerifyStatus::Opcode => 1,
            VerifyStatus::Reg => 2,
            VerifyStatus::Target => 3,
            VerifyStatus::Backward => 4,
            VerifyStatus::NoExit => 5,
            VerifyStatus::Reach => 6,
            VerifyStatus::Stack => 7,
            VerifyStatus::Helper => 8,
            VerifyStatus::WriteCtx => 9,
            VerifyStatus::DivZero => 10,
            VerifyStatus::Shift => 11,
            VerifyStatus::Grant => 12,
            VerifyStatus::Depth => 13,
            VerifyStatus::Fuel => 14,
        }
    }

    /// `sg_verify_status_name`, byte-identical to the C name.
    pub fn name(self) -> &'static str {
        match self {
            VerifyStatus::Ok => "SG_VERIFY_OK",
            VerifyStatus::Opcode => "SG_VERIFY_ERR_OPCODE",
            VerifyStatus::Reg => "SG_VERIFY_ERR_REG",
            VerifyStatus::Target => "SG_VERIFY_ERR_TARGET",
            VerifyStatus::Backward => "SG_VERIFY_ERR_BACKWARD",
            VerifyStatus::NoExit => "SG_VERIFY_ERR_NOEXIT",
            VerifyStatus::Reach => "SG_VERIFY_ERR_REACH",
            VerifyStatus::Stack => "SG_VERIFY_ERR_STACK",
            VerifyStatus::Helper => "SG_VERIFY_ERR_HELPER",
            VerifyStatus::WriteCtx => "SG_VERIFY_ERR_WRITE_CTX",
            VerifyStatus::DivZero => "SG_VERIFY_ERR_DIVZERO",
            VerifyStatus::Shift => "SG_VERIFY_ERR_SHIFT",
            VerifyStatus::Grant => "SG_VERIFY_ERR_GRANT",
            VerifyStatus::Fuel => "SG_VERIFY_ERR_FUEL",
            VerifyStatus::Depth => "SG_VERIFY_ERR_DEPTH",
        }
    }
}

/// A verifier rejection: status plus the instruction that caused it.
#[derive(Clone, Debug)]
pub struct VerifyError {
    pub status: VerifyStatus,
    pub insn: usize,
    pub detail: String,
}

impl std::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} at insn {} ({}): {}",
            self.status.name(),
            self.insn,
            self.insn,
            self.detail
        )
    }
}

/// Result of a successful verification, carrying what the CLI wants to report.
#[derive(Clone, Debug)]
pub struct VerifyReport {
    pub insn_count: usize,
    pub rule_count: usize,
    pub max_jump_forward: i16,
    /// Instructions that read the frame context (`r1`), satisfying the grant rule.
    pub frame_reads: usize,
    pub helper_calls: usize,
    pub stack_slots_used: usize,
}

/// Verify one loaded program. `budget` comes from the header and must cover the
/// instruction count, otherwise a valid program could never finish.
pub fn verify(program: &Loaded) -> Result<VerifyReport, VerifyError> {
    verify_insns(&program.insns, program.header.budget)
}

/// Verify a bare instruction vector against a budget.
pub fn verify_insns(insns: &[Insn], budget: u32) -> Result<VerifyReport, VerifyError> {
    let fail = |status: VerifyStatus, insn: usize, detail: String| VerifyError {
        status,
        insn,
        detail,
    };

    if insns.is_empty() {
        return Err(fail(
            VerifyStatus::Opcode,
            0,
            "program has no instructions".to_string(),
        ));
    }
    if insns.len() > MAX_INSN_PER_INVOCATION as usize {
        return Err(fail(
            VerifyStatus::Depth,
            0,
            format!(
                "program has {} instructions, limit is {}",
                insns.len(),
                MAX_INSN_PER_INVOCATION
            ),
        ));
    }
    let n = insns.len();

    // Rule 3: the last instruction must be EXIT.
    let last = &insns[n - 1];
    if !(last.class() == class::JMP && last.op_bits() == jmp_op::EXIT) {
        return Err(fail(
            VerifyStatus::NoExit,
            n - 1,
            "last instruction is not EXIT".to_string(),
        ));
    }

    let mut frame_reads = 0usize;
    let mut helper_calls = 0usize;
    let mut max_forward = 0i16;
    let mut stack_slots: Vec<i32> = Vec::new();
    // Reachability by forward worklist: only forward edges exist, so one sweep
    // from 0 in increasing index order is complete.
    let mut reachable = vec![false; n];

    let _ = CTX_SIZE;

    for (i, insn) in insns.iter().enumerate() {
        let cls = insn.class();

        // Rule 1: opcode/class well-formedness.
        check_opcode(insn)
            .map_err(|msg| fail(VerifyStatus::Opcode, i, msg))?;

        // Rule 2: register bounds.
        if insn.dst >= REG_COUNT {
            return Err(fail(
                VerifyStatus::Reg,
                i,
                format!("dst r{} > r{}", insn.dst, REG_COUNT - 1),
            ));
        }
        if insn.src >= REG_COUNT {
            return Err(fail(
                VerifyStatus::Reg,
                i,
                format!("src r{} > r{}", insn.src, REG_COUNT - 1),
            ));
        }
        // r10 is the read-only frame pointer.
        if insn.dst == REG_FP && writes_dst(insn) {
            return Err(fail(
                VerifyStatus::Reg,
                i,
                "r10 (frame pointer) is read-only".to_string(),
            ));
        }

        match cls {
            class::LDX => {
                let base = insn.src;
                let width = size_width(insn.size_bits()).ok_or_else(|| {
                    fail(
                        VerifyStatus::Opcode,
                        i,
                        format!("bad load size bits 0x{:02x}", insn.size_bits()),
                    )
                })?;
                // Reads from r1 are the grant rule; reads from r10 must be in
                // the stack window.
                if base == 1 {
                    check_ctx_read(insn, width)
                        .map_err(|msg| fail(VerifyStatus::Stack, i, msg))?;
                    frame_reads += 1;
                } else if base == REG_FP {
                    check_stack(insn, width)
                        .map_err(|msg| fail(VerifyStatus::Stack, i, msg))?;
                    stack_slots.push(insn.offset as i32);
                } else {
                    // Loading through any other register would be an
                    // uninitialised pointer; the C verifier allows it only for
                    // maps, which this subset does not have.
                    return Err(fail(
                        VerifyStatus::Stack,
                        i,
                        format!("load base r{} is neither r1 (context) nor r10 (stack)", base),
                    ));
                }
            }
            class::ST | class::STX => {
                let base = insn.dst;
                let width = size_width(insn.size_bits()).ok_or_else(|| {
                    fail(
                        VerifyStatus::Opcode,
                        i,
                        format!("bad store size bits 0x{:02x}", insn.size_bits()),
                    )
                })?;
                if base == 1 {
                    return Err(fail(
                        VerifyStatus::WriteCtx,
                        i,
                        "store into the immutable frame context r1".to_string(),
                    ));
                }
                if base != REG_FP {
                    return Err(fail(
                        VerifyStatus::Stack,
                        i,
                        format!("store base r{} is not r10 (stack)", base),
                    ));
                }
                check_stack(insn, width).map_err(|msg| fail(VerifyStatus::Stack, i, msg))?;
                stack_slots.push(insn.offset as i32);
                // NB: a store *from* r1 is a context read in the plain-English
                // sense, but CONTRACTS §5 and the grant rule name `LDX` and
                // `CALL` only, so only those satisfy it. Mirroring the contract
                // literally keeps `compile` and `sgate` in agreement.
            }
            class::ALU | class::ALU64 => {
                if insn.op_bits() == alu_op::DIV || insn.op_bits() == alu_op::MOD {
                    if !insn.is_reg_source() && insn.imm == 0 {
                        return Err(fail(
                            VerifyStatus::DivZero,
                            i,
                            "division/modulo by immediate zero".to_string(),
                        ));
                    }
                }
                if matches!(
                    insn.op_bits(),
                    alu_op::LSH | alu_op::RSH | alu_op::ARSH
                ) && !insn.is_reg_source()
                    && (insn.imm >= 64 || insn.imm < 0)
                {
                    return Err(fail(
                        VerifyStatus::Shift,
                        i,
                        format!("shift count {} outside 0..=63", insn.imm),
                    ));
                }
            }
            class::JMP | class::JMP32 => match insn.op_bits() {
                jmp_op::EXIT => {}
                jmp_op::CALL => {
                    // 2 = SG_HELPER_INGRESS (C7). It takes no argument and
                    // needs no context pointer, but it is a registered helper
                    // and it counts toward the grant rule like any CALL.
                    if insn.imm != crate::bpf::ID_CLASS_UNKNOWN as i32
                        && insn.imm != 1
                        && insn.imm != crate::bpf::HELPER_INGRESS as i32
                    {
                        return Err(fail(
                            VerifyStatus::Helper,
                            i,
                            format!(
                                "helper id {} is not registered (0 = unknown_id, 1 = payload_u64, 2 = ingress)",
                                insn.imm
                            ),
                        ));
                    }
                    helper_calls += 1;
                }
                jmp_op::JA => {
                    forward_target(i, insn.offset, n)
                        .map_err(|(st, msg)| fail(st, i, msg))?;
                    max_forward = max_forward.max(insn.offset);
                }
                _ => {
                    if insn.offset == 0 {
                        // `jX r, v, +0` is legal but useless; it falls through
                        // to the same instruction either way. Kept legal to
                        // mirror the C verifier, which only rejects backward.
                    }
                    let (target, msg) = match forward_target(i, insn.offset, n) {
                        Ok(t) => (t, String::new()),
                        Err((st, m)) => return Err(fail(st, i, m)),
                    };
                    let _ = target;
                    let _ = msg;
                    max_forward = max_forward.max(insn.offset);
                }
            },
            _ => {
                return Err(fail(
                    VerifyStatus::Opcode,
                    i,
                    format!("class {} is not part of the subset", cls),
                ))
            }
        }

    }

    // Rule 11: reachability. Every edge is forward, so one increasing sweep
    // from the entry point is complete.
    reachable[0] = true;
    for i in 0..n {
        if !reachable[i] {
            continue;
        }
        let insn = &insns[i];
        let jumps = insn.is_jump();
        let op = insn.op_bits();
        if jumps && op == jmp_op::EXIT {
            // Terminal: no successors.
            continue;
        }
        if jumps && op == jmp_op::JA {
            let t = i as i64 + 1 + insn.offset as i64;
            if (0..n as i64).contains(&t) {
                reachable[t as usize] = true;
            }
            continue;
        }
        // Conditional jump or CALL: the fallthrough edge exists.
        if i + 1 < n {
            reachable[i + 1] = true;
        }
        if jumps && op != jmp_op::CALL {
            let t = i as i64 + 1 + insn.offset as i64;
            if (0..n as i64).contains(&t) {
                reachable[t as usize] = true;
            }
        }
    }

    // Rule 11: unreachable instruction.
    for (i, r) in reachable.iter().enumerate() {
        if !*r {
            return Err(fail(
                VerifyStatus::Reach,
                i,
                "instruction is unreachable from entry".to_string(),
            ));
        }
    }

    // Rule 12: the grant rule. A CALL is a program's other legitimate way to
    // read the frame (the helper receives the context), so `helper_calls`
    // counts toward it exactly as CONTRACTS §5 says.
    if frame_reads == 0 && helper_calls == 0 {
        return Err(fail(
            VerifyStatus::Grant,
            0,
            "program never reads the frame context r1 (no LDX/STX/CALL)".to_string(),
        ));
    }

    // Rule 13-ish: the budget must cover the whole program, otherwise a valid
    // program could run out of budget before reaching its EXIT.
    if budget < insns.len() as u32 {
        return Err(fail(
            VerifyStatus::Depth,
            0,
            format!(
                "budget {} is smaller than the {} instruction program; the EXIT could never be reached",
                budget,
                insns.len()
            ),
        ));
    }

    // Rule 14 (C8): the budget must cover the LONGEST PATH, not just the
    // instruction count. Backward jumps are already refused, so the CFG is a
    // DAG; one descending pass solves it. This mirrors sg_program_verify() in
    // c_gateway/src/sg_vm.c exactly, so `compile` and `sgate` agree on what is
    // admissible -- otherwise a policy could compile here and be refused on the
    // target.
    {
        let n = insns.len();
        let mut maxpath = vec![0u32; n];
        for i in (0..n).rev() {
            let insn = &insns[i];
            let mut best = 0u32;
            let is_jmp = insn.class() == class::JMP || insn.class() == class::JMP32;
            let is_exit = is_jmp && insn.op_bits() == jmp_op::EXIT;

            if !is_exit {
                if is_jmp && insn.op_bits() == jmp_op::JA {
                    let t = i as i64 + 1 + insn.offset as i64;
                    if t >= 0 && (t as usize) < n {
                        best = maxpath[t as usize];
                    }
                } else {
                    if i + 1 < n {
                        best = maxpath[i + 1];
                    }
                    if is_jmp {
                        let t = i as i64 + 1 + insn.offset as i64;
                        if t >= 0 && (t as usize) < n && maxpath[t as usize] > best {
                            best = maxpath[t as usize];
                        }
                    }
                }
            }
            maxpath[i] = 1 + best;
        }
        let longest = maxpath.iter().copied().max().unwrap_or(0);
        if longest > budget {
            return Err(fail(
                VerifyStatus::Fuel,
                0,
                format!(
                    "longest path {} exceeds budget {}; the program cannot be proven to finish inside its own budget",
                    longest, budget
                ),
            ));
        }
    }

    stack_slots.sort_unstable();
    stack_slots.dedup();
    Ok(VerifyReport {
        insn_count: n,
        rule_count: 0,
        max_jump_forward: max_forward,
        frame_reads,
        helper_calls,
        stack_slots_used: stack_slots.len(),
    })
}

/// Rule 1: decode the opcode into a known (class, op, mode, size, source).
///
/// The eBPF encoding packs three things into one byte: `op | src | class`,
/// where for load/store classes the low nibble of `op` is the *mode*
/// (IMM / MEM / …) and the `size` bits are `0x18`. `W` is encoded as `0x00`,
/// so a size field of zero is only an error when the *mode* is also IMM —
/// that combination is the LD_IMM64 form, which this subset does not have.
fn check_opcode(insn: &Insn) -> Result<(), String> {
    let cls = insn.class();
    let op = insn.op_bits();
    let mode = insn.opcode & 0xe0;
    let is_x = insn.is_reg_source();
    match cls {
        class::LDX => {
            if mode != crate::bpf::MODE_MEM {
                return Err(format!(
                    "LDX opcode 0x{:02x}: only the MEM mode (0x60) is allowed",
                    insn.opcode
                ));
            }
            Ok(())
        }
        class::ST | class::STX => {
            if mode != crate::bpf::MODE_MEM {
                return Err(format!(
                    "store opcode 0x{:02x}: only the MEM mode (0x60) is allowed",
                    insn.opcode
                ));
            }
            Ok(())
        }
        class::LD => Err(format!(
            "opcode class 0x{:02x} (LD) is not part of the deterministic subset",
            cls
        )),
        class::ALU | class::ALU64 => {
            if !matches!(
                op,
                alu_op::ADD
                    | alu_op::SUB
                    | alu_op::MUL
                    | alu_op::DIV
                    | alu_op::OR
                    | alu_op::AND
                    | alu_op::LSH
                    | alu_op::RSH
                    | alu_op::NEG
                    | alu_op::MOD
                    | alu_op::XOR
                    | alu_op::MOV
                    | alu_op::ARSH
            ) {
                return Err(format!("unknown ALU operation 0x{:02x}", op));
            }
            // NEG is immediate-form only, everything else allows both.
            if op == alu_op::NEG && is_x {
                return Err("NEG has no register form".to_string());
            }
            Ok(())
        }
        class::JMP | class::JMP32 => {
            if !matches!(
                op,
                jmp_op::JA
                    | jmp_op::JEQ
                    | jmp_op::JGT
                    | jmp_op::JGE
                    | jmp_op::JSET
                    | jmp_op::JNE
                    | jmp_op::JSGT
                    | jmp_op::JSGE
                    | jmp_op::CALL
                    | jmp_op::EXIT
                    | jmp_op::JLT
                    | jmp_op::JLE
                    | jmp_op::JSLT
                    | jmp_op::JSLE
            ) {
                return Err(format!("unknown jump operation 0x{:02x}", op));
            }
            Ok(())
        }
        _ => Err(format!("unknown opcode class 0x{:02x}", cls)),
    }
}

/// Bytes touched by a load/store of the given size field.
fn size_width(size_bits: u8) -> Option<i32> {
    match size_bits {
        size::W => Some(4),
        size::H => Some(2),
        size::B => Some(1),
        size::DW => Some(8),
        _ => None,
    }
}

/// Does this instruction write its `dst` register? LDX and ALU* do; stores and
/// jumps do not (`CALL` clobbers r0..r5, but never r10, so it is irrelevant
/// here).
fn writes_dst(insn: &Insn) -> bool {
    matches!(
        insn.class(),
        class::LDX | class::ALU | class::ALU64
    )
}

/// Context reads must stay inside the 16-byte frame and respect alignment.
fn check_ctx_read(insn: &Insn, width: i32) -> Result<(), String> {
    let off = insn.offset as i32;
    if off < 0 {
        return Err(format!("context offset {} is negative", off));
    }
    if off + width > CTX_SIZE {
        return Err(format!(
            "context read [{}+{}] exceeds the {}-byte frame",
            off, width, CTX_SIZE
        ));
    }
    if width == 8 && off % 8 != 0 {
        return Err(format!("8-byte context read at unaligned offset {}", off));
    }
    if width == 2 && off % 2 != 0 {
        return Err(format!("2-byte context read at unaligned offset {}", off));
    }
    Ok(())
}

/// Stack accesses must sit in `[-512, -1]` and respect width alignment.
fn check_stack(insn: &Insn, width: i32) -> Result<(), String> {
    let off = insn.offset as i32;
    if off >= 0 {
        return Err(format!(
            "stack access at {} is not below the frame pointer",
            off
        ));
    }
    if off < -STACK_SIZE {
        return Err(format!(
            "stack access at {} is below the {}-byte stack",
            off, STACK_SIZE
        ));
    }
    let lower = off;
    let upper = off + width;
    if upper > 0 {
        return Err(format!(
            "stack access [{}, {}) crosses the frame pointer",
            lower, upper
        ));
    }
    if width == 8 && off % 8 != 0 {
        return Err(format!("8-byte stack access at unaligned offset {}", off));
    }
    if width == 2 && off % 2 != 0 {
        return Err(format!("2-byte stack access at unaligned offset {}", off));
    }
    Ok(())
}

/// Resolve a jump target: `index + 1 + offset`, rejecting out-of-range and
/// backward edges.
fn forward_target(index: usize, offset: i16, len: usize) -> Result<usize, (VerifyStatus, String)> {
    let target = index as i64 + 1 + offset as i64;
    if offset < 0 {
        return Err((
            VerifyStatus::Backward,
            format!(
                "backward jump to {} from {} (no loops allowed)",
                target, index
            ),
        ));
    }
    if target < 0 || target >= len as i64 {
        return Err((
            VerifyStatus::Target,
            format!("jump target {} outside program of {} instructions", target, len),
        ));
    }
    Ok(target as usize)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bpf::{Header, Insn};

    fn program(insns: Vec<Insn>) -> Loaded {
        Loaded {
            header: Header {
                abi_version: 1,
                insn_count: insns.len() as u16,
                budget: 64,
                ctx_policy: 1,
                rule_count: 0,
                reserved: 0,
            },
            rule_start: Vec::new(),
            insns,
            stored_crc: 0,
            initial_hash: [0u8; 32],
        }
    }

    #[test]
    fn accepts_a_minimal_wellformed_program() {
        // r2 = ctx->can_id ; if r2 != 0x120 goto +1 ; r0 = 1 ; exit
        let p = program(vec![
            Insn::ldx_w(2, 1, 0),
            Insn::jmp_imm(jmp_op::JNE, 2, 0x120, 1),
            Insn::mov64_imm(0, 0),
            Insn::exit(),
        ]);
        let report = verify(&p).expect("verifies");
        assert_eq!(report.insn_count, 4);
        assert_eq!(report.frame_reads, 1);
    }

    #[test]
    fn rejects_last_instruction_not_exit() {
        let p = program(vec![Insn::ldx_w(2, 1, 0), Insn::mov64_imm(0, 0)]);
        assert_eq!(
            verify(&p).unwrap_err().status,
            VerifyStatus::NoExit
        );
    }

    #[test]
    fn rejects_backward_jump() {
        let p = program(vec![
            Insn::ldx_w(2, 1, 0),
            Insn::ja(-2),
            Insn::mov64_imm(0, 0),
            Insn::exit(),
        ]);
        assert_eq!(verify(&p).unwrap_err().status, VerifyStatus::Backward);
    }

    #[test]
    fn rejects_target_outside_program() {
        let p = program(vec![
            Insn::ldx_w(2, 1, 0),
            Insn::ja(50),
            Insn::mov64_imm(0, 0),
            Insn::exit(),
        ]);
        assert_eq!(verify(&p).unwrap_err().status, VerifyStatus::Target);
    }

    #[test]
    fn rejects_register_out_of_range() {
        let p = program(vec![Insn::ldx_w(12, 1, 0), Insn::mov64_imm(0, 0), Insn::exit()]);
        assert_eq!(verify(&p).unwrap_err().status, VerifyStatus::Reg);
    }

    #[test]
    fn rejects_write_to_context() {
        let p = program(vec![
            Insn::ldx_w(2, 1, 0),
            Insn::new(crate::bpf::STW, 1, 0, 0, 7),
            Insn::mov64_imm(0, 0),
            Insn::exit(),
        ]);
        assert_eq!(verify(&p).unwrap_err().status, VerifyStatus::WriteCtx);
    }

    #[test]
    fn rejects_stack_out_of_bounds_and_misaligned() {
        for off in [-520i16, -17, 0] {
            let p = program(vec![
                Insn::ldx_w(2, 1, 0),
                Insn::new(crate::bpf::STDW, REG_FP, 0, off, 0),
                Insn::mov64_imm(0, 0),
                Insn::exit(),
            ]);
            let e = verify(&p).unwrap_err();
            assert_eq!(e.status, VerifyStatus::Stack, "offset {} accepted", off);
        }
        // -8 is fine.
        let p = program(vec![
            Insn::ldx_w(2, 1, 0),
            Insn::new(crate::bpf::STDW, REG_FP, 0, -8, 0),
            Insn::mov64_imm(0, 0),
            Insn::exit(),
        ]);
        assert!(verify(&p).is_ok());
    }

    #[test]
    fn rejects_unregistered_helper() {
        // 3 is above the highest registered helper (2 = ingress, C7).
        let p = program(vec![Insn::call(3), Insn::mov64_imm(0, 0), Insn::exit()]);
        assert_eq!(verify(&p).unwrap_err().status, VerifyStatus::Helper);
    }

    #[test]
    fn rejects_div_by_immediate_zero() {
        let p = program(vec![
            Insn::ldx_w(2, 1, 0),
            Insn::new(class::ALU64 | alu_op::DIV, 2, 0, 0, 0),
            Insn::mov64_imm(0, 0),
            Insn::exit(),
        ]);
        assert_eq!(verify(&p).unwrap_err().status, VerifyStatus::DivZero);
    }

    #[test]
    fn rejects_bad_shift() {
        let p = program(vec![
            Insn::ldx_w(2, 1, 0),
            Insn::new(class::ALU64 | alu_op::LSH, 2, 0, 0, 64),
            Insn::mov64_imm(0, 0),
            Insn::exit(),
        ]);
        assert_eq!(verify(&p).unwrap_err().status, VerifyStatus::Shift);
    }

    #[test]
    fn rejects_unreachable_instruction() {
        // ja over the mov, leaving insn 2 unreachable is impossible with a
        // forward-only jump; instead, terminate early inside a longer program.
        let p = program(vec![
            Insn::ldx_w(2, 1, 0),
            Insn::exit(),
            Insn::mov64_imm(0, 0),
            Insn::exit(),
        ]);
        assert_eq!(verify(&p).unwrap_err().status, VerifyStatus::Reach);
    }

    #[test]
    fn rejects_grant_violation() {
        // Reads nothing from r1 and makes no helper call.
        let p = program(vec![Insn::mov64_imm(0, 0), Insn::exit()]);
        assert_eq!(verify(&p).unwrap_err().status, VerifyStatus::Grant);
    }

    #[test]
    fn helper_call_alone_satisfies_grant() {
        let p = program(vec![
            Insn::call(0),
            Insn::mov64_imm(0, 0),
            Insn::exit(),
        ]);
        let report = verify(&p).expect("helper call is a frame read");
        assert_eq!(report.helper_calls, 1);
    }

    #[test]
    fn rejects_unknown_opcode() {
        let p = program(vec![
            Insn::ldx_w(2, 1, 0),
            Insn::new(0xf0, 0, 0, 0, 0),
            Insn::exit(),
        ]);
        assert_eq!(verify(&p).unwrap_err().status, VerifyStatus::Opcode);
    }

    #[test]
    fn rejects_context_read_past_the_frame() {
        let p = program(vec![
            Insn::ldx_dw(2, 1, 12),
            Insn::mov64_imm(0, 0),
            Insn::exit(),
        ]);
        assert_eq!(verify(&p).unwrap_err().status, VerifyStatus::Stack);
    }

    #[test]
    fn rejects_budget_smaller_than_program() {
        let mut p = program(vec![
            Insn::ldx_w(2, 1, 0),
            Insn::mov64_imm(0, 0),
            Insn::exit(),
        ]);
        p.header.budget = 2;
        assert_eq!(verify(&p).unwrap_err().status, VerifyStatus::Depth);
    }

    #[test]
    fn status_codes_match_the_c_enum() {
        assert_eq!(VerifyStatus::Opcode.code(), 1);
        assert_eq!(VerifyStatus::Reg.code(), 2);
        assert_eq!(VerifyStatus::Target.code(), 3);
        assert_eq!(VerifyStatus::Backward.code(), 4);
        assert_eq!(VerifyStatus::NoExit.code(), 5);
        assert_eq!(VerifyStatus::Reach.code(), 6);
        assert_eq!(VerifyStatus::Stack.code(), 7);
        assert_eq!(VerifyStatus::Helper.code(), 8);
        assert_eq!(VerifyStatus::WriteCtx.code(), 9);
        assert_eq!(VerifyStatus::DivZero.code(), 10);
        assert_eq!(VerifyStatus::Shift.code(), 11);
        assert_eq!(VerifyStatus::Grant.code(), 12);
        assert_eq!(VerifyStatus::Depth.code(), 13);
    }
}
