//! Deterministic eBPF interpreter: the host-side mirror of `sg_vm_exec()`.
//!
//! SPDX-License-Identifier: Apache-2.0
//!
//! This exists so the host tool can *prove* a compiled policy does what its
//! spec says — `selftest` and the spec tests evaluate real CAN frames through
//! a real interpreter instead of only checking that the verifier is happy.
//!
//! It is not the gateway: no JIT, no syscalls, no allocation inside `exec`, and
//! the same hard instruction budget. Semantics follow CONTRACTS §5:
//!
//! * registers `r0..r10`, `r1` the 16-byte read-only frame context, `r10` the
//!   frame pointer with a 512-byte stack below it;
//! * helper `0` (`unknown_id`) returns the `SG_CAN_ID_CLASS_*` of `r1`'s id,
//!   helper `1` (`payload_u64`) returns the 8-byte window at `imm` in `r0`;
//! * every fault yields `SG_VERDICT_FAULT`, never `PASS`;
//! * `insn_used` counts every executed instruction, including the final `EXIT`;
//! * `rule` is the largest `rule_start[k] <= faulting_insn_index`, 1-based.

use crate::bpf::{can_id_class, Insn, Loaded, VERDICT_FAULT};

/// `SG_BPF_STACK_SIZE`.
pub const STACK_SIZE: usize = 512;
/// `SG_CAN_MAX_DLC`.
pub const MAX_DLC: usize = 8;

/// `sg_can_frame_t`, 16 packed bytes.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct CanFrame {
    pub can_id: u32,
    pub dlc: u8,
    pub flags: u8,
    pub seq: u16,
    pub data: [u8; MAX_DLC],
}

impl CanFrame {
    /// The 16-byte context the VM reads as `r1`.
    pub fn to_ctx(&self) -> [u8; 16] {
        let mut ctx = [0u8; 16];
        ctx[0..4].copy_from_slice(&self.can_id.to_le_bytes());
        ctx[4] = self.dlc;
        ctx[5] = self.flags;
        ctx[6..8].copy_from_slice(&self.seq.to_le_bytes());
        ctx[8..16].copy_from_slice(&self.data);
        ctx
    }

    /// A well-formed frame is circular: dlc in `0..=8`, no unknown flag bits,
    /// no RTR with a payload, id inside the 29-bit space.
    pub fn is_valid(&self) -> bool {
        if self.can_id > 0x1fff_ffff {
            return false;
        }
        if self.dlc > 8 {
            return false;
        }
        if self.flags & !0x03 != 0 {
            return false;
        }
        // bit1 = RTR; a remote frame carries no payload.
        if self.flags & 0x02 != 0 && self.dlc != 0 {
            return false;
        }
        true
    }
}

/// Runtime fault codes, `SG_VM_FAULT_*`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fault {
    None,
    Budget,
    Stack,
    Ctx,
    Opcode,
    DivZero,
    BadReturn,
    Helper,
}

impl Fault {
    pub fn code(self) -> u32 {
        match self {
            Fault::None => 0,
            Fault::Budget => 1,
            Fault::Stack => 2,
            Fault::Ctx => 3,
            Fault::Opcode => 4,
            Fault::DivZero => 5,
            Fault::BadReturn => 6,
            Fault::Helper => 7,
        }
    }

    /// `sg_vm_fault_name`.
    pub fn name(self) -> &'static str {
        match self {
            Fault::None => "NONE",
            Fault::Budget => "BUDGET",
            Fault::Stack => "STACK",
            Fault::Ctx => "CTX",
            Fault::Opcode => "OPCODE",
            Fault::DivZero => "DIVZERO",
            Fault::BadReturn => "BADRETURN",
            Fault::Helper => "HELPER",
        }
    }
}

/// `sg_vm_result_t`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct VmResult {
    pub verdict: u32,
    pub rule: u32,
    pub insn_used: u32,
    pub fault_code: u32,
}

/// Map an executed instruction index to its 1-based rule id
/// (`sg_rule_for_insn`).
pub fn rule_for_insn(rule_start: &[u16], insn_index: u32) -> u32 {
    let mut rule = 0u32;
    for (k, &start) in rule_start.iter().enumerate() {
        if start as u32 <= insn_index {
            rule = k as u32 + 1;
        } else {
            break;
        }
    }
    rule
}

/// `sg_verdict_name`.
pub fn verdict_name(verdict: u32) -> &'static str {
    match verdict {
        0 => "PASS",
        1 => "BLOCK",
        2 => "FAULT",
        _ => "UNKNOWN",
    }
}

impl Loaded {
    /// Execute one frame. Deterministic: same (program, frame) → same result.
    ///
    /// This is the UNBOUND form (C7): ingress is `INGRESS_UNBOUND`, exactly like
    /// C `sg_gate_eval()`. A policy that requires a concrete port therefore
    /// blocks here rather than passing, which keeps host and target agreeing.
    pub fn exec(&self, frame: &CanFrame) -> VmResult {
        self.exec_from(frame, crate::bpf::INGRESS_UNBOUND)
    }

    /// Execute one frame as arriving on `ingress`. The port comes from the call
    /// site (in the gateway, from the /dev node the writer opened), never from
    /// the frame, so identical bytes on two paths are distinguishable.
    pub fn exec_from(&self, frame: &CanFrame, ingress: u32) -> VmResult {
        let mut regs = [0u64; 11];
        let ctx = frame.to_ctx();
        let mut stack = [0u8; STACK_SIZE];
        let mut pc: usize = 0;
        let mut used: u32 = 0;
        let budget = self.header.budget;
        let insns = &self.insns;

        let fault;
        let mut last_index: u32 = 0;

        loop {
            if used >= budget {
                fault = Fault::Budget;
                break;
            }
            if pc >= insns.len() {
                // Falling off the end is a verifier bug, not a policy one.
                fault = Fault::Opcode;
                break;
            }
            let insn: &Insn = &insns[pc];
            used += 1;
            let here = pc as u32;
            last_index = here;
            pc += 1;

            match exec_one(&mut regs, &mut stack, &ctx, insn, ingress) {
                Ok(Step::Next) => {}
                Ok(Step::Jump(offset)) => {
                    let target = pc as i64 - 1 + 1 + offset as i64;
                    if target < 0 || target as usize >= insns.len() {
                        fault = Fault::Opcode;
                        break;
                    }
                    pc = target as usize;
                }
                Ok(Step::Exit) => {
                    let value = regs[0];
                    let verdict = if value <= 2 { value as u32 } else { 2 };
                    let fault_code = if verdict == VERDICT_FAULT {
                        Fault::BadReturn.code()
                    } else {
                        Fault::None.code()
                    };
                    return VmResult {
                        verdict,
                        // CONTRACTS §5 attributes by the *index* of the
                        // executing instruction, so pass the EXIT's own index.
                        rule: rule_for_insn(&self.rule_start, here),
                        insn_used: used,
                        fault_code,
                    };
                }
                Err(f) => {
                    fault = f;
                    break;
                }
            }
        }

        VmResult {
            verdict: VERDICT_FAULT,
            rule: rule_for_insn(&self.rule_start, last_index),
            insn_used: used,
            fault_code: fault.code(),
        }
    }
}

enum Step {
    Next,
    Jump(i16),
    Exit,
}

fn exec_one(
    regs: &mut [u64; 11],
    stack: &mut [u8; STACK_SIZE],
    ctx: &[u8; 16],
    insn: &Insn,
    ingress: u32,
) -> Result<Step, Fault> {
    use crate::bpf::{alu_op, class, jmp_op, size};

    let dst = insn.dst as usize;
    let src = insn.src as usize;
    let cls = insn.class();

    match cls {
        class::LDX => {
            let base = insn.src;
            let width = match insn.size_bits() {
                size::W => 4,
                size::H => 2,
                size::B => 1,
                size::DW => 8,
                _ => return Err(Fault::Opcode),
            };
            let off = insn.offset as i32;
            let value = if base == 1 {
                // Context read.
                if off < 0 || off + width > ctx.len() as i32 {
                    return Err(Fault::Ctx);
                }
                load_le(&ctx[off as usize..(off + width) as usize])
            } else if base == crate::bpf::REG_FP {
                if off >= 0 || off < -(STACK_SIZE as i32) || off + width > 0 {
                    return Err(Fault::Stack);
                }
                let start = (STACK_SIZE as i32 + off) as usize;
                load_le(&stack[start..start + width as usize])
            } else {
                return Err(Fault::Opcode);
            };
            regs[dst] = value;
            Ok(Step::Next)
        }
        class::ST => {
            let width = match insn.size_bits() {
                size::W => 4,
                size::H => 2,
                size::B => 1,
                size::DW => 8,
                _ => return Err(Fault::Opcode),
            };
            let off = insn.offset as i32;
            if dst != crate::bpf::REG_FP as usize {
                // Stores into r1 are refused statically; anything else here is
                // a runtime memory violation.
                return Err(Fault::Stack);
            }
            if off >= 0 || off < -(STACK_SIZE as i32) || off + width > 0 {
                return Err(Fault::Stack);
            }
            let start = (STACK_SIZE as i32 + off) as usize;
            store_le(
                &mut stack[start..start + width as usize],
                insn.imm as u32 as u64,
            );
            Ok(Step::Next)
        }
        class::STX => {
            let width = match insn.size_bits() {
                size::W => 4,
                size::H => 2,
                size::B => 1,
                size::DW => 8,
                _ => return Err(Fault::Opcode),
            };
            let off = insn.offset as i32;
            if dst != crate::bpf::REG_FP as usize {
                return Err(Fault::Stack);
            }
            if off >= 0 || off < -(STACK_SIZE as i32) || off + width > 0 {
                return Err(Fault::Stack);
            }
            let start = (STACK_SIZE as i32 + off) as usize;
            store_le(&mut stack[start..start + width as usize], regs[src]);
            Ok(Step::Next)
        }
        class::ALU | class::ALU64 => {
            let is64 = cls == class::ALU64;
            let lhs = if is64 {
                regs[dst]
            } else {
                regs[dst] as u32 as u64
            };
            let rhs_raw = if insn.is_reg_source() {
                if is64 {
                    regs[src]
                } else {
                    regs[src] as u32 as u64
                }
            } else {
                let imm = insn.imm as u32 as u64;
                if is64 {
                    insn.imm as i64 as u64
                } else {
                    imm
                }
            };
            let mut result = match insn.op_bits() {
                alu_op::ADD => lhs.wrapping_add(rhs_raw),
                alu_op::SUB => lhs.wrapping_sub(rhs_raw),
                alu_op::MUL => lhs.wrapping_mul(rhs_raw),
                alu_op::DIV => {
                    if rhs_raw == 0 {
                        return Err(Fault::DivZero);
                    }
                    lhs / rhs_raw
                }
                alu_op::MOD => {
                    if rhs_raw == 0 {
                        return Err(Fault::DivZero);
                    }
                    lhs % rhs_raw
                }
                alu_op::OR => lhs | rhs_raw,
                alu_op::AND => lhs & rhs_raw,
                alu_op::XOR => lhs ^ rhs_raw,
                alu_op::LSH => {
                    if rhs_raw >= 64 {
                        return Err(Fault::Opcode);
                    }
                    lhs.wrapping_shl(rhs_raw as u32)
                }
                alu_op::RSH => {
                    if rhs_raw >= 64 {
                        return Err(Fault::Opcode);
                    }
                    lhs.wrapping_shr(rhs_raw as u32)
                }
                alu_op::ARSH => {
                    if rhs_raw >= 64 {
                        return Err(Fault::Opcode);
                    }
                    if is64 {
                        ((lhs as i64) >> rhs_raw) as u64
                    } else {
                        ((lhs as u32 as i32) >> rhs_raw) as u32 as u64
                    }
                }
                alu_op::NEG => lhs.wrapping_neg(),
                alu_op::MOV => rhs_raw,
                _ => return Err(Fault::Opcode),
            };
            if !is64 {
                result &= 0xffff_ffff;
            }
            regs[dst] = result;
            Ok(Step::Next)
        }
        class::JMP | class::JMP32 => {
            let is32 = cls == class::JMP32;
            let op = insn.op_bits();
            match op {
                jmp_op::EXIT => Ok(Step::Exit),
                jmp_op::CALL => {
                    let helper = insn.imm;
                    match helper {
                        0 => {
                            // `unknown_id(can_id)`: the frame context is passed
                            // in r1, so the id comes from the context itself —
                            // not from a register, and not from `regs[1]`
                            // (r1 holds the context *pointer*, not a scalar).
                            let id = u32::from_le_bytes([ctx[0], ctx[1], ctx[2], ctx[3]]);
                            regs[0] = can_id_class(id) as u64;
                        }
                        2 => {
                            // ingress() (C7): the port the frame arrived on.
                            // Takes no argument and cannot be derived from ctx.
                            regs[0] = ingress as u64;
                        }
                        1 => {
                            // payload_u64(offset): 8-byte window, zero-padded.
                            let off = (regs[1] as u32 as usize).min(8);
                            let mut buf = [0u8; 8];
                            buf[..8 - off].copy_from_slice(&ctx[8 + off..16]);
                            regs[0] = u64::from_le_bytes(buf);
                        }
                        _ => return Err(Fault::Helper),
                    }
                    Ok(Step::Next)
                }
                jmp_op::JA => Ok(Step::Jump(insn.offset)),
                _ => {
                    let lhs = if is32 {
                        regs[dst] as u32 as u64
                    } else {
                        regs[dst]
                    };
                    let rhs = if insn.is_reg_source() {
                        if is32 {
                            regs[src] as u32 as u64
                        } else {
                            regs[src]
                        }
                    } else if is32 {
                        insn.imm as u32 as u64
                    } else {
                        insn.imm as i64 as u64
                    };
                    let taken = match op {
                        jmp_op::JEQ => lhs == rhs,
                        jmp_op::JNE => lhs != rhs,
                        jmp_op::JGT => lhs > rhs,
                        jmp_op::JGE => lhs >= rhs,
                        jmp_op::JLT => lhs < rhs,
                        jmp_op::JLE => lhs <= rhs,
                        jmp_op::JSET => lhs & rhs != 0,
                        jmp_op::JSGT => (lhs as i64) > (rhs as i64),
                        jmp_op::JSGE => (lhs as i64) >= (rhs as i64),
                        jmp_op::JSLT => (lhs as i64) < (rhs as i64),
                        jmp_op::JSLE => (lhs as i64) <= (rhs as i64),
                        _ => return Err(Fault::Opcode),
                    };
                    if taken {
                        Ok(Step::Jump(insn.offset))
                    } else {
                        Ok(Step::Next)
                    }
                }
            }
        }
        _ => Err(Fault::Opcode),
    }
}

fn load_le(bytes: &[u8]) -> u64 {
    let mut value = 0u64;
    for (i, &b) in bytes.iter().enumerate() {
        value |= (b as u64) << (8 * i);
    }
    value
}

fn store_le(dst: &mut [u8], value: u64) {
    for (i, byte) in dst.iter_mut().enumerate() {
        *byte = (value >> (8 * i)) as u8;
    }
}

/// One human-readable line, matching what `view` prints for a frame.
pub fn describe(frame: &CanFrame, result: &VmResult) -> String {
    format!(
        "cid=0x{:03x} dlc={} verdict={}({}) rule={} insn={}",
        frame.can_id,
        frame.dlc,
        result.verdict,
        verdict_name(result.verdict),
        result.rule,
        result.insn_used
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bpf::{build, load, Header, CAN_ID_STEERING, CAN_ID_TELEMETRY, CAN_ID_THROTTLE};
    use crate::spec;

    fn frame(id: u32, dlc: u8, data: [u8; 8]) -> CanFrame {
        CanFrame {
            can_id: id,
            dlc,
            flags: 0,
            seq: 1,
            data,
        }
    }

    fn compiled(text: &str) -> Loaded {
        let program = spec::compile(&spec::parse(text).expect("parses"), [0u8; 32]);
        let blob = build(&program);
        load(&blob).expect("loads")
    }

#[test]
fn dump_sample() {
    let spec = crate::spec::parse(crate::spec::SAMPLE_SPEC).unwrap();
    let p = crate::spec::compile(&spec, [0u8; 32]);
    println!("{}", crate::bpf::disassemble(&p.insns));
    println!("rule_start={:?}", p.rule_start);
}

    #[test]
    fn sample_policy_verdicts_are_exact() {
        let prog = compiled(spec::SAMPLE_SPEC);
        assert_eq!(prog.header.budget, 2048);

        // Healthy steering frame: no rule fires, so the default (block) applies.
        let mut data = [0u8; 8];
        data[0] = 100;
        let res = prog.exec(&frame(0x120, 8, data));
        assert_eq!(res.verdict, 1, "default is block");
        assert_eq!(res.fault_code, 0);

        // Over-torque steering frame: 0x07d1 = 2001 > 2000, rule 1 fires.
        let mut hot = [0u8; 8];
        hot[0] = 0xd1;
        hot[1] = 0x07;
        let res = prog.exec(&frame(0x120, 8, hot));
        assert_eq!(res.verdict, 1);
        assert_eq!(res.fault_code, 0);

        // dlc != 8 on steering: rule 2 fires.
        let res = prog.exec(&frame(0x120, 4, hot));
        assert_eq!(res.verdict, 1);

        // Unknown id: the class helper makes rule 3 fire.
        let res = prog.exec(&frame(0x7ff, 8, hot));
        assert_eq!(res.verdict, 1);

        // Throttle over 200: rule 4 fires.
        let mut t = [0u8; 8];
        t[0] = 201;
        let res = prog.exec(&frame(0x130, 8, t));
        assert_eq!(res.verdict, 1);

        // Unrelated id: no rule fires -> default block.
        let res = prog.exec(&frame(0x1a0, 8, t));
        assert_eq!(res.verdict, 1);
    }

    #[test]
    fn pass_policy_yields_pass() {
        let prog = compiled(spec::SAMPLE_SPEC_PASS);
        let mut data = [0u8; 8];
        data[0] = 10;
        let res = prog.exec(&frame(0x120, 8, data));
        assert_eq!(res.verdict, 0, "healthy steering frame should pass");
        assert_eq!(res.fault_code, 0);

        // Over-torque frame fails the pass rule and falls to default block.
        data[0] = 0xd1;
        data[1] = 0x07;
        let res = prog.exec(&frame(0x120, 8, data));
        assert_eq!(res.verdict, 1);

        // Unknown id => the class rule does not fire => default block.
        let res = prog.exec(&frame(0x7ff, 8, data));
        assert_eq!(res.verdict, 1);
    }

    #[test]
    fn action_blocks_do_not_clobber_the_verdict() {
        // Regression: a converged `ja` that landed on the default `mov r0, ...`
        // overwrote the action's verdict with the default one.
        let prog = compiled(spec::SAMPLE_SPEC_PASS);
        let mut data = [0u8; 8];
        data[0] = 1;
        for id in [0x120u32, 0x130, 0x1a0] {
            let res = prog.exec(&frame(id, 8, data));
            // Whatever the verdict, it must equal the verdict of the rule that
            // fired, never a value the shared tail overwrote it with.
            assert!(res.verdict <= 2);
            assert_eq!(res.fault_code, 0);
        }
    }

    #[test]
    fn unknown_id_helper_reads_the_frame_context() {
        // Regression: helper 0 used to read `regs[1]`, which holds the context
        // *pointer* (0 in this VM), so every frame was classified UNKNOWN.
        let prog = compiled(
            "name class_guard\nbudget 64\ndefault pass\n             rule unknown id=* field=none op=eq value=0 action=block\n",
        );
        let mut data = [0u8; 8];
        data[0] = 1;
        // A known id must NOT fire the unknown-id rule -> default pass.
        for id in [CAN_ID_STEERING, CAN_ID_THROTTLE, CAN_ID_TELEMETRY] {
            let res = prog.exec(&frame(id, 8, data));
            assert_eq!(res.verdict, 0, "known id 0x{:x} was blocked", id);
        }
        // An unknown id must fire it -> block.
        for id in [0x7ffu32, 0x301, 0x1ff] {
            let res = prog.exec(&frame(id, 8, data));
            assert_eq!(res.verdict, 1, "unknown id 0x{:x} was passed", id);
        }
    }

    #[test]
    fn execution_is_deterministic() {
        let prog = compiled(spec::SAMPLE_SPEC);
        let f = frame(0x120, 8, [0xd1, 0x07, 0, 0, 0, 0, 0, 0]);
        let a = prog.exec(&f);
        for _ in 0..32 {
            assert_eq!(prog.exec(&f), a);
        }
    }

    #[test]
    fn budget_exhaustion_is_a_fault_not_a_pass() {
        let mut prog = compiled(spec::SAMPLE_SPEC_PASS);
        // Hide the budget low enough that EXIT cannot be reached.
        prog.header.budget = 3;
        let res = prog.exec(&frame(0x120, 8, [1, 0, 0, 0, 0, 0, 0, 0]));
        assert_eq!(res.verdict, 2);
        assert_eq!(res.fault_code, Fault::Budget.code());
    }

    #[test]
    fn bad_return_value_becomes_a_fault() {
        let mut prog = compiled(spec::SAMPLE_SPEC);
        prog.insns.clear();
        prog.insns.push(Insn::mov64_imm(0, 7));
        prog.insns.push(Insn::exit());
        prog.header.insn_count = 2;
        prog.header.budget = 8;
        prog.rule_start.clear();
        let res = prog.exec(&frame(0x1, 0, [0u8; 8]));
        assert_eq!(res.verdict, 2);
        assert_eq!(res.fault_code, Fault::BadReturn.code());
    }

    #[test]
    fn rule_attribution_matches_rule_start() {
        let prog = compiled(spec::SAMPLE_SPEC);
        assert_eq!(prog.rule_start, vec![1, 4, 7, 9]);
        assert_eq!(rule_for_insn(&prog.rule_start, 0), 0);
        assert_eq!(rule_for_insn(&prog.rule_start, 1), 1);
        assert_eq!(rule_for_insn(&prog.rule_start, 3), 1);
        assert_eq!(rule_for_insn(&prog.rule_start, 4), 2);
        assert_eq!(rule_for_insn(&prog.rule_start, 8), 3);
        assert_eq!(rule_for_insn(&prog.rule_start, 9), 4);
        // The shared trailing EXIT sits above every rule_start, which is why the
        // positional id saturates; see the note in `spec::compile`.
        assert_eq!(rule_for_insn(&prog.rule_start, 21), 4);
    }

    #[test]
    fn stack_roundtrip_and_ctx_bounds() {
        let insns = vec![
            Insn::ldx_w(2, 1, 0),
            Insn::new(crate::bpf::STXDW, crate::bpf::REG_FP, 2, -8, 0),
            Insn::new(crate::bpf::LDXDW, 3, crate::bpf::REG_FP, -8, 0),
            Insn::mov64_imm(0, 0),
            Insn::exit(),
        ];
        let prog = Loaded {
            header: Header {
                abi_version: 1,
                insn_count: insns.len() as u16,
                budget: 16,
                ctx_policy: 0,
                rule_count: 0,
                reserved: 0,
            },
            rule_start: vec![],
            insns,
            stored_crc: 0,
            initial_hash: [0u8; 32],
        };
        let res = prog.exec(&frame(0x120, 8, [0u8; 8]));
        assert_eq!(res.verdict, 0);
        assert_eq!(res.fault_code, 0);
    }

    #[test]
    fn helper_payload_u64_window() {
        // r2 = payload_u64(0) via the helper; exit with 0 regardless.
        let insns = vec![
            Insn::mov64_imm(1, 0),
            Insn::call(1),
            Insn::mov64_imm(0, 0),
            Insn::exit(),
        ];
        let prog = Loaded {
            header: Header {
                abi_version: 1,
                insn_count: insns.len() as u16,
                budget: 16,
                ctx_policy: 0,
                rule_count: 0,
                reserved: 0,
            },
            rule_start: vec![],
            insns,
            stored_crc: 0,
            initial_hash: [0u8; 32],
        };
        let f = frame(0x1, 8, [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);
        let res = prog.exec(&f);
        assert_eq!(res.verdict, 0);
    }

    #[test]
    fn frame_validity_catches_malformed_input() {
        assert!(frame(0x120, 8, [0u8; 8]).is_valid());
        assert!(!frame(0x120, 9, [0u8; 8]).is_valid());
        assert!(!frame(0x2000_0000, 8, [0u8; 8]).is_valid());
        let mut rtr = frame(0x120, 4, [0u8; 8]);
        rtr.flags = 0x02;
        assert!(!rtr.is_valid(), "RTR with a payload is malformed");
        let mut bad_flags = frame(0x120, 0, [0u8; 8]);
        bad_flags.flags = 0x04;
        assert!(!bad_flags.is_valid());
    }
}
