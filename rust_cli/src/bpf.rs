//! Deterministic eBPF subset: instruction encoding, blob framing, encoder and
//! a small assembler/disassembler.
//!
//! SPDX-License-Identifier: Apache-2.0
//!
//! Everything here mirrors `c_gateway/include/sg_abi.h` and `sg_vm.h` literally:
//! the constants below are copies of the frozen header values, and
//! `blob::build` produces exactly the byte layout of CONTRACTS §2.
//!
//! On-disk layout produced by this module:
//!
//! ```text
//! off 0                       sg_bpf_hdr_t                 20 bytes
//! off 20                      u16 rule_start[rule_count]   ascending
//! off align8(20+2*rule_count) sg_bpf_insn_t[insn_count]    8 bytes each
//! off I + 8*insn_count        sigblock trailer             46 bytes
//! ```

use crate::crypto::{crc32, sha256};

// ---------------------------------------------------------------------------
// Frozen ABI constants (sg_abi.h)
// ---------------------------------------------------------------------------

pub const ABI_VERSION: u16 = 1;
pub const CAN_MAX_DLC: u8 = 8;
pub const MAX_INSN_PER_INVOCATION: u32 = 4096;
pub const MAX_PROGRAM_INSNS: u16 = 1024;
pub const MAX_RULES: usize = 32;
pub const MAX_POLICY_BYTES: usize = 96 * 1024;
pub const HEADER_BYTES: usize = 20;
pub const INSN_BYTES: usize = 8;
pub const SIGBLOCK_BYTES: usize = 46;
pub const SIGBLOCK_VERSION: u16 = 1;
pub const SIGBLOCK_TAG: [u8; 8] = [0x1b, 0x99, 0x26, 0xa2, 0x6e, 0x51, 0x3c, 0x18];

pub const CAN_ID_STEERING: u32 = 0x120;
pub const CAN_ID_THROTTLE: u32 = 0x130;
pub const CAN_ID_TELEMETRY: u32 = 0x1a0;
pub const CAN_ID_SPOOF: u32 = 0x7ff;

pub const ID_CLASS_UNKNOWN: u32 = 0;

/// Helper ids (mirror c_gateway/include/sg_abi.h). SG_HELPER_INGRESS (C7) returns
/// the port the frame arrived on, which the interpreter supplies from the call
/// site and never from frame bytes.
pub const HELPER_INGRESS: u32 = 2;

/// Ingress ports (C7). UNBOUND is what a caller without a path reports, so a
/// policy that requires CHASSIS blocks it rather than treating it as trusted.
pub const INGRESS_UNBOUND: u32 = 0;
pub const INGRESS_CHASSIS: u32 = 1;
pub const INGRESS_INFOTAINMENT: u32 = 2;
pub const ID_CLASS_STEERING: u32 = 1;
pub const ID_CLASS_THROTTLE: u32 = 2;
pub const ID_CLASS_TELEMETRY: u32 = 3;

pub const VERDICT_PASS: u32 = 0;
pub const VERDICT_BLOCK: u32 = 1;
pub const VERDICT_FAULT: u32 = 2;

/// Frame context field offsets inside `sg_can_frame_t`.
pub const CTX_OFF_ID: i32 = 0;
pub const CTX_OFF_DLC: i32 = 4;
pub const CTX_OFF_FLAGS: i32 = 5;
pub const CTX_OFF_SEQ: i32 = 6;
pub const CTX_OFF_DATA: i32 = 8;
pub const CTX_SIZE: i32 = 16;

/// `SG_ALIGN8`.
pub const fn align8(x: usize) -> usize {
    (x + 7) & !7usize
}

/// Classify a CAN id exactly like `sg_can_id_class()` is specified to.
pub fn can_id_class(can_id: u32) -> u32 {
    match can_id {
        CAN_ID_STEERING => ID_CLASS_STEERING,
        CAN_ID_THROTTLE => ID_CLASS_THROTTLE,
        CAN_ID_TELEMETRY => ID_CLASS_TELEMETRY,
        _ => ID_CLASS_UNKNOWN,
    }
}

// ---------------------------------------------------------------------------
// Opcodes
// ---------------------------------------------------------------------------

pub mod class {
    pub const LD: u8 = 0x00;
    pub const LDX: u8 = 0x01;
    pub const ST: u8 = 0x02;
    pub const STX: u8 = 0x03;
    pub const ALU: u8 = 0x04;
    pub const JMP: u8 = 0x05;
    pub const JMP32: u8 = 0x06;
    pub const ALU64: u8 = 0x07;
    pub const MASK: u8 = 0x07;
}

pub mod alu_op {
    pub const ADD: u8 = 0x00;
    pub const SUB: u8 = 0x10;
    pub const MUL: u8 = 0x20;
    pub const DIV: u8 = 0x30;
    pub const OR: u8 = 0x40;
    pub const AND: u8 = 0x50;
    pub const LSH: u8 = 0x60;
    pub const RSH: u8 = 0x70;
    pub const NEG: u8 = 0x80;
    pub const MOD: u8 = 0x90;
    pub const XOR: u8 = 0xa0;
    pub const MOV: u8 = 0xb0;
    pub const ARSH: u8 = 0xc0;
}

pub mod jmp_op {
    pub const JA: u8 = 0x00;
    pub const JEQ: u8 = 0x10;
    pub const JGT: u8 = 0x20;
    pub const JGE: u8 = 0x30;
    pub const JSET: u8 = 0x40;
    pub const JNE: u8 = 0x50;
    pub const JSGT: u8 = 0x60;
    pub const JSGE: u8 = 0x70;
    pub const CALL: u8 = 0x80;
    pub const EXIT: u8 = 0x90;
    pub const JLT: u8 = 0xa0;
    pub const JLE: u8 = 0xb0;
    pub const JSLT: u8 = 0xc0;
    pub const JSLE: u8 = 0xd0;
}

pub mod size {
    pub const W: u8 = 0x00;
    pub const H: u8 = 0x08;
    pub const B: u8 = 0x10;
    pub const DW: u8 = 0x18;
    pub const MASK: u8 = 0x18;
}

pub const MODE_IMM: u8 = 0x00;
pub const MODE_MEM: u8 = 0x60;
pub const SRC_K: u8 = 0x00;
pub const SRC_X: u8 = 0x08;

pub const REG_COUNT: u8 = 11;
pub const REG_FP: u8 = 10;

// Fully assembled opcodes used by the encoder.
pub const LDXW: u8 = class::LDX | size::W | MODE_MEM;
pub const LDXH: u8 = class::LDX | size::H | MODE_MEM;
pub const LDXB: u8 = class::LDX | size::B | MODE_MEM;
pub const LDXDW: u8 = class::LDX | size::DW | MODE_MEM;
pub const STW: u8 = class::ST | size::W | MODE_MEM;
pub const STH: u8 = class::ST | size::H | MODE_MEM;
pub const STB: u8 = class::ST | size::B | MODE_MEM;
pub const STDW: u8 = class::ST | size::DW | MODE_MEM;
pub const STXW: u8 = class::STX | size::W | MODE_MEM;
pub const STXH: u8 = class::STX | size::H | MODE_MEM;
pub const STXB: u8 = class::STX | size::B | MODE_MEM;
pub const STXDW: u8 = class::STX | size::DW | MODE_MEM;
pub const MOV64_IMM: u8 = class::ALU64 | SRC_K | alu_op::MOV;
pub const MOV64_REG: u8 = class::ALU64 | SRC_X | alu_op::MOV;
pub const MOV32_IMM: u8 = class::ALU | SRC_K | alu_op::MOV;
pub const MOV32_REG: u8 = class::ALU | SRC_X | alu_op::MOV;
pub const JA: u8 = class::JMP | jmp_op::JA;
pub const EXIT: u8 = class::JMP | jmp_op::EXIT;
pub const CALL: u8 = class::JMP | jmp_op::CALL;

// ---------------------------------------------------------------------------
// Instructions
// ---------------------------------------------------------------------------

/// One 8-byte `sg_bpf_insn_t`: opcode, dst/src nibbles, signed offset, signed imm.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Insn {
    pub opcode: u8,
    /// Low nibble of `dst_src` on the wire.
    pub dst: u8,
    /// High nibble of `dst_src` on the wire.
    pub src: u8,
    pub offset: i16,
    pub imm: i32,
}

impl Insn {
    pub fn new(opcode: u8, dst: u8, src: u8, offset: i16, imm: i32) -> Insn {
        Insn {
            opcode,
            dst,
            src,
            offset,
            imm,
        }
    }

    /// Serialize to the 8 wire bytes, little endian as CONTRACTS §2 requires.
    pub fn encode(&self) -> [u8; INSN_BYTES] {
        let [o0, o1] = self.offset.to_le_bytes();
        let [i0, i1, i2, i3] = self.imm.to_le_bytes();
        [
            self.opcode,
            (self.src << 4) | (self.dst & 0x0f),
            o0,
            o1,
            i0,
            i1,
            i2,
            i3,
        ]
    }

    /// Deserialize 8 wire bytes.
    pub fn decode(bytes: &[u8]) -> Option<Insn> {
        if bytes.len() < INSN_BYTES {
            return None;
        }
        Some(Insn {
            opcode: bytes[0],
            dst: bytes[1] & 0x0f,
            src: bytes[1] >> 4,
            offset: i16::from_le_bytes([bytes[2], bytes[3]]),
            imm: i32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
        })
    }

    pub fn class(&self) -> u8 {
        self.opcode & class::MASK
    }

    pub fn op_bits(&self) -> u8 {
        self.opcode & 0xf0
    }

    /// Bit 3 of the opcode selects register (X) vs immediate (K) form.
    pub fn is_reg_source(&self) -> bool {
        self.opcode & SRC_X != 0
    }

    pub fn is_mem_class(&self) -> bool {
        matches!(
            self.class(),
            class::LD | class::LDX | class::ST | class::STX
        )
    }

    pub fn size_bits(&self) -> u8 {
        self.opcode & size::MASK
    }

    pub fn is_jump(&self) -> bool {
        matches!(self.class(), class::JMP | class::JMP32)
    }

    // Encoding helpers used by the assembler and the spec compiler.
    pub fn ldx_w(dst: u8, base: u8, off: i16) -> Insn {
        Insn::new(LDXW, dst, base, off, 0)
    }
    pub fn ldx_h(dst: u8, base: u8, off: i16) -> Insn {
        Insn::new(LDXH, dst, base, off, 0)
    }
    pub fn ldx_b(dst: u8, base: u8, off: i16) -> Insn {
        Insn::new(LDXB, dst, base, off, 0)
    }
    pub fn ldx_dw(dst: u8, base: u8, off: i16) -> Insn {
        Insn::new(LDXDW, dst, base, off, 0)
    }
    pub fn mov64_imm(dst: u8, imm: i32) -> Insn {
        Insn::new(MOV64_IMM, dst, 0, 0, imm)
    }
    pub fn mov64_reg(dst: u8, src: u8) -> Insn {
        Insn::new(MOV64_REG, dst, src, 0, 0)
    }
    pub fn mov32_imm(dst: u8, imm: i32) -> Insn {
        Insn::new(MOV32_IMM, dst, 0, 0, imm)
    }
    /// Conditional jump, immediate form.
    pub fn jmp_imm(op: u8, dst: u8, imm: i32, offset: i16) -> Insn {
        Insn::new(class::JMP | SRC_K | op, dst, 0, offset, imm)
    }
    /// Conditional jump, register form.
    pub fn jmp_reg(op: u8, dst: u8, src: u8, offset: i16) -> Insn {
        Insn::new(class::JMP | SRC_X | op, dst, src, offset, 0)
    }
    pub fn ja(offset: i16) -> Insn {
        Insn::new(JA, 0, 0, offset, 0)
    }
    pub fn exit() -> Insn {
        Insn::new(EXIT, 0, 0, 0, 0)
    }
    pub fn call(helper: i32) -> Insn {
        Insn::new(CALL, 0, 0, 0, helper)
    }
}

// ---------------------------------------------------------------------------
// Header + blob framing
// ---------------------------------------------------------------------------

/// `sg_bpf_hdr_t`, 20 bytes packed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Header {
    pub abi_version: u16,
    pub insn_count: u16,
    pub budget: u32,
    pub ctx_policy: u32,
    pub rule_count: u16,
    pub reserved: u16,
}

impl Header {
    pub fn encode(&self) -> [u8; HEADER_BYTES] {
        let mut out = [0u8; HEADER_BYTES];
        out[0..4].copy_from_slice(b"SGBF");
        out[4..6].copy_from_slice(&self.abi_version.to_le_bytes());
        out[6..8].copy_from_slice(&self.insn_count.to_le_bytes());
        out[8..12].copy_from_slice(&self.budget.to_le_bytes());
        out[12..16].copy_from_slice(&self.ctx_policy.to_le_bytes());
        out[16..18].copy_from_slice(&self.rule_count.to_le_bytes());
        out[18..20].copy_from_slice(&self.reserved.to_le_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Header> {
        if bytes.len() < HEADER_BYTES {
            return None;
        }
        Some(Header {
            abi_version: u16::from_le_bytes([bytes[4], bytes[5]]),
            insn_count: u16::from_le_bytes([bytes[6], bytes[7]]),
            budget: u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
            ctx_policy: u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
            rule_count: u16::from_le_bytes([bytes[16], bytes[17]]),
            reserved: u16::from_le_bytes([bytes[18], bytes[19]]),
        })
    }
}

/// A program the host CLI is about to emit, before framing.
#[derive(Clone, Debug, Default)]
pub struct ProgramSpec {
    pub insns: Vec<Insn>,
    /// Ascending instruction indices at which each rule starts.
    pub rule_start: Vec<u16>,
    pub budget: u32,
    /// 0 = default pass, 1 = default block (`sg_bpf_hdr_t::ctx_policy`).
    pub ctx_policy: u32,
    /// 32-byte provenance digest written into the sigblock trailer.
    pub initial_hash: [u8; 32],
}

/// Byte offsets of each section inside a framed blob.
#[derive(Clone, Copy, Debug)]
pub struct Layout {
    pub rule_table_off: usize,
    pub insn_off: usize,
    pub trailer_off: usize,
    pub total: usize,
}

impl Layout {
    pub fn for_blob(rule_count: usize, insn_count: usize) -> Layout {
        let rule_table_off = HEADER_BYTES;
        let insn_off = align8(HEADER_BYTES + 2 * rule_count);
        let trailer_off = insn_off + INSN_BYTES * insn_count;
        Layout {
            rule_table_off,
            insn_off,
            trailer_off,
            total: trailer_off + SIGBLOCK_BYTES,
        }
    }
}

/// Encode a `ProgramSpec` into the exact CONTRACTS §2 byte layout.
///
/// The CRC is computed last, over every byte before the CRC field itself.
pub fn build(spec: &ProgramSpec) -> Vec<u8> {
    let rule_count = spec.rule_start.len();
    let insn_count = spec.insns.len();
    let layout = Layout::for_blob(rule_count, insn_count);
    let mut blob = vec![0u8; layout.total];

    let hdr = Header {
        abi_version: ABI_VERSION,
        insn_count: insn_count as u16,
        budget: spec.budget,
        ctx_policy: spec.ctx_policy,
        rule_count: rule_count as u16,
        reserved: 0,
    };
    blob[0..HEADER_BYTES].copy_from_slice(&hdr.encode());

    for (k, start) in spec.rule_start.iter().enumerate() {
        let at = layout.rule_table_off + 2 * k;
        blob[at..at + 2].copy_from_slice(&start.to_le_bytes());
    }
    // Padding between the rule table and the insn block is already zero.

    for (i, insn) in spec.insns.iter().enumerate() {
        let at = layout.insn_off + INSN_BYTES * i;
        blob[at..at + INSN_BYTES].copy_from_slice(&insn.encode());
    }

    // Sigblock trailer.
    let t = layout.trailer_off;
    blob[t..t + 8].copy_from_slice(&SIGBLOCK_TAG);
    blob[t + 8..t + 10].copy_from_slice(&SIGBLOCK_VERSION.to_le_bytes());
    blob[t + 10..t + 42].copy_from_slice(&spec.initial_hash);
    blob[t + 42..t + 46].copy_from_slice(&0u32.to_le_bytes()); // placeholder
    let crc = crc32::crc32(&blob[..layout.total - 4]);
    blob[layout.total - 4..].copy_from_slice(&crc.to_le_bytes());
    blob
}

/// `sg_policy_hash32`: first four bytes, little endian, of SHA-256 over the
/// instruction block only (CONTRACTS §5).
pub fn policy_hash32(insns: &[Insn]) -> u32 {
    let digest = sha256::sha256(&insn_block(insns));
    u32::from_le_bytes([digest[0], digest[1], digest[2], digest[3]])
}

/// Raw bytes of an instruction block, as hashed by `policy_hash32`.
pub fn insn_block(insns: &[Insn]) -> Vec<u8> {
    let mut out = Vec::with_capacity(insns.len() * INSN_BYTES);
    for insn in insns {
        out.extend_from_slice(&insn.encode());
    }
    out
}

// ---------------------------------------------------------------------------
// Loading (mirror of sg_program_load: framing + CRC)
// ---------------------------------------------------------------------------

/// Enum `sg_load_status`, mirrored so the CLI can name the rejecting layer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LoadStatus {
    Ok,
    Short,
    Magic,
    Abi,
    Insns,
    Rules,
    Budget,
    Crc,
    Trailer,
}

impl LoadStatus {
    /// `sg_load_status_name`, kept identical for log parity.
    pub fn name(self) -> &'static str {
        match self {
            LoadStatus::Ok => "OK",
            LoadStatus::Short => "ERR_SHORT",
            LoadStatus::Magic => "ERR_MAGIC",
            LoadStatus::Abi => "ERR_ABI",
            LoadStatus::Insns => "ERR_INSNS",
            LoadStatus::Rules => "ERR_RULES",
            LoadStatus::Budget => "ERR_BUDGET",
            LoadStatus::Crc => "ERR_CRC",
            LoadStatus::Trailer => "ERR_TRAILER",
        }
    }
}

/// A decoded, framed policy image. Owns its instruction vector so the caller
/// does not have to keep the raw blob alive.
#[derive(Clone, Debug)]
pub struct Loaded {
    pub header: Header,
    pub rule_start: Vec<u16>,
    pub insns: Vec<Insn>,
    /// Stored CRC from the trailer.
    pub stored_crc: u32,
    /// `initial_hash` from the trailer.
    pub initial_hash: [u8; 32],
}

/// Mirror of `sg_program_load`: framing, sizes, rule table, CRC.
pub fn load(blob: &[u8]) -> Result<Loaded, (LoadStatus, String)> {
    let err = |s: LoadStatus, m: String| Err((s, m));

    if blob.len() < HEADER_BYTES + SIGBLOCK_BYTES {
        return err(
            LoadStatus::Short,
            format!(
                "blob is {} bytes, needs at least header {} + trailer {}",
                blob.len(),
                HEADER_BYTES,
                SIGBLOCK_BYTES
            ),
        );
    }
    if &blob[0..4] != b"SGBF" {
        return err(LoadStatus::Magic, "bad magic, expected \"SGBF\"".into());
    }
    let hdr = Header::decode(blob).expect("header length checked above");
    if hdr.abi_version != ABI_VERSION {
        return err(
            LoadStatus::Abi,
            format!("abi_version {} != {}", hdr.abi_version, ABI_VERSION),
        );
    }
    if hdr.insn_count == 0 || hdr.insn_count > MAX_PROGRAM_INSNS {
        return err(
            LoadStatus::Insns,
            format!(
                "insn_count {} outside 1..={}",
                hdr.insn_count, MAX_PROGRAM_INSNS
            ),
        );
    }
    if hdr.budget == 0 || hdr.budget > MAX_INSN_PER_INVOCATION {
        return err(
            LoadStatus::Budget,
            format!(
                "budget {} outside 1..={}",
                hdr.budget, MAX_INSN_PER_INVOCATION
            ),
        );
    }
    if hdr.reserved != 0 {
        return err(
            LoadStatus::Rules,
            format!("reserved {} != 0", hdr.reserved),
        );
    }
    let rule_count = hdr.rule_count as usize;
    if rule_count > MAX_RULES {
        return err(
            LoadStatus::Rules,
            format!("rule_count {} > {}", rule_count, MAX_RULES),
        );
    }

    let layout = Layout::for_blob(rule_count, hdr.insn_count as usize);
    if layout.total != blob.len() {
        return err(
            LoadStatus::Short,
            format!(
                "blob length {} != expected {} (rule_count {}, insn_count {})",
                blob.len(),
                layout.total,
                rule_count,
                hdr.insn_count
            ),
        );
    }
    if blob.len() > MAX_POLICY_BYTES {
        return err(
            LoadStatus::Short,
            format!("blob {} bytes > SG_MAX_POLICY_BYTES {}", blob.len(), MAX_POLICY_BYTES),
        );
    }

    let mut rule_start = Vec::with_capacity(rule_count);
    for k in 0..rule_count {
        let at = layout.rule_table_off + 2 * k;
        rule_start.push(u16::from_le_bytes([blob[at], blob[at + 1]]));
    }
    // Rule table validation, identical to sg_rules_check().
    for (k, &start) in rule_start.iter().enumerate() {
        if start as usize >= hdr.insn_count as usize {
            return err(
                LoadStatus::Rules,
                format!(
                    "rule_start[{}] = {} >= insn_count {}",
                    k, start, hdr.insn_count
                ),
            );
        }
        if k > 0 && start <= rule_start[k - 1] {
            return err(
                LoadStatus::Rules,
                format!(
                    "rule_start[] not strictly ascending at {}: {} <= {}",
                    k,
                    start,
                    rule_start[k - 1]
                ),
            );
        }
    }

    // Padding bytes between the rule table and the insn block must be zero.
    for k in layout.rule_table_off + 2 * rule_count..layout.insn_off {
        if blob[k] != 0 {
            return err(
                LoadStatus::Rules,
                format!("non-zero padding byte at offset {}", k),
            );
        }
    }

    // Trailer tag + version before the CRC, matching the C rejection order.
    let t = layout.trailer_off;
    if blob[t..t + 8] != SIGBLOCK_TAG {
        return err(
            LoadStatus::Trailer,
            format!(
                "sigblock tag {:02x?} != {:02x?}",
                &blob[t..t + 8],
                SIGBLOCK_TAG
            ),
        );
    }
    let version = u16::from_le_bytes([blob[t + 8], blob[t + 9]]);
    if version != SIGBLOCK_VERSION {
        return err(
            LoadStatus::Trailer,
            format!("sigblock version {} != {}", version, SIGBLOCK_VERSION),
        );
    }

    let mut initial_hash = [0u8; 32];
    initial_hash.copy_from_slice(&blob[t + 10..t + 42]);
    let stored_crc = u32::from_le_bytes([blob[t + 42], blob[t + 43], blob[t + 44], blob[t + 45]]);
    let want = crc32::crc32(&blob[..blob.len() - 4]);
    if stored_crc != want {
        return err(
            LoadStatus::Crc,
            format!("crc32 mismatch: stored 0x{:08x}, computed 0x{:08x}", stored_crc, want),
        );
    }

    let mut insns = Vec::with_capacity(hdr.insn_count as usize);
    for i in 0..hdr.insn_count as usize {
        let at = layout.insn_off + INSN_BYTES * i;
        match Insn::decode(&blob[at..at + INSN_BYTES]) {
            Some(insn) => insns.push(insn),
            None => return err(LoadStatus::Short, format!("truncated insn {}", i)),
        }
    }

    Ok(Loaded {
        header: hdr,
        rule_start,
        insns,
        stored_crc,
        initial_hash,
    })
}

// ---------------------------------------------------------------------------
// Disassembler + assembler
// ---------------------------------------------------------------------------

fn reg(r: u8) -> String {
    format!("r{}", r)
}

fn mem(base: u8, off: i16) -> String {
    if off == 0 {
        format!("[{}]", reg(base))
    } else {
        format!("[{}{:+}]", reg(base), off)
    }
}

/// Absolute jump target for a listing: `index + 1 + offset`. Printing the
/// absolute index (never the raw displacement) is what makes the listing
/// re-assemblable and human-auditable.
fn rel(offset: i16, index: usize) -> String {
    let target = index as i64 + 1 + offset as i64;
    format!("{}", target)
}

fn size_suffix(bits: u8) -> &'static str {
    match bits {
        size::W => "w",
        size::H => "h",
        size::B => "b",
        size::DW => "dw",
        _ => "?",
    }
}

fn alu_name(op: u8) -> Option<&'static str> {
    Some(match op {
        alu_op::ADD => "add",
        alu_op::SUB => "sub",
        alu_op::MUL => "mul",
        alu_op::DIV => "div",
        alu_op::OR => "or",
        alu_op::AND => "and",
        alu_op::LSH => "lsh",
        alu_op::RSH => "rsh",
        alu_op::NEG => "neg",
        alu_op::MOD => "mod",
        alu_op::XOR => "xor",
        alu_op::MOV => "mov",
        alu_op::ARSH => "arsh",
        _ => return None,
    })
}

fn jmp_name(op: u8) -> Option<&'static str> {
    Some(match op {
        jmp_op::JA => "ja",
        jmp_op::JEQ => "jeq",
        jmp_op::JGT => "jgt",
        jmp_op::JGE => "jge",
        jmp_op::JSET => "jset",
        jmp_op::JNE => "jne",
        jmp_op::JSGT => "jsgt",
        jmp_op::JSGE => "jsge",
        jmp_op::CALL => "call",
        jmp_op::EXIT => "exit",
        jmp_op::JLT => "jlt",
        jmp_op::JLE => "jle",
        jmp_op::JSLT => "jslt",
        jmp_op::JSLE => "jsle",
        _ => return None,
    })
}

/// Render one instruction as one assembler line, without the leading index.
///
/// The output is a subset that `assemble()` accepts, so
/// `assemble(disassemble(x)) == x` is a real round-trip property and is
/// asserted in the self-test.
pub fn disassemble_one(index: usize, insn: &Insn) -> String {
    let cls = insn.class();
    match cls {
        class::LDX => format!(
            "ldx{} {}, {}",
            size_suffix(insn.size_bits()),
            reg(insn.dst),
            mem(insn.src, insn.offset)
        ),
        class::ST => format!(
            "st{} {}, {}",
            size_suffix(insn.size_bits()),
            mem(insn.dst, insn.offset),
            insn.imm
        ),
        class::STX => format!(
            "stx{} {}, {}",
            size_suffix(insn.size_bits()),
            mem(insn.dst, insn.offset),
            reg(insn.src)
        ),
        class::ALU | class::ALU64 => {
            let w = if cls == class::ALU64 { 64 } else { 32 };
            let name = alu_name(insn.op_bits()).unwrap_or("<bad-alu>");
            if insn.is_reg_source() {
                format!("{}{} {}, {}", name, w, reg(insn.dst), reg(insn.src))
            } else {
                format!("{}{} {}, {}", name, w, reg(insn.dst), insn.imm)
            }
        }
        class::JMP | class::JMP32 => match insn.op_bits() {
            jmp_op::EXIT => "exit".to_string(),
            jmp_op::CALL => format!("call {}", insn.imm),
            jmp_op::JA => format!("ja {}", rel(insn.offset, index)),
            op => {
                let name = jmp_name(op).unwrap_or("<bad-jmp>");
                let lhs = if insn.is_reg_source() {
                    reg(insn.src)
                } else {
                    format!("{}", insn.imm)
                };
                format!(
                    "{} {}, {}, {}",
                    name,
                    reg(insn.dst),
                    lhs,
                    rel(insn.offset, index)
                )
            }
        },
        _ => format!(".<raw opcode 0x{:02x}>", insn.opcode),
    }
}

/// Full listing with stable zero-padded indices and absolute jump targets.
pub fn disassemble(insns: &[Insn]) -> String {
    let mut out = String::new();
    for (i, insn) in insns.iter().enumerate() {
        out.push_str(&format!("{:04}  {}\n", i, disassemble_one(i, insn)));
    }
    out
}

/// Parse a register token like `r7`.
fn parse_reg(tok: &str) -> Result<u8, String> {
    let rest = tok
        .strip_prefix('r')
        .ok_or_else(|| format!("expected register, got {:?}", tok))?;
    let v: u8 = rest
        .parse()
        .map_err(|_| format!("expected register index, got {:?}", tok))?;
    if v >= REG_COUNT {
        return Err(format!("register r{} out of range 0..={}", v, REG_COUNT - 1));
    }
    Ok(v)
}

/// Parse `[r1+8]`, `[r10-16]` or `[r1]`.
fn parse_mem(tok: &str) -> Result<(u8, i16), String> {
    let inner = tok
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .ok_or_else(|| format!("expected [reg+off], got {:?}", tok))?;
    let (base, off) = match inner.find(['+', '-']) {
        Some(pos) => {
            let (b, o) = inner.split_at(pos);
            (b, Some(o))
        }
        None => (inner, None),
    };
    let base = parse_reg(base)?;
    let offset = match off {
        None => 0i16,
        Some(o) => o
            .trim_start_matches('+')
            .parse()
            .map_err(|_| format!("bad memory offset in {:?}", tok))?,
    };
    Ok((base, offset))
}

/// Parse the output of `disassemble()` (or any listing in that grammar) back
/// into instructions.
///
/// Two passes: the first collects raw mnemonics and operands, the second
/// resolves absolute jump targets (what `disassemble()` prints) into the
/// relative offsets the wire format stores. `;` starts a comment and a leading
/// `NNNN` index column is ignored, so the output is a true round-trip.
pub fn assemble(text: &str) -> Result<Vec<Insn>, String> {
    struct Pending {
        mnemonic: String,
        args: Vec<String>,
        lineno: usize,
    }

    let mut pending: Vec<Pending> = Vec::new();
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.split(';').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let body = match line.split_once(char::is_whitespace) {
            Some((first, rest))
                if !first.is_empty() && first.chars().all(|c| c.is_ascii_digit()) =>
            {
                rest.trim()
            }
            _ => line,
        };
        let mut parts = body.split_whitespace();
        let mnemonic = parts
            .next()
            .ok_or_else(|| format!("line {}: empty mnemonic", idx + 1))?
            .to_string();
        let args: Vec<String> = parts
            .map(|a| a.trim_end_matches(',').to_string())
            .collect();
        pending.push(Pending {
            mnemonic,
            args,
            lineno: idx + 1,
        });
    }

    let mut out = Vec::with_capacity(pending.len());
    for (index, item) in pending.iter().enumerate() {
        let insn = assemble_one(item.lineno, &item.mnemonic, &item.args, index, pending.len())?;
        out.push(insn);
    }
    Ok(out)
}

fn assemble_one(
    lineno: usize,
    mnemonic: &str,
    args: &[String],
    index: usize,
    prog_len: usize,
) -> Result<Insn, String> {
    let bad = |msg: &str| format!("line {}: {}: {}", lineno, mnemonic, msg);

    let target_of = |tok: &str| -> Result<i16, String> {
        let abs: i32 = tok
            .parse()
            .map_err(|_| bad(&format!("target {:?} is not an instruction index", tok)))?;
        if abs < 0 || abs as usize >= prog_len.max(1) {
            return Err(bad("target outside program"));
        }
        let delta = abs as i64 - index as i64 - 1;
        if delta < i16::MIN as i64 || delta > i16::MAX as i64 {
            return Err(bad("jump displacement overflows i16"));
        }
        Ok(delta as i16)
    };

    match mnemonic {
        "exit" => {
            if !args.is_empty() {
                return Err(bad("takes no operands"));
            }
            return Ok(Insn::exit());
        }
        "call" => {
            let id = args.first().ok_or_else(|| bad("needs a helper id"))?;
            let id: i32 = id.parse().map_err(|_| bad("helper id is not an integer"))?;
            return Ok(Insn::call(id));
        }
        "ja" => {
            let tok = args.first().ok_or_else(|| bad("needs a target"))?;
            return Ok(Insn::ja(target_of(tok)?));
        }
        _ => {}
    }

    if let Some(sfx) = mnemonic.strip_prefix("ldx") {
        let bits = parse_size_sfx(sfx).ok_or_else(|| bad("unknown size suffix"))?;
        if args.len() != 2 {
            return Err(bad("expects 2 operands"));
        }
        let dst = parse_reg(&args[0]).map_err(|e| bad(&e))?;
        let (base, off) = parse_mem(&args[1]).map_err(|e| bad(&e))?;
        return Ok(Insn::new(class::LDX | bits | MODE_MEM, dst, base, off, 0));
    }
    if let Some(sfx) = mnemonic.strip_prefix("stx") {
        let bits = parse_size_sfx(sfx).ok_or_else(|| bad("unknown size suffix"))?;
        if args.len() != 2 {
            return Err(bad("expects 2 operands"));
        }
        let (base, off) = parse_mem(&args[0]).map_err(|e| bad(&e))?;
        let src = parse_reg(&args[1]).map_err(|e| bad(&e))?;
        return Ok(Insn::new(class::STX | bits | MODE_MEM, base, src, off, 0));
    }
    if let Some(sfx) = mnemonic.strip_prefix("st") {
        let bits = parse_size_sfx(sfx).ok_or_else(|| bad("unknown size suffix"))?;
        if args.len() != 2 {
            return Err(bad("expects 2 operands"));
        }
        let (base, off) = parse_mem(&args[0]).map_err(|e| bad(&e))?;
        let imm: i32 = args[1]
            .parse()
            .map_err(|_| bad("store value is not an integer"))?;
        return Ok(Insn::new(class::ST | bits | MODE_MEM, base, 0, off, imm));
    }
    if let Some(rest) = mnemonic.strip_prefix('j') {
        if let Some(op) = jmp_op_by_name(rest) {
            if args.len() != 3 {
                return Err(bad("expects 3 operands (dst, lhs, target)"));
            }
            let dst = parse_reg(&args[0]).map_err(|e| bad(&e))?;
            let offset = target_of(&args[2])?;
            if let Ok(src) = parse_reg(&args[1]) {
                return Ok(Insn::jmp_reg(op, dst, src, offset));
            }
            let imm: i32 = args[1]
                .parse()
                .map_err(|_| bad("comparison value is not an integer or register"))?;
            return Ok(Insn::jmp_imm(op, dst, imm, offset));
        }
    }

    let (name, width_class) = if let Some(n) = mnemonic.strip_suffix("64") {
        (n, class::ALU64)
    } else if let Some(n) = mnemonic.strip_suffix("32") {
        (n, class::ALU)
    } else {
        return Err(bad("unknown mnemonic"));
    };
    let op = alu_op_by_name(name).ok_or_else(|| bad("unknown ALU operation"))?;
    if args.len() != 2 {
        return Err(bad("expects 2 operands"));
    }
    let dst = parse_reg(&args[0]).map_err(|e| bad(&e))?;
    if let Ok(src) = parse_reg(&args[1]) {
        return Ok(Insn::new(width_class | SRC_X | op, dst, src, 0, 0));
    }
    let imm: i32 = args[1]
        .parse()
        .map_err(|_| bad("operand is not an integer or register"))?;
    Ok(Insn::new(width_class | SRC_K | op, dst, 0, 0, imm))
}

fn parse_size_sfx(sfx: &str) -> Option<u8> {
    match sfx {
        "w" => Some(size::W),
        "h" => Some(size::H),
        "b" => Some(size::B),
        "dw" => Some(size::DW),
        _ => None,
    }
}

fn alu_op_by_name(name: &str) -> Option<u8> {
    Some(match name {
        "add" => alu_op::ADD,
        "sub" => alu_op::SUB,
        "mul" => alu_op::MUL,
        "div" => alu_op::DIV,
        "or" => alu_op::OR,
        "and" => alu_op::AND,
        "lsh" => alu_op::LSH,
        "rsh" => alu_op::RSH,
        "neg" => alu_op::NEG,
        "mod" => alu_op::MOD,
        "xor" => alu_op::XOR,
        "mov" => alu_op::MOV,
        "arsh" => alu_op::ARSH,
        _ => return None,
    })
}

fn jmp_op_by_name(name: &str) -> Option<u8> {
    Some(match name {
        "eq" => jmp_op::JEQ,
        "gt" => jmp_op::JGT,
        "ge" => jmp_op::JGE,
        "set" => jmp_op::JSET,
        "ne" => jmp_op::JNE,
        "sgt" => jmp_op::JSGT,
        "sge" => jmp_op::JSGE,
        "lt" => jmp_op::JLT,
        "le" => jmp_op::JLE,
        "slt" => jmp_op::JSLT,
        "sle" => jmp_op::JSLE,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opcode_values_match_ubpf() {
        // These are the Linux eBPF / uBPF encodings; a wrong bit here would
        // silently change the on-target semantics.
        assert_eq!(LDXW, 0x61);
        assert_eq!(LDXH, 0x69);
        assert_eq!(LDXB, 0x71);
        assert_eq!(LDXDW, 0x79);
        assert_eq!(STW, 0x62);
        assert_eq!(STDW, 0x7a);
        assert_eq!(STXW, 0x63);
        assert_eq!(MOV64_IMM, 0xb7);
        assert_eq!(MOV64_REG, 0xbf);
        assert_eq!(EXIT, 0x95);
        assert_eq!(CALL, 0x85);
        assert_eq!(JA, 0x05);
        assert_eq!(Insn::jmp_imm(jmp_op::JGT, 2, 2000, 3).opcode, 0x25);
        assert_eq!(Insn::jmp_reg(jmp_op::JNE, 2, 3, 3).opcode, 0x5d);
    }

    #[test]
    fn insn_roundtrip_and_dst_src_nibbles() {
        let insn = Insn::ldx_h(3, 1, 8);
        let bytes = insn.encode();
        assert_eq!(bytes[1], 0x13); // src 1 high nibble, dst 3 low nibble
        assert_eq!(Insn::decode(&bytes), Some(insn));
    }

    #[test]
    fn negative_offsets_survive_the_wire() {
        let insn = Insn::new(STDW, REG_FP, 0, -16, 0x1234);
        let bytes = insn.encode();
        assert_eq!(i16::from_le_bytes([bytes[2], bytes[3]]), -16);
        assert_eq!(Insn::decode(&bytes), Some(insn));
    }

    #[test]
    fn disassemble_assemble_roundtrip() {
        let insns = vec![
            Insn::ldx_w(2, 1, 0),
            Insn::jmp_imm(jmp_op::JNE, 2, 0x120, 2),
            Insn::ldx_h(3, 1, 8),
            Insn::jmp_imm(jmp_op::JGT, 3, 2000, 1),
            Insn::mov64_imm(0, 0),
            Insn::ja(0),
            Insn::new(STDW, REG_FP, 0, -16, 0),
            Insn::new(STXDW, REG_FP, 4, -24, 0),
            Insn::new(class::ALU64 | SRC_K | alu_op::ADD, 2, 0, 0, 7),
            Insn::new(class::ALU | SRC_X | alu_op::LSH, 2, 3, 0, 0),
            Insn::new(CALL, 0, 0, 0, 1),
            Insn::exit(),
        ];
        let text = disassemble(&insns);
        assert_eq!(assemble(&text).expect("assembles"), insns);
    }

    #[test]
    fn assemble_rejects_garbage() {
        assert!(assemble("bogus r1, r2").is_err());
        assert!(assemble("ldxw r1, [r11+0]").is_err());
        assert!(assemble("ja 999").is_err());
        assert!(assemble("jgtw r1, 2, 0").is_err());
    }

    #[test]
    fn policy_hash_is_over_insns_only() {
        let a = vec![Insn::mov64_imm(0, 1), Insn::exit()];
        let b = vec![Insn::mov64_imm(0, 1), Insn::exit()];
        assert_eq!(policy_hash32(&a), policy_hash32(&b));
        let c = vec![Insn::mov64_imm(0, 0), Insn::exit()];
        assert_ne!(policy_hash32(&a), policy_hash32(&c));
    }

    #[test]
    fn id_classification() {
        assert_eq!(can_id_class(0x120), ID_CLASS_STEERING);
        assert_eq!(can_id_class(0x130), ID_CLASS_THROTTLE);
        assert_eq!(can_id_class(0x1a0), ID_CLASS_TELEMETRY);
        assert_eq!(can_id_class(0x7ff), ID_CLASS_UNKNOWN);
    }

    #[test]
    fn layout_is_8_byte_aligned() {
        for rules in 0..=MAX_RULES {
            let l = Layout::for_blob(rules, 10);
            assert_eq!(l.insn_off % 8, 0);
            assert_eq!(l.rule_table_off, 20);
            assert!(l.insn_off >= HEADER_BYTES + 2 * rules);
        }
    }
}
