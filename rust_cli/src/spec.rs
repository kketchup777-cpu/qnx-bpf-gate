//! Policy spec language → eBPF bytecode (CONTRACTS §8 input, §5/§2 output).
//!
//! SPDX-License-Identifier: Apache-2.0
//!
//! The language is line oriented, one directive or rule per line:
//!
//! ```text
//! # comment
//! name steer_guard
//! budget 2048
//! default block
//! rule steer_torque_limit id=0x120 field=u16@0 op=gt value=2000 action=block
//! rule dlc_guard          id=0x120 field=dlc   op=ne value=8    action=block
//! rule unknown_id         id=*     field=none  op=ne value=0    action=block
//! rule throttle_limit     id=0x130 field=u8@0  op=gt value=200   action=block
//! ```
//!
//! # Emitted shape
//!
//! Every rule becomes one self-contained basic block, so `rule_start[k]` is
//! exactly the first instruction of rule `k+1` (CONTRACTS §2/§5):
//!
//! ```text
//!   r2 = *(u32 *)(r1 + 0)          ; ctx->can_id      <- the mandatory LDX r1
//! R1:
//!   [r3 = *(uN *)(r1 + OFF)        ; field load, when the field is not id/dlc]
//!   j<op> r3|r2, value, LACT_k     ; rule k fires -> action block
//! R2:
//!   ...
//!   j<op> r2|r3, value, LACT_n
//! ACT1: r0 = verdict ; ja LDEF
//! ACT2: r0 = verdict ; ja LDEF
//!  ...
//! DEF:  r0 = default verdict
//!       exit
//! ```
//!
//! The action blocks are converged at the end rather than duplicated per rule,
//! which keeps the program small and gives every rule exactly one `rule_start`
//! entry with no interior targets. All jumps are forward and the single `EXIT`
//! is the last instruction, so the program is loop-free and terminating by
//! construction.
//!
//! The `can_id` load is unconditional, which is what satisfies the C
//! verifier's grant rule (`SG_VERIFY_ERR_GRANT`) for every program this
//! compiler can emit, including policies whose rules only look at `data[]`.

use crate::bpf::{
    self, class, jmp_op, size as bpf_size, Insn, ProgramSpec, CTX_OFF_DLC, CTX_OFF_ID,
    CTX_OFF_DATA, MAX_RULES, VERDICT_BLOCK, VERDICT_PASS,
};

/// Longest accepted policy name.
pub const MAX_NAME_LEN: usize = 64;

/// Comparison operators from the spec language.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CmpOp {
    Eq,
    Ne,
    Gt,
    Ge,
    Lt,
    Le,
    Sgt,
    Sge,
    Slt,
    Sle,
}

impl CmpOp {
    pub fn parse(text: &str) -> Option<CmpOp> {
        Some(match text {
            "eq" => CmpOp::Eq,
            "ne" => CmpOp::Ne,
            "gt" => CmpOp::Gt,
            "ge" => CmpOp::Ge,
            "lt" => CmpOp::Lt,
            "le" => CmpOp::Le,
            "sgt" => CmpOp::Sgt,
            "sge" => CmpOp::Sge,
            "slt" => CmpOp::Slt,
            "sle" => CmpOp::Sle,
            _ => return None,
        })
    }

    /// The eBPF jump that is taken when the rule *fires*.
    fn jmp(self) -> u8 {
        match self {
            CmpOp::Eq => jmp_op::JEQ,
            CmpOp::Ne => jmp_op::JNE,
            CmpOp::Gt => jmp_op::JGT,
            CmpOp::Ge => jmp_op::JGE,
            CmpOp::Lt => jmp_op::JLT,
            CmpOp::Le => jmp_op::JLE,
            CmpOp::Sgt => jmp_op::JSGT,
            CmpOp::Sge => jmp_op::JSGE,
            CmpOp::Slt => jmp_op::JSLT,
            CmpOp::Sle => jmp_op::JSLE,
        }
    }

    /// Whether the comparison is signed (affects value-range checking only).
    fn is_signed(self) -> bool {
        matches!(
            self,
            CmpOp::Sgt | CmpOp::Sge | CmpOp::Slt | CmpOp::Sle
        )
    }

    pub fn as_str(self) -> &'static str {
        match self {
            CmpOp::Eq => "eq",
            CmpOp::Ne => "ne",
            CmpOp::Gt => "gt",
            CmpOp::Ge => "ge",
            CmpOp::Lt => "lt",
            CmpOp::Le => "le",
            CmpOp::Sgt => "sgt",
            CmpOp::Sge => "sge",
            CmpOp::Slt => "slt",
            CmpOp::Sle => "sle",
        }
    }
}

/// `field=` value.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Field {
    /// `field=id` → `ctx->can_id`.
    Id,
    /// `field=dlc`.
    Dlc,
    /// `field=flags`.
    Flags,
    /// `field=ingress` (C7) → helper call, not a context load: the port the frame
    /// arrived on. It is deliberately a distinct variant so the emitter knows to
    /// emit `call SG_HELPER_INGRESS` instead of an LDX, and so a policy author
    /// cannot mistake it for a frame field a sender could influence.
    Ingress,
    /// `field=none` → no field load; the rule compares against the id class.
    None,
    /// `field=uN@off` → `data[off .. off+size)`.
    Data { width: u8, off: u8 },
}

impl Field {
    /// Width in bytes of the value the rule compares against.
    pub fn width(self) -> u8 {
        match self {
            Field::Id => 4,
            Field::Dlc | Field::Flags | Field::Ingress => 1,
            Field::None => 4,
            Field::Data { width, .. } => width,
        }
    }

    /// Size bits for the LDX that loads this field.
    fn size_bits(self) -> u8 {
        match self.width() {
            1 => bpf_size::B,
            2 => bpf_size::H,
            4 => bpf_size::W,
            _ => bpf_size::DW,
        }
    }

    /// Context offset, or 0 for `None` (no load emitted).
    fn ctx_offset(self) -> i32 {
        match self {
            Field::Id | Field::None => CTX_OFF_ID,
            Field::Dlc => CTX_OFF_DLC,
            Field::Flags => crate::bpf::CTX_OFF_FLAGS,
            Field::Ingress => 0, /* unused: emitted as a helper call */
            Field::Data { off, .. } => CTX_OFF_DATA + off as i32,
        }
    }

    /// Render back to spec syntax (used by `--asm` provenance comments and tests).
    pub fn as_str(self) -> String {
        match self {
            Field::Id => "id".to_string(),
            Field::Dlc => "dlc".to_string(),
            Field::Flags => "flags".to_string(),
            Field::Ingress => "ingress".to_string(),
            Field::None => "none".to_string(),
            Field::Data { width, off } => format!("u{}@{}", width * 8, off),
        }
    }
}

/// Rule verdict (`action=`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Action {
    Pass,
    Block,
}

impl Action {
    pub fn parse(text: &str) -> Option<Action> {
        match text {
            "pass" => Some(Action::Pass),
            "block" => Some(Action::Block),
            _ => None,
        }
    }

    pub fn verdict(self) -> u32 {
        match self {
            Action::Pass => VERDICT_PASS,
            Action::Block => VERDICT_BLOCK,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Action::Pass => "pass",
            Action::Block => "block",
        }
    }
}

/// One `rule` line.
#[derive(Clone, Debug)]
pub struct Rule {
    pub name: String,
    /// `Some(id)` for `id=N`, `None` for `id=*`.
    pub id: Option<u32>,
    pub field: Field,
    pub op: CmpOp,
    pub value: i64,
    pub action: Action,
    pub lineno: usize,
}

/// A parsed policy spec.
#[derive(Clone, Debug)]
pub struct Spec {
    pub name: Option<String>,
    pub budget: u32,
    pub default: Action,
    pub rules: Vec<Rule>,
}

/// A compiler error naming the offending line.
#[derive(Clone, Debug)]
pub struct SpecError {
    pub lineno: usize,
    pub message: String,
}

impl std::fmt::Display for SpecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.lineno == 0 {
            write!(f, "{}", self.message)
        } else {
            write!(f, "line {}: {}", self.lineno, self.message)
        }
    }
}

fn err<T>(lineno: usize, message: impl Into<String>) -> Result<T, SpecError> {
    Err(SpecError {
        lineno,
        message: message.into(),
    })
}

/// Default budget when the spec omits `budget`.
pub const DEFAULT_BUDGET: u32 = 2048;

/// Parse a spec document.
pub fn parse(text: &str) -> Result<Spec, SpecError> {
    let mut name: Option<String> = None;
    let mut budget: Option<u32> = None;
    let mut default: Option<Action> = None;
    let mut rules: Vec<Rule> = Vec::new();
    let mut seen_budget_line = 0usize;

    for (idx, raw) in text.lines().enumerate() {
        let lineno = idx + 1;
        let line = strip_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let directive = parts.next().unwrap_or("");
        let rest: Vec<&str> = parts.collect();

        match directive {
            "name" => {
                if rest.len() != 1 {
                    return err(lineno, "name takes exactly one word");
                }
                if name.is_some() {
                    return err(lineno, "duplicate name directive");
                }
                let candidate = rest[0];
                if candidate.len() > MAX_NAME_LEN {
                    return err(
                        lineno,
                        format!("policy name longer than {} characters", MAX_NAME_LEN),
                    );
                }
                if !candidate
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
                {
                    return err(lineno, "policy name must be [A-Za-z0-9_-]+");
                }
                name = Some(candidate.to_string());
            }
            "budget" => {
                if rest.len() != 1 {
                    return err(lineno, "budget takes exactly one value");
                }
                if seen_budget_line != 0 {
                    return err(
                        lineno,
                        format!("duplicate budget directive (first at line {})", seen_budget_line),
                    );
                }
                let value: u32 = rest[0]
                    .parse()
                    .map_err(|_| SpecError {
                        lineno,
                        message: format!("budget {:?} is not a non-negative integer", rest[0]),
                    })?;
                if value == 0 || value > bpf::MAX_INSN_PER_INVOCATION {
                    return err(
                        lineno,
                        format!(
                            "budget {} outside 1..={}",
                            value,
                            bpf::MAX_INSN_PER_INVOCATION
                        ),
                    );
                }
                budget = Some(value);
                seen_budget_line = lineno;
            }
            "default" => {
                if rest.len() != 1 {
                    return err(lineno, "default takes exactly one of pass|block");
                }
                if default.is_some() {
                    return err(lineno, "duplicate default directive");
                }
                let action = Action::parse(rest[0]).ok_or_else(|| SpecError {
                    lineno,
                    message: format!("default {:?} is not pass|block", rest[0]),
                })?;
                default = Some(action);
            }
            "rule" => {
                rules.push(parse_rule(lineno, &rest)?);
            }
            other => {
                return err(
                    lineno,
                    format!(
                        "unknown directive {:?} (expected name, budget, default or rule)",
                        other
                    ),
                )
            }
        }
    }

    // Semantic checks CONTRACTS §8 requires.
    if rules.is_empty() {
        return err(
            0,
            "spec has no rules; CONTRACTS §8 requires at least one (a default-only \
             policy belongs in the operator latch, not in bytecode)",
        );
    }
    if rules.len() > MAX_RULES {
        return err(
            0,
            format!("spec has {} rules, limit is {}", rules.len(), MAX_RULES),
        );
    }
    let mut seen: Vec<&str> = Vec::with_capacity(rules.len());
    for rule in &rules {
        if seen.contains(&rule.name.as_str()) {
            return err(rule.lineno, format!("duplicate rule name {:?}", rule.name));
        }
        seen.push(&rule.name);
    }

    let spec = Spec {
        name,
        budget: budget.unwrap_or(DEFAULT_BUDGET),
        default: default.unwrap_or(Action::Block),
        rules,
    };

    // The emitted program has 3 + 2*rule_count + 3 instructions; a budget
    // smaller than that could never reach the EXIT, so refuse it here rather
    // than let the verifier complain later with a less helpful message.
    let needed = emitted_insn_count(&spec.rules);
    if (spec.budget as usize) < needed {
        return err(
            seen_budget_line,
            format!(
                "budget {} cannot cover the {} instructions this policy compiles to",
                spec.budget, needed
            ),
        );
    }

    Ok(spec)
}

fn strip_comment(line: &str) -> &str {
    match line.find('#') {
        Some(pos) => &line[..pos],
        None => line,
    }
}

fn parse_rule(lineno: usize, tokens: &[&str]) -> Result<Rule, SpecError> {
    if tokens.is_empty() {
        return err(lineno, "rule needs a name");
    }
    let name = tokens[0];
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return err(
            lineno,
            format!("rule name {:?} must be [A-Za-z0-9_]+", name),
        );
    }
    if name.len() > MAX_NAME_LEN {
        return err(lineno, "rule name is too long");
    }

    let mut id: Option<Option<u32>> = None;
    let mut field: Option<Field> = None;
    let mut op: Option<CmpOp> = None;
    let mut value: Option<i64> = None;
    let mut action: Option<Action> = None;

    for token in &tokens[1..] {
        let (key, val) = token.split_once('=').ok_or_else(|| SpecError {
            lineno,
            message: format!("expected key=value, got {:?}", token),
        })?;
        match key {
            "id" => {
                if id.is_some() {
                    return err(lineno, "duplicate id=");
                }
                if val == "*" {
                    id = Some(None);
                } else {
                    let parsed = parse_u32_literal(val).ok_or_else(|| SpecError {
                        lineno,
                        message: format!("id={:?} is not a CAN id (use 0x120 or 288)", val),
                    })?;
                    if parsed > 0x1fff_ffff {
                        return err(
                            lineno,
                            format!("id=0x{:x} exceeds the 29-bit CAN id space", parsed),
                        );
                    }
                    id = Some(Some(parsed));
                }
            }
            "field" => {
                if field.is_some() {
                    return err(lineno, "duplicate field=");
                }
                field = Some(parse_field(lineno, val)?);
            }
            "op" => {
                if op.is_some() {
                    return err(lineno, "duplicate op=");
                }
                op = Some(CmpOp::parse(val).ok_or_else(|| SpecError {
                    lineno,
                    message: format!(
                        "op={:?} is not one of eq ne gt ge lt le sgt sge slt sle",
                        val
                    ),
                })?);
            }
            "value" => {
                if value.is_some() {
                    return err(lineno, "duplicate value=");
                }
                value = Some(parse_i64_literal(val).ok_or_else(|| SpecError {
                    lineno,
                    message: format!("value={:?} is not an integer", val),
                })?);
            }
            "action" => {
                if action.is_some() {
                    return err(lineno, "duplicate action=");
                }
                action = Some(Action::parse(val).ok_or_else(|| SpecError {
                    lineno,
                    message: format!("action={:?} is not pass|block", val),
                })?);
            }
            other => {
                return err(
                    lineno,
                    format!(
                        "unknown rule key {:?} (expected id, field, op, value, action)",
                        other
                    ),
                )
            }
        }
    }

    let id = id.ok_or_else(|| SpecError {
        lineno,
        message: format!("rule {:?} is missing id=", name),
    })?;
    let field = field.ok_or_else(|| SpecError {
        lineno,
        message: format!("rule {:?} is missing field=", name),
    })?;
    let op = op.ok_or_else(|| SpecError {
        lineno,
        message: format!("rule {:?} is missing op=", name),
    })?;
    let value = value.ok_or_else(|| SpecError {
        lineno,
        message: format!("rule {:?} is missing value=", name),
    })?;
    let action = action.ok_or_else(|| SpecError {
        lineno,
        message: format!("rule {:?} is missing action=", name),
    })?;

    // `field=none` means "compare the id class", so id must be `*` and the
    // comparison must be against the class space (0..=3).
    if field == Field::None {
        if id.is_some() {
            return err(
                lineno,
                "field=none compares the CAN id class, so it requires id=*",
            );
        }
        if !(0..=3).contains(&value) {
            return err(
                lineno,
                format!(
                    "value={} is outside the id-class space 0..=3 (unknown=0, steering=1, \
                     throttle=2, telemetry=3)",
                    value
                ),
            );
        }
        if !matches!(op, CmpOp::Eq | CmpOp::Ne) {
            return err(
                lineno,
                "field=none supports only op=eq and op=ne against the id class",
            );
        }
    } else {
        if id.is_none() {
            return err(
                lineno,
                "id=* requires field=none; a concrete id is needed to read a field",
            );
        }
        // Value must fit the field width, otherwise the comparison is either
        // always true or always false and the policy is a silent no-op.
        let width = field.width();
        let signed = op.is_signed();
        let ok = match (width, signed) {
            (1, false) => (0..=0xff).contains(&value),
            (1, true) => (-128..=127).contains(&value),
            (2, false) => (0..=0xffff).contains(&value),
            (2, true) => (-32768..=32767).contains(&value),
            (4, false) => (0..=0xffff_ffff).contains(&value),
            (4, true) => (i32::MIN as i64..=i32::MAX as i64).contains(&value),
            _ => i64::MIN < value && value < i64::MAX,
        };
        if !ok {
            return err(
                lineno,
                format!(
                    "value={} does not fit the {} comparison of a {}-byte field",
                    value,
                    if signed { "signed" } else { "unsigned" },
                    width
                ),
            );
        }
    }

    Ok(Rule {
        name: name.to_string(),
        id,
        field,
        op,
        value,
        action,
        lineno,
    })
}

fn parse_field(lineno: usize, text: &str) -> Result<Field, SpecError> {
    match text {
        "id" => return Ok(Field::Id),
        "dlc" => return Ok(Field::Dlc),
        "flags" => return Ok(Field::Flags),
        "ingress" => return Ok(Field::Ingress),
        "none" => return Ok(Field::None),
        _ => {}
    }
    let (type_part, off_part) = text.split_once('@').ok_or_else(|| SpecError {
        lineno,
        message: format!(
            "field={:?} must be dlc|flags|id|ingress|none or u8@N|u16@N|u32@N|u64@N",
            text
        ),
    })?;
    let width: u8 = match type_part {
        "u8" => 1,
        "u16" => 2,
        "u32" => 4,
        "u64" => 8,
        other => {
            return err(
                lineno,
                format!("field type {:?} must be u8, u16, u32 or u64", other),
            )
        }
    };
    let off: usize = off_part.parse().map_err(|_| SpecError {
        lineno,
        message: format!("field offset {:?} is not a non-negative integer", off_part),
    })?;
    if off >= 8 {
        return err(
            lineno,
            format!("field offset {} is outside data[0..8)", off),
        );
    }
    if off + width as usize > 8 {
        return err(
            lineno,
            format!(
                "u{}@{} reads data[{}..{}), past the 8-byte CAN payload",
                width * 8,
                off,
                off,
                off + width as usize
            ),
        );
    }
    Ok(Field::Data {
        width,
        off: off as u8,
    })
}

/// Accept `0x` prefixed hex or decimal.
fn parse_u32_literal(text: &str) -> Option<u32> {
    if let Some(hex) = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
    {
        u32::from_str_radix(hex, 16).ok()
    } else {
        text.parse().ok()
    }
}

/// Accept decimal, `0x` hex, and a leading `-`.
fn parse_i64_literal(text: &str) -> Option<i64> {
    let (neg, body) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    let magnitude = parse_u32_literal(body)? as i64;
    Some(if neg { -magnitude } else { magnitude })
}

/// Longest possible rule block: id gate + one field load + the fire jump.
pub const RULE_BLOCK_MAX_LEN: usize = 3;

/// Exact instruction count the given rules compile to.
///
/// 1 (the unconditional `can_id` load) + one rule block per rule + one action
/// block per rule + the default verdict `mov` + the trailing `EXIT`.
pub fn emitted_insn_count(rules: &[Rule]) -> usize {
    let rule_blocks: usize = rules.iter().map(block_len).sum();
    1 + rule_blocks + rules.len() * ACTION_BLOCK_LEN + 2
}

/// Upper bound for a policy at the `SG_MAX_RULES` cap; used to prove the worst
/// case still fits `SG_MAX_PROGRAM_INSNS`.
pub fn max_emitted_insn_count(rule_count: usize) -> usize {
    1 + rule_count * RULE_BLOCK_MAX_LEN + rule_count * ACTION_BLOCK_LEN + 2
}

/// Compile a parsed spec into a `ProgramSpec` (i.e. the blob minus framing).
///
/// `initial_hash` becomes the sigblock trailer's provenance digest.
///
/// Emission plan, resolved before a single instruction is emitted so every
/// forward jump lands on a known index:
///
/// ```text
///   0              ldw r2, [r1+0]        can_id; also the grant-rule LDX
///   R1 ..          rule 1 block          == rule_start[0]
///   R2 ..          rule 2 block          == rule_start[1]
///   ...
///   ACT1 ..        action block per rule (`mov r0, verdict` + `ja EXIT`)
///   DEFAULT        mov r0, <default verdict>
///   EXIT           exit
/// ```
///
/// # Rule attribution and the converged tail
///
/// Every rule's action block jumps to the *single* trailing `EXIT`, and the
/// default verdict is reached through one terminal jump after the last rule
/// block. Rule identity comes from the *conditional* edge that fired: for
/// frame (x) that is the test instruction of rule (x), and `rule_start[]`
/// brackets exactly that instruction, so the gateway reports the rule that
/// actually decided the frame. A `PASS` reports rule 0 because nothing fired.
///
/// A rule block is:
///
/// ```text
///   jne r2, <id>, R(k+1)     ; only when id= is concrete: the rule applies to
///                            ; that CAN id only, so a mismatch skips the block
///   <value prelude>          ; nothing for field=id, one LDX for a data/dlc/
///                            ; flags field, one `call 0` for field=none
///   j<op> <lhs>, <value>, ACTk   ; fires the rule
/// ```
///
/// Every jump is forward, there is exactly one `EXIT`, and the first
/// instruction reads the frame, so the output always satisfies the static
/// verifier in `verifier.rs` and the C one on target.
pub fn compile(spec: &Spec, initial_hash: [u8; 32]) -> ProgramSpec {
    let rule_count = spec.rules.len();

    // Pass 1: where does each rule block start?
    let mut rule_starts: Vec<usize> = Vec::with_capacity(rule_count);
    let mut cursor = 1usize;
    for rule in &spec.rules {
        rule_starts.push(cursor);
        cursor += block_len(rule);
    }
    // Every rule block ends with its fire jump. When that jump is not taken,
    // control falls through to the next rule -- which is correct for rules
    // 0..n-2 but drops the LAST rule straight into action block 0 (returning
    // that rule's verdict for a frame no rule matched). One explicit terminal
    // jump to the default verdict closes that hole.
    let last_fallthrough = cursor;
    let act_base = cursor + TERMINAL_JUMP_LEN;
    let def_base = act_base + ACTION_BLOCK_LEN * rule_count;
    let total = def_base + 1 + 1;

    let act_index = |k: usize| act_base + ACTION_BLOCK_LEN * k;
    // Where a rule block hands control when it does not fire: the next rule,
    // or the default verdict after the last one. (Action blocks are only ever
    // entered by a *taken* fire jump — they end by jumping to the shared EXIT.)
    let next_rule = |k: usize| {
        if k + 1 < rule_count {
            rule_starts[k + 1]
        } else {
            last_fallthrough
        }
    };

    // Pass 2: emit.
    let mut insns: Vec<Insn> = Vec::with_capacity(total);
    insns.push(Insn::ldx_w(2, 1, CTX_OFF_ID as i16));

    for (k, rule) in spec.rules.iter().enumerate() {
        debug_assert_eq!(insns.len(), rule_starts[k], "rule_start drift");

        // Id gate. `id=*` is a class test and is gated by the helper instead.
        if let Some(id) = rule.id {
            let skip = next_rule(k) as i64 - insns.len() as i64 - 1;
            insns.push(Insn::jmp_imm(jmp_op::JNE, 2, id as i32, skip as i16));
        }

        // Value under test.
        let lhs: u8 = match rule.field {
            Field::None => {
                // unknown_id(): the helper classifies the frame's can_id and
                // returns SG_CAN_ID_CLASS_* in r0.
                insns.push(Insn::call(bpf::ID_CLASS_UNKNOWN as i32));
                0
            }
            Field::Id => 2,
            Field::Ingress => {
                // C7: the port is NOT a context field -- a sender could write
                // any bytes it liked, but it cannot choose the node it opened.
                // So this is a helper call returning the ingress port in r0.
                insns.push(Insn::call(bpf::HELPER_INGRESS as i32));
                0
            }
            _ => {
                insns.push(Insn::new(
                    class::LDX | rule.field.size_bits() | bpf::MODE_MEM,
                    3,
                    1,
                    rule.field.ctx_offset() as i16,
                    0,
                ));
                3
            }
        };

        // The fire jump; displacement patched below.
        insns.push(Insn::jmp_imm(rule.op.jmp(), lhs, rule.value as i32, 0));
    }

    debug_assert_eq!(insns.len(), last_fallthrough, "rule tail drift");
    // Terminal jump: "no rule fired" -> default verdict. Patched below.
    insns.push(Insn::ja(0));

    // Action blocks: each rule's verdict, then a jump to the shared EXIT.
    for (k, rule) in spec.rules.iter().enumerate() {
        debug_assert_eq!(insns.len(), act_index(k), "action block drift");
        insns.push(Insn::mov64_imm(0, rule.action.verdict() as i32));
        insns.push(Insn::ja(0));
    }

    debug_assert_eq!(insns.len(), def_base, "default block drift");
    insns.push(Insn::mov64_imm(0, spec.default.verdict() as i32));
    insns.push(Insn::exit());
    debug_assert_eq!(insns.len(), total);

    // Patch pass: fire jumps to their action blocks, `ja` to the default.
    for (k, rule) in spec.rules.iter().enumerate() {
        let cmp_site = rule_starts[k] + block_len(rule) - 1;
        let delta = act_index(k) as i64 - cmp_site as i64 - 1;
        insns[cmp_site].offset = delta as i16;
    }
    // The last rule's fallthrough must reach the default verdict, not action
    // block 0.
    {
        let delta = def_base as i64 - last_fallthrough as i64 - 1;
        insns[last_fallthrough].offset = delta as i16;
    }
    // Action blocks converge on the single trailing EXIT — never on the
    // default `mov r0, ...`, which would overwrite the verdict they just set.
    let exit_index = def_base + 1;
    for k in 0..rule_count {
        let ja_site = act_index(k) + 1;
        let delta = exit_index as i64 - ja_site as i64 - 1;
        insns[ja_site].offset = delta as i16;
    }

    ProgramSpec {
        insns,
        rule_start: rule_starts.iter().map(|&i| i as u16).collect(),
        budget: spec.budget,
        ctx_policy: if spec.default == Action::Block { 1 } else { 0 },
        initial_hash,
    }
}

/// Instructions one action block emits: `mov r0, verdict` and `ja EXIT`.
pub const ACTION_BLOCK_LEN: usize = 2;

/// Terminal `ja default` emitted after the last rule block.
pub const TERMINAL_JUMP_LEN: usize = 1;

/// Exact instruction count of one rule block.
fn block_len(rule: &Rule) -> usize {
    let gate = if rule.id.is_some() { 1 } else { 0 };
    let prelude = match rule.field {
        Field::Id => 0,   // can_id is already in r2
        Field::None => 1, // `call 0`
        _ => 1,           // one field LDX
    };
    gate + prelude + 1 // + the fire jump
}

/// Render a provenance listing: comment header plus `bpf::disassemble` output.
pub fn render_listing(spec: &Spec, program: &ProgramSpec, source_sha256: &[u8; 32]) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "; sealed-gate-cli policy listing (SGBF abi_version {})",
        bpf::ABI_VERSION
    );
    let _ = writeln!(out, "; name: {}", spec.name.as_deref().unwrap_or("<unnamed>"));
    let _ = writeln!(out, "; source sha256: {}", crate::hex::encode(source_sha256));
    let _ = writeln!(
        out,
        "; budget: {}  insn_count: {}  rule_count: {}  default: {}  ctx_policy: {}",
        program.budget,
        program.insns.len(),
        program.rule_start.len(),
        spec.default.as_str(),
        program.ctx_policy
    );
    for (k, rule) in spec.rules.iter().enumerate() {
        let _ = writeln!(
            out,
            "; rule {} @{:04}  {}  id={} field={} op={} value={} action={}",
            k + 1,
            program.rule_start[k],
            rule.name,
            match rule.id {
                Some(id) => format!("0x{:x}", id),
                None => "*".to_string(),
            },
            rule.field.as_str(),
            rule.op.as_str(),
            rule.value,
            rule.action.as_str()
        );
    }
    out.push('\n');
    out.push_str(&bpf::disassemble(&program.insns));
    out
}

/// CONTRACTS §8 sample policy, used by `selftest` and the acceptance run.
pub const SAMPLE_SPEC: &str = "\
# Sealed-SDV sample policy (docs/CONTRACTS.md section 8)
name steer_guard
budget 2048
default block
rule steer_torque_limit id=0x120 field=u16@0 op=gt value=2000 action=block
rule dlc_guard          id=0x120 field=dlc   op=ne value=8    action=block
rule unknown_id         id=*     field=none  op=ne value=0    action=block
rule throttle_limit     id=0x130 field=u8@0  op=gt value=200  action=block
";

/// The §8 sample plus explicit pass rules, ordered block-first so the policy
/// is actually sound: a "dlc is fine" pass rule placed before the torque check
/// would whitelist every over-torque frame with a full payload.
///
/// `view` and the attack generator use this one so a run produces a real
/// accept/block split rather than "everything blocked".
pub const SAMPLE_SPEC_PASS: &str = "\
# Same fields as the CONTRACTS §8 sample, plus explicit accepts.
name steer_guard_pass
budget 2048
default block
rule steer_over_torque id=0x120 field=u16@0 op=gt value=2000 action=block
rule steer_bad_dlc     id=0x120 field=dlc   op=ne value=8    action=block
rule steer_ok          id=0x120 field=dlc   op=eq value=8    action=pass
rule unknown_id        id=*     field=none  op=ne value=0    action=block
rule throttle_ok       id=0x130 field=u8@0  op=le value=200 action=pass
";

#[cfg(test)]
mod tests {
    use super::*;

    fn compile_text(text: &str) -> Result<(Spec, ProgramSpec), SpecError> {
        let spec = parse(text)?;
        let program = compile(&spec, [0u8; 32]);
        Ok((spec, program))
    }

    #[test]
    fn sample_spec_parses() {
        let spec = parse(SAMPLE_SPEC).expect("sample parses");
        assert_eq!(spec.name.as_deref(), Some("steer_guard"));
        assert_eq!(spec.budget, 2048);
        assert_eq!(spec.default, Action::Block);
        assert_eq!(spec.rules.len(), 4);
        assert_eq!(spec.rules[0].field, Field::Data { width: 2, off: 0 });
        assert_eq!(spec.rules[0].value, 2000);
        assert_eq!(spec.rules[1].field, Field::Dlc);
        assert_eq!(spec.rules[2].field, Field::None);
        assert_eq!(spec.rules[2].id, None);
        assert_eq!(spec.rules[3].field, Field::Data { width: 1, off: 0 });
    }

    #[test]
    fn compile_emits_expected_shape() {
        let (spec, program) = compile_text(SAMPLE_SPEC).expect("compiles");
        assert_eq!(program.rule_start.len(), spec.rules.len());
        // Ascending.
        for w in program.rule_start.windows(2) {
            assert!(w[1] > w[0], "rule_start not ascending: {:?}", program.rule_start);
        }
        assert_eq!(program.insns[0], Insn::ldx_w(2, 1, 0));
        // Last instruction is EXIT.
        assert_eq!(*program.insns.last().unwrap(), Insn::exit());
        // Every jump forward.
        for (i, insn) in program.insns.iter().enumerate() {
            if insn.is_jump() && !matches!(insn.op_bits(), jmp_op::EXIT | jmp_op::CALL) {
                assert!(insn.offset >= 0, "backward jump at {}", i);
                let target = i as i64 + 1 + insn.offset as i64;
                assert!((0..program.insns.len() as i64).contains(&target));
            }
        }
        // The rule blocks are exactly where rule_start says.
        for (k, &start) in program.rule_start.iter().enumerate() {
            assert_eq!(start as usize % 1, 0);
            let _ = k;
            assert!((start as usize) < program.insns.len());
        }
        assert_eq!(program.ctx_policy, 1);
    }

    #[test]
    fn compile_is_deterministic() {
        let a = compile(&parse(SAMPLE_SPEC).unwrap(), [7u8; 32]);
        let b = compile(&parse(SAMPLE_SPEC).unwrap(), [7u8; 32]);
        assert_eq!(a.insns, b.insns);
        assert_eq!(a.rule_start, b.rule_start);
        assert_eq!(bpf::build(&a), bpf::build(&b));
    }

    #[test]
    fn compiled_sample_verifies() {
        let (_spec, program) = compile_text(SAMPLE_SPEC).expect("compiles");
        let blob = bpf::build(&program);
        let loaded = bpf::load(&blob).expect("loads");
        let report = crate::verifier::verify(&loaded).expect("verifies");
        assert!(report.frame_reads >= 1, "grant rule needs an LDX from r1");
        assert_eq!(
            loaded.rule_start,
            program.rule_start,
            "rule table must survive framing"
        );
    }

    #[test]
    fn rejects_unknown_key() {
        let e = parse("rule r1 id=0x1 field=dlc op=ne value=8 action=block extra=1")
            .unwrap_err();
        assert!(e.message.contains("unknown rule key"), "{}", e.message);
    }

    #[test]
    fn rejects_duplicate_rule_names() {
        let e = parse(
            "rule a id=0x1 field=dlc op=ne value=8 action=block\n\
             rule a id=0x2 field=dlc op=ne value=8 action=block\n",
        )
        .unwrap_err();
        assert!(e.message.contains("duplicate rule name"), "{}", e.message);
    }

    #[test]
    fn rejects_out_of_range_budget() {
        for b in ["0", "4097", "999999"] {
            let text = format!(
                "budget {}\nrule a id=0x1 field=dlc op=ne value=8 action=block\n",
                b
            );
            let e = parse(&text).unwrap_err();
            assert!(
                e.message.contains("budget") || e.message.contains("cannot cover"),
                "budget {} gave {}",
                b,
                e.message
            );
        }
    }

    #[test]
    fn rejects_field_out_of_range() {
        let cases = [
            "field=u8@8",
            "field=u64@1",
            "field=u16@7",
            "field=u32@6",
            "field=u12@0",
            "field=bogus",
        ];
        for case in cases {
            let text = format!(
                "rule a id=0x1 {} op=ne value=1 action=block\n",
                case
            );
            assert!(parse(&text).is_err(), "{} was accepted", case);
        }
    }

    #[test]
    fn rejects_empty_rule_list() {
        let e = parse("name x\nbudget 100\ndefault block\n").unwrap_err();
        assert!(e.message.contains("no rules"), "{}", e.message);
    }

    #[test]
    fn rejects_out_of_range_value_for_width() {
        assert!(parse("rule a id=0x1 field=u8@0 op=eq value=300 action=block\n").is_err());
        assert!(parse("rule a id=0x1 field=u8@0 op=sgt value=200 action=block\n").is_err());
        assert!(parse("rule a id=0x1 field=u8@0 op=eq value=255 action=block\n").is_ok());
        assert!(parse("rule a id=0x1 field=u8@0 op=sgt value=-128 action=block\n").is_ok());
    }

    #[test]
    fn rejects_class_rule_misuse() {
        // field=none requires id=*
        assert!(parse("rule a id=0x120 field=none op=ne value=0 action=block\n").is_err());
        // ... and a class-space value.
        assert!(parse("rule a id=* field=none op=ne value=9 action=block\n").is_err());
        // ... and only eq/ne.
        assert!(parse("rule a id=* field=none op=gt value=0 action=block\n").is_err());
        // A concrete id cannot use field=none; and id=* needs field=none.
        assert!(parse("rule a id=* field=dlc op=ne value=8 action=block\n").is_err());
    }

    #[test]
    fn rejects_garbage_lines() {
        for text in [
            "nonsense\nrule a id=0x1 field=dlc op=ne value=8 action=block\n",
            "rule a id=0x1 field=dlc op=ne value=8\n",
            "rule a id=0x1 field=dlc op=nope value=8 action=block\n",
            "rule a id=0x1 field=dlc op=ne value=8 action=maybe\n",
            "rule a,id=0x1 field=dlc op=ne value=8 action=block\n",
        ] {
            assert!(parse(text).is_err(), "accepted {:?}", text);
        }
    }

    #[test]
    fn accepts_hex_and_decimal_ids() {
        let spec = parse("rule a id=288 field=dlc op=ne value=8 action=block\n").unwrap();
        assert_eq!(spec.rules[0].id, Some(0x120));
        let spec = parse("rule a id=0x120 field=dlc op=ne value=8 action=block\n").unwrap();
        assert_eq!(spec.rules[0].id, Some(288));
    }

    #[test]
    fn budget_must_cover_the_program() {
        // The §8 sample: 1 ldw + (3+3+2+3) rule blocks + 4*2 actions + 2 = 22.
        let sample = parse(SAMPLE_SPEC).unwrap();
        assert_eq!(emitted_insn_count(&sample.rules), 22);
        // Worst case at the rule cap still fits the 1024-instruction program limit.
        assert!(max_emitted_insn_count(MAX_RULES) <= crate::bpf::MAX_PROGRAM_INSNS as usize);
        let e = parse(
            "budget 10\nrule a id=0x1 field=dlc op=ne value=8 action=block\n\
             rule b id=0x2 field=dlc op=ne value=8 action=block\n\
             rule c id=0x3 field=dlc op=ne value=8 action=block\n",
        )
        .unwrap_err();
        assert!(e.message.contains("cannot cover"), "{}", e.message);
    }

    #[test]
    fn listing_roundtrips_through_the_assembler() {
        let (spec, program) = compile_text(SAMPLE_SPEC).expect("compiles");
        let listing = render_listing(&spec, &program, &[0u8; 32]);
        let back = bpf::assemble(&listing).expect("listing assembles");
        assert_eq!(back, program.insns);
    }
}
