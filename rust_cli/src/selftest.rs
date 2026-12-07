//! `selftest`: run every internal assertion and report a single line.
//!
//! SPDX-License-Identifier: Apache-2.0
//!
//! The unit tests assert the same properties, but they need a test harness.
//! `selftest` exists so the shipped binary can prove itself on the target
//! machine (or in a clean container) with no dev-dependencies and no `--test`
//! flag, which is what the acceptance run and `eval.sh` use.
//!
//! Each check is a named closure returning `Result<(), String>`; the runner
//! counts passes, prints only failures, and ends with
//! `SELFTEST PASS <n>/<n>` or `SELFTEST FAIL <passed>/<total>`.

use crate::attack;
use crate::bpf::{self, Insn};
use crate::crypto::{crc32, ed25519, sha256, sha512};
use crate::hex;
use crate::sbom;
use crate::seal::{self, BLOB_DBC, BLOB_SBOM, BLOB_TOOLCHAIN};


use crate::spec;
use crate::view;
use std::io::Write;
use std::path::Path;

/// One named check.
type Check = (&'static str, fn() -> Result<(), String>);

/// Every check, in a fixed order so the count is stable.
pub fn checks() -> &'static [Check] {
    &[
        // --- RFC 8032 / FIPS 180-4 / zlib vectors (CONTRACTS §4) ---
        ("sha256 empty", check_sha256_empty),
        ("sha256 abc", check_sha256_abc),
        ("sha256 million-a", check_sha256_million_a),
        ("sha512 abc", check_sha512_abc),
        ("crc32 check", check_crc32),
        ("rfc8032 test1 sign", check_ed25519_test1),
        ("rfc8032 test1 verify", check_ed25519_verify1),
        ("rfc8032 test2 sign", check_ed25519_test2),
        ("rfc8032 test3 sign", check_ed25519_test3),
        ("ed25519 rejects tamper", check_ed25519_tamper),
        ("ed25519 rejects S>=L", check_ed25519_s_ge_l),
        ("ed25519 rejects small-order key", check_ed25519_small_order),
        // --- blob framing ---
        ("bpf opcode encodings", check_opcodes),
        ("bpf insn wire roundtrip", check_insn_wire),
        ("bpf blob framing + crc", check_blob_framing),
        ("assembler roundtrip", check_listing_roundtrip),
        // --- envelope ---
        ("seal roundtrip", check_seal_roundtrip),
        ("seal rejects tamper", check_seal_tamper),
        ("seal layout constants", check_seal_layout),
        // --- compiler + verifier ---
        ("spec parses section 8 sample", check_spec_parse),
        ("spec compiles deterministically", check_spec_deterministic),
        ("compiled blob verifies", check_compiled_verifies),
        ("verifier rejects bad programs", check_verifier_rejects),
        // --- runtime behaviour ---
        ("vm executes the sample policy", check_vm_sample),
        // --- generators / readers ---
        ("attack determinism", check_attack_determinism),
        ("attack profiles", check_attack_profiles),
        ("telemetry parser", check_telemetry_parser),
        ("telemetry report json", check_telemetry_json),
        ("sbom determinism", check_sbom_determinism),
        ("json object ordering", check_report_object),
    ]
}

/// Run every check and write the result line(s).
pub fn run(out: &mut dyn Write) -> crate::CliResult<()> {
    let checks = checks();
    let total = checks.len();
    let mut passed = 0usize;
    let mut failures: Vec<(String, String)> = Vec::new();

    for (name, check) in checks {
        match check() {
            Ok(()) => passed += 1,
            Err(message) => failures.push((name.to_string(), message)),
        }
    }

    let write_err = |e: std::io::Error| crate::CliError::io("write", Path::new("<stdout>"), e);

    for (name, message) in &failures {
        writeln!(out, "SELFTEST FAIL {}: {}", name, message).map_err(write_err)?;
    }

    if failures.is_empty() {
        writeln!(out, "SELFTEST PASS {}/{}", passed, total).map_err(write_err)?;
        Ok(())
    } else {
        writeln!(
            out,
            "SELFTEST FAIL {}/{} ({} check(s) failed)",
            passed,
            total,
            failures.len()
        )
        .map_err(write_err)?;
        Err(crate::CliError::fail(std::format!(
            "{} of {} self-test checks failed",
            failures.len(),
            total
        )))
    }
}

// ---------------------------------------------------------------------------
// crypto
// ---------------------------------------------------------------------------

const SHA256_EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const SHA256_ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
const SHA512_ABC: &str = "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f";

fn expect(label: &str, got: &str, want: &str) -> Result<(), String> {
    if got == want {
        Ok(())
    } else {
        Err(std::format!("{}: got {} want {}", label, got, want))
    }
}

fn check_sha256_empty() -> Result<(), String> {
    expect("sha256(\"\")", &hex::encode(&sha256::sha256(b"")), SHA256_EMPTY)
}

fn check_sha256_abc() -> Result<(), String> {
    expect("sha256(abc)", &hex::encode(&sha256::sha256(b"abc")), SHA256_ABC)
}

fn check_sha256_million_a() -> Result<(), String> {
    let mut st = sha256::Sha256::new();
    let chunk = [b'a'; 1000];
    for _ in 0..1000 {
        st.update(&chunk);
    }
    expect(
        "sha256(1e6 a)",
        &hex::encode(&st.finish()),
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
    )
}

fn check_sha512_abc() -> Result<(), String> {
    expect("sha512(abc)", &hex::encode(&sha512::sha512(b"abc")), SHA512_ABC)
}

fn check_crc32() -> Result<(), String> {
    let got = crc32::crc32(b"123456789");
    if got == 0xcbf4_3926 {
        Ok(())
    } else {
        Err(std::format!("crc32: got 0x{:08x} want 0xcbf43926", got))
    }
}

fn seed_of(text: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&hex::decode(text).unwrap_or_default());
    out
}

fn public_of(text: &str) -> [u8; 32] {
    seed_of(text)
}

fn sig_of(text: &str) -> [u8; 64] {
    let mut out = [0u8; 64];
    let bytes = hex::decode(text).unwrap_or_default();
    if bytes.len() == 64 {
        out.copy_from_slice(&bytes);
    }
    out
}

// RFC 8032 §7.1 TEST 1/2/3.
const T1_SEED: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
const T1_PUB: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
const T1_SIG: &str = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";

const T2_SEED: &str = "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb";
const T2_PUB: &str = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";
const T2_MSG: &str = "72";
const T2_SIG: &str = "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00";

const T3_SEED: &str = "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7";
const T3_PUB: &str = "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025";
const T3_MSG: &str = "af82";
const T3_SIG: &str = "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a";

fn check_ed25519_test1() -> Result<(), String> {
    let sd = seed_of(T1_SEED);
    expect("test1 pub", &hex::encode(&ed25519::public_key(&sd)), T1_PUB)?;
    expect("test1 sig", &hex::encode(&ed25519::sign(&sd, b"")), T1_SIG)
}

fn check_ed25519_verify1() -> Result<(), String> {
    let pk = public_of(T1_PUB);
    if ed25519::verify(&pk, b"", &sig_of(T1_SIG)) {
        Ok(())
    } else {
        Err("test1 verify returned false".to_string())
    }
}

fn check_ed25519_test2() -> Result<(), String> {
    let sd = seed_of(T2_SEED);
    expect("test2 pub", &hex::encode(&ed25519::public_key(&sd)), T2_PUB)?;
    let msg = hex::decode(T2_MSG).map_err(|e| e)?;
    expect("test2 sig", &hex::encode(&ed25519::sign(&sd, &msg)), T2_SIG)
}

fn check_ed25519_test3() -> Result<(), String> {
    let sd = seed_of(T3_SEED);
    expect("test3 pub", &hex::encode(&ed25519::public_key(&sd)), T3_PUB)?;
    let msg = hex::decode(T3_MSG).map_err(|e| e)?;
    expect("test3 sig", &hex::encode(&ed25519::sign(&sd, &msg)), T3_SIG)
}

fn check_ed25519_tamper() -> Result<(), String> {
    let pk = public_of(T2_PUB);
    let msg = hex::decode(T2_MSG).map_err(|e| e)?;
    let good = sig_of(T2_SIG);
    if !ed25519::verify(&pk, &msg, &good) {
        return Err("valid signature rejected".to_string());
    }
    for byte in [0usize, 31, 32, 63] {
        for bit in [0u8, 7] {
            let mut bad = good;
            bad[byte] ^= 1 << bit;
            if ed25519::verify(&pk, &msg, &bad) {
                return Err(std::format!("accepted flip at byte {} bit {}", byte, bit));
            }
        }
    }
    let mut body = msg.clone();
    body[0] ^= 1;
    if ed25519::verify(&pk, &body, &good) {
        return Err("accepted a tampered message".to_string());
    }
    Ok(())
}

fn check_ed25519_s_ge_l() -> Result<(), String> {
    let pk = public_of(T3_PUB);
    let msg = hex::decode(T3_MSG).map_err(|e| e)?;
    let mut bad = sig_of(T3_SIG);
    // S + L encodes the same scalar mod L; a non-canonical S must be rejected.
    // L little-endian.
    const L: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x10,
    ];
    let mut carry = 0u16;
    for i in 0..32 {
        let v = bad[32 + i] as u16 + L[i] as u16 + carry;
        bad[32 + i] = v as u8;
        carry = v >> 8;
    }
    match ed25519::verify_checked(&pk, &msg, &bad) {
        Err(ed25519::VerifyError::NonCanonicalScalar) => Ok(()),
        Err(e) => Err(std::format!("wrong rejection: {}", e.as_str())),
        Ok(()) => Err("accepted S >= L".to_string()),
    }
}

fn check_ed25519_small_order() -> Result<(), String> {
    for pk_hex in [
        "0100000000000000000000000000000000000000000000000000000000000000",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    ] {
        let pk = public_of(pk_hex);
        match ed25519::verify_checked(&pk, b"", &sig_of(T1_SIG)) {
            Err(ed25519::VerifyError::SmallOrderPublicKey) => {}
            Err(e) => return Err(std::format!("{}: wrong rejection {}", pk_hex, e.as_str())),
            Ok(()) => return Err(std::format!("{}: small-order key accepted", pk_hex)),
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// framing
// ---------------------------------------------------------------------------

fn check_opcodes() -> Result<(), String> {
    let expected: [(u8, &str); 6] = [
        (bpf::LDXW, "ldxw"),
        (bpf::MOV64_IMM, "mov64_imm"),
        (bpf::EXIT, "exit"),
        (bpf::CALL, "call"),
        (bpf::JA, "ja"),
        (bpf::STDW, "stdw"),
    ];
    for (op, name) in expected {
        if op == 0 {
            return Err(std::format!("{} encodes to 0", name));
        }
    }
    if bpf::LDXW != 0x61 {
        return Err(std::format!("LDXW = 0x{:02x}, want 0x61", bpf::LDXW));
    }
    if bpf::EXIT != 0x95 {
        return Err(std::format!("EXIT = 0x{:02x}, want 0x95", bpf::EXIT));
    }
    Ok(())
}

fn check_insn_wire() -> Result<(), String> {
    let insn = Insn::new(bpf::STDW, bpf::REG_FP, 0, -16, 0x1234_5678);
    let bytes = insn.encode();
    if Insn::decode(&bytes) != Some(insn) {
        return Err("insn does not survive encode/decode".to_string());
    }
    // dst/src nibble packing, per sg_bpf_insn_t.
    if bytes[1] != ((insn.src << 4) | insn.dst) {
        return Err("dst_src nibbles are packed wrong".to_string());
    }
    Ok(())
}

fn check_blob_framing() -> Result<(), String> {
    let program = simple_program();
    let blob = bpf::build(&program);
    let layout = bpf::Layout::for_blob(program.rule_start.len(), program.insns.len());
    if blob.len() != layout.total {
        return Err(std::format!(
            "blob is {} bytes, layout says {}",
            blob.len(),
            layout.total
        ));
    }
    if layout.insn_off % 8 != 0 {
        return Err("insn block is not 8-byte aligned".to_string());
    }
    // CRC covers everything before its own field.
    let stored = u32::from_le_bytes([
        blob[blob.len() - 4],
        blob[blob.len() - 3],
        blob[blob.len() - 2],
        blob[blob.len() - 1],
    ]);
    let computed = crc32::crc32(&blob[..blob.len() - 4]);
    if stored != computed {
        return Err(std::format!(
            "crc mismatch: stored 0x{:08x} computed 0x{:08x}",
            stored,
            computed
        ));
    }
    let loaded = bpf::load(&blob).map_err(|(s, d)| std::format!("{}: {}", s.name(), d))?;
    if loaded.insns != program.insns {
        return Err("instructions did not survive framing".to_string());
    }
    // A single flipped byte must fail the CRC.
    let mut bad = blob.clone();
    let last = bad.len() - 1;
    bad[last] ^= 0xff;
    if bpf::load(&bad).is_ok() {
        return Err("blob with a broken CRC loaded".to_string());
    }
    Ok(())
}

fn check_listing_roundtrip() -> Result<(), String> {
    let program = simple_program();
    let text = bpf::disassemble(&program.insns);
    let back = bpf::assemble(&text).map_err(|e| e)?;
    if back != program.insns {
        return Err("disassemble/assemble roundtrip changed the program".to_string());
    }
    Ok(())
}

/// A tiny hand-written program used by the framing checks.
fn simple_program() -> bpf::ProgramSpec {
    // ldw r2,[r1+0] ; jne r2,0x120,+1 ; mov r0,1 ; mov r0,0 ; exit
    bpf::ProgramSpec {
        insns: vec![
            Insn::ldx_w(2, 1, 0),
            Insn::jmp_imm(bpf::jmp_op::JNE, 2, 0x120, 1),
            Insn::mov64_imm(0, 1),
            Insn::mov64_imm(0, 0),
            Insn::exit(),
        ],
        rule_start: vec![1],
        budget: 64,
        ctx_policy: 1,
        initial_hash: [0x11u8; 32],
    }
}

// ---------------------------------------------------------------------------
// envelope
// ---------------------------------------------------------------------------

fn sample_blobs() -> [[u8; 32]; 3] {
    let mut out = [[0u8; 32]; 3];
    for (k, blob) in out.iter_mut().enumerate() {
        for (i, byte) in blob.iter_mut().enumerate() {
            *byte = (k * 32 + i) as u8 + 1;
        }
    }
    out
}

fn check_seal_roundtrip() -> Result<(), String> {
    let seed = [0x42u8; 32];
    let payload = bpf::build(&simple_program());
    let sealed = seal::seal(&payload, &seed, &sample_blobs()).map_err(|e| e)?;
    let pubkey = ed25519::public_key(&seed);
    let opened = seal::open(&pubkey, &sealed).map_err(|e| e.to_string())?;
    if opened.payload != payload {
        return Err("payload changed across the envelope".to_string());
    }
    if opened.policy_hash != sha256::sha256(&payload) {
        return Err("policy_hash is not SHA-256(payload)".to_string());
    }
    if sealed.len() != seal::layout::PAYLOAD_OFF + payload.len() {
        return Err(std::format!(
            "sealed size {} != {} + payload",
            sealed.len(),
            seal::layout::PAYLOAD_OFF
        ));
    }
    Ok(())
}

fn check_seal_tamper() -> Result<(), String> {
    let seed = [0x24u8; 32];
    let payload: Vec<u8> = (0..128u8).collect();
    let sealed = seal::seal(&payload, &seed, &sample_blobs()).map_err(|e| e)?;
    let pubkey = ed25519::public_key(&seed);
    // Flip a byte in every region: prefix, blobs, payload.
    for index in [0usize, 8, 12, 20, 30, 60, 90, 160, 250, 300, sealed.len() - 1] {
        if index >= sealed.len() {
            continue;
        }
        let mut bad = sealed.clone();
        bad[index] ^= 0x01;
        if seal::open(&pubkey, &bad).is_ok() {
            return Err(std::format!("accepted a flipped byte at offset {}", index));
        }
    }
    // A truncation and an append must both fail.
    if seal::open(&pubkey, &sealed[..sealed.len() - 1]).is_ok() {
        return Err("accepted a truncated file".to_string());
    }
    let mut longer = sealed.clone();
    longer.push(0);
    if seal::open(&pubkey, &longer).is_ok() {
        return Err("accepted a file with a trailing byte".to_string());
    }
    // ... and the wrong public key.
    let other = ed25519::public_key(&[0x25u8; 32]);
    if seal::open(&other, &sealed).is_ok() {
        return Err("accepted under the wrong pinned key".to_string());
    }
    Ok(())
}

fn check_seal_layout() -> Result<(), String> {
    use seal::layout::*;
    let expected: [(usize, usize, &str); 6] = [
        (PREFIX_LEN, 152, "SG_SEAL_HEADER_LEN"),
        (BLOB_BYTES, 36, "SG_SEAL_BLOB_BYTES"),
        (BLOBS_LEN, 108, "SG_SEAL_BLOBS_LEN"),
        (PAYLOAD_OFF, 260, "SG_SEAL_PAYLOAD_OFF"),
        (SIGN_DIGEST_BYTES, 185, "signing preimage"),
        (OFF_BLOBS, 152, "blob region offset"),
    ];
    for (got, want, name) in expected {
        if got != want {
            return Err(std::format!("{} = {}, want {}", name, got, want));
        }
    }
    // The preimage length is the field arithmetic, not the layout.
    let pre = seal::signing_preimage(&[0u8; 32], &[0u8; 32], 1, &sample_blobs());
    if pre.len() != SIGN_DIGEST_BYTES {
        return Err("preimage length disagrees with SIGN_DIGEST_BYTES".to_string());
    }
    // The three attestation indices must be distinct and inside the region.
    let indices = [BLOB_SBOM, BLOB_DBC, BLOB_TOOLCHAIN];
    if indices.iter().any(|&i| i >= BLOB_COUNT) {
        return Err("an attestation blob index is outside the blob region".to_string());
    }
    if indices[0] == indices[1] || indices[1] == indices[2] {
        return Err("attestation blob indices collide".to_string());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// compiler + verifier
// ---------------------------------------------------------------------------

fn check_spec_parse() -> Result<(), String> {
    let parsed = spec::parse(spec::SAMPLE_SPEC).map_err(|e| e.to_string())?;
    if parsed.rules.len() != 4 {
        return Err(std::format!("sample has {} rules, want 4", parsed.rules.len()));
    }
    if parsed.budget != 2048 {
        return Err(std::format!("sample budget is {}", parsed.budget));
    }
    if parsed.name.as_deref() != Some("steer_guard") {
        return Err("sample name not parsed".to_string());
    }
    Ok(())
}

fn check_spec_deterministic() -> Result<(), String> {
    let parsed = spec::parse(spec::SAMPLE_SPEC).map_err(|e| e.to_string())?;
    let digest = sha256::sha256(spec::SAMPLE_SPEC.as_bytes());
    let a = spec::compile(&parsed, digest);
    let b = spec::compile(&parsed, digest);
    if bpf::build(&a) != bpf::build(&b) {
        return Err("two compiles produced different bytes".to_string());
    }
    // rule_start must be ascending and inside the program.
    let mut prev: Option<u16> = None;
    for &start in &a.rule_start {
        if let Some(p) = prev {
            if start <= p {
                return Err("rule_start[] is not strictly ascending".to_string());
            }
        }
        if start as usize >= a.insns.len() {
            return Err("rule_start[] points past the program".to_string());
        }
        prev = Some(start);
    }
    // No backward jumps, and the last instruction is EXIT.
    for (i, insn) in a.insns.iter().enumerate() {
        if insn.is_jump() && !matches!(insn.op_bits(), bpf::jmp_op::EXIT | bpf::jmp_op::CALL) {
            if insn.offset < 0 {
                return Err(std::format!("backward jump at insn {}", i));
            }
        }
    }
    match a.insns.last() {
        Some(insn) if insn.opcode == bpf::EXIT => {}
        _ => return Err("program does not end with EXIT".to_string()),
    }
    Ok(())
}

fn check_compiled_verifies() -> Result<(), String> {
    let parsed = spec::parse(spec::SAMPLE_SPEC).map_err(|e| e.to_string())?;
    let digest = sha256::sha256(spec::SAMPLE_SPEC.as_bytes());
    let program = spec::compile(&parsed, digest);
    let blob = bpf::build(&program);
    let loaded = bpf::load(&blob).map_err(|(s, d)| std::format!("{}: {}", s.name(), d))?;
    let report = crate::verifier::verify(&loaded).map_err(|e| e.to_string())?;
    if report.frame_reads == 0 {
        return Err("grant rule would fail: no frame read".to_string());
    }
    if loaded.rule_start != program.rule_start {
        return Err("rule table did not survive framing".to_string());
    }
    Ok(())
}

fn check_verifier_rejects() -> Result<(), String> {
    use crate::verifier::{verify_insns, VerifyStatus};
    // A program that never reads the frame.
    let no_read = [Insn::mov64_imm(0, 0), Insn::exit()];
    match verify_insns(&no_read, 16) {
        Err(e) if e.status == VerifyStatus::Grant => {}
        other => return Err(std::format!("grant violation gave {:?}", other.map(|r| r.insn_count))),
    }
    // A backward jump.
    let backward = [Insn::ldx_w(2, 1, 0), Insn::ja(-2), Insn::exit()];
    match verify_insns(&backward, 16) {
        Err(e) if e.status == VerifyStatus::Backward => {}
        _ => return Err("backward jump was accepted".to_string()),
    }
    // A store into the frame context.
    let write_ctx = [
        Insn::ldx_w(2, 1, 0),
        Insn::new(bpf::STW, 1, 0, 0, 7),
        Insn::mov64_imm(0, 0),
        Insn::exit(),
    ];
    match verify_insns(&write_ctx, 16) {
        Err(e) if e.status == VerifyStatus::WriteCtx => {}
        _ => return Err("context write was accepted".to_string()),
    }
    // No trailing EXIT.
    match verify_insns(&[Insn::ldx_w(2, 1, 0), Insn::mov64_imm(0, 0)], 16) {
        Err(e) if e.status == VerifyStatus::NoExit => {}
        _ => return Err("missing EXIT was accepted".to_string()),
    }
    // An unregistered helper.
    match verify_insns(&[Insn::call(9), Insn::mov64_imm(0, 0), Insn::exit()], 16) {
        Err(e) if e.status == VerifyStatus::Helper => {}
        _ => return Err("unregistered helper was accepted".to_string()),
    }
    Ok(())
}

fn check_vm_sample() -> Result<(), String> {
    use crate::vm::CanFrame;
    let parsed = spec::parse(spec::SAMPLE_SPEC).map_err(|e| e.to_string())?;
    let digest = sha256::sha256(spec::SAMPLE_SPEC.as_bytes());
    let program = spec::compile(&parsed, digest);
    let blob = bpf::build(&program);
    let loaded = bpf::load(&blob).map_err(|(s, d)| std::format!("{}: {}", s.name(), d))?;

    let frame = |can_id: u32, dlc: u8, data: [u8; 8]| CanFrame {
        can_id,
        dlc,
        flags: 0,
        seq: 1,
        data,
    };

    // Healthy steering frame: the default verdict applies (block).
    let mut data = [0u8; 8];
    data[0] = 50;
    let res = loaded.exec(&frame(0x120, 8, data));
    if res.verdict != bpf::VERDICT_BLOCK || res.fault_code != 0 {
        return Err(std::format!("healthy frame gave {:?}", res));
    }
    // Over-torque: rule 1 fires, same verdict, no fault.
    let mut hot = [0u8; 8];
    hot[0] = 0xd1;
    hot[1] = 0x07;
    let res = loaded.exec(&frame(0x120, 8, hot));
    if res.verdict != bpf::VERDICT_BLOCK || res.fault_code != 0 {
        return Err(std::format!("over-torque frame gave {:?}", res));
    }
    // Determinism.
    for _ in 0..8 {
        if loaded.exec(&frame(0x120, 8, hot)) != res {
            return Err("execution is not deterministic".to_string());
        }
    }
    // The wasted-instruction count must be within budget.
    if res.insn_used == 0 || res.insn_used > loaded.header.budget {
        return Err(std::format!("insn_used {} outside 1..=budget", res.insn_used));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// generators / readers
// ---------------------------------------------------------------------------

fn check_attack_determinism() -> Result<(), String> {
    for profile in [
        attack::Profile::Mix,
        attack::Profile::Spoof,
        attack::Profile::Flood,
        attack::Profile::Malformed,
    ] {
        let a = attack::render(profile, 7, 50);
        let b = attack::render(profile, 7, 50);
        if a != b {
            return Err(std::format!("{} is not deterministic", profile.as_str()));
        }
        if a.lines().count() != 50 {
            return Err(std::format!("{} emitted the wrong line count", profile.as_str()));
        }
    }
    Ok(())
}

fn check_attack_profiles() -> Result<(), String> {
    // Every profile must produce at least one frame and a valid summary line.
    for profile in [
        attack::Profile::Mix,
        attack::Profile::Spoof,
        attack::Profile::Flood,
        attack::Profile::Malformed,
    ] {
        let frames = attack::generate(profile, 3, 25);
        if frames.len() != 25 {
            return Err(std::format!("{} emitted {} frames", profile.as_str(), frames.len()));
        }
        for frame in &frames {
            let line = frame.to_json();
            if !line.starts_with("{\"cid\":") || !line.ends_with('}') {
                return Err(std::format!("{} bad line {}", profile.as_str(), line));
            }
            if line.contains(char::is_uppercase) {
                // Hex must be lowercase; keys are lowercase too, so any uppercase
                // character is a format bug.
                return Err(std::format!("uppercase in line {}", line));
            }
        }
        let summary = attack::summary(profile, 3, &frames);
        if !summary.starts_with("GENERATED n=25 ") {
            return Err(std::format!("bad summary {:?}", summary));
        }
    }
    // The mix must leave a meaningful number of frames passable.
    let frames = attack::generate(attack::Profile::Mix, 11, 400);
    let benign = frames.iter().filter(|f| f.benign && !f.is_malformed()).count();
    if benign < 80 {
        return Err(std::format!("mix produced only {} benign frames", benign));
    }
    Ok(())
}

const TELEMETRY_SAMPLE: &str = "{\"v\":1,\"cid\":291,\"dlc\":8,\"verdict\":1,\"rule\":2,\"insn\":37,\"policy\":3735928559,\"gen\":4,\"accepted\":12,\"blocked\":3,\"dropped\":0,\"faults\":0,\"tamper\":0,\"latched\":0,\"runs\":4,\"panics\":0}";

fn check_telemetry_parser() -> Result<(), String> {
    let record = view::parse_line(TELEMETRY_SAMPLE, 1).map_err(|e| e.to_string())?;
    if record.cid != 291 || record.verdict != 1 || record.policy != 3_735_928_559 {
        return Err("telemetry fields parsed wrong".to_string());
    }
    // Malformed lines must be rejected.
    for bad in [
        "",
        "{}",
        "{\"v\":1}",
        TELEMETRY_SAMPLE.trim_end_matches('}'),
        &TELEMETRY_SAMPLE.replace("\"dlc\":8", "\"dlc\":8.5"),
        &TELEMETRY_SAMPLE.replace("\"dlc\":8,", ""),
    ] {
        if view::parse_line(bad, 1).is_ok() {
            return Err(std::format!("accepted malformed telemetry {:?}", bad));
        }
    }
    Ok(())
}

fn check_telemetry_json() -> Result<(), String> {
    let mut summary = view::Summary::new();
    for i in 0..3 {
        let mut record = view::parse_line(TELEMETRY_SAMPLE, 1).map_err(|e| e.to_string())?;
        record.rule = i;
        summary.push(&record);
    }
    let json = summary.to_json();
    for key in [
        "\"frames\":3",
        "\"accepted\":",
        "\"per_rule\":",
        "\"verdicts\":",
        "\"tamper\":",
        "\"runs\":",
    ] {
        if !json.contains(key) {
            return Err(std::format!("report missing {}: {}", key, json));
        }
    }
    if json != summary.to_json() {
        return Err("report is not deterministic".to_string());
    }
    Ok(())
}

fn check_sbom_determinism() -> Result<(), String> {
    // Build against a synthetic component list so this check does not depend on
    // the repository being present.
    let components = vec![
        sbom::Component {
            ctype: "application",
            name: sbom::PROJECT_NAME.to_string(),
            version: sbom::PROJECT_VERSION.to_string(),
            purl: Some("pkg:generic/x@1".to_string()),
            licenses: vec![sbom::PROJECT_LICENSE],
            description: None,
            hashes: vec![("rust_cli/src/main.rs".to_string(), "00".repeat(32))],
        },
        sbom::Component {
            ctype: "operating-system",
            name: "QNX Software Development Platform 8.0".to_string(),
            version: "8.0".to_string(),
            purl: None,
            licenses: vec!["Commercial"],
            description: None,
            hashes: Vec::new(),
        },
    ];
    let hash = sbom::hash_components(&components);
    if hash != sbom::hash_components(&components) {
        return Err("component hash is not deterministic".to_string());
    }
    let serial = sbom::serial_from_hash(&hash);
    if serial != sbom::serial_from_hash(&hash) || !serial.starts_with("urn:uuid:") {
        return Err(std::format!("serial number is not stable: {}", serial));
    }
    let document = sbom::render(&sbom::Sbom {
        components,
        files: vec![sbom::FileHash {
            path: "rust_cli/src/main.rs".to_string(),
            sha256: "00".repeat(32),
        }],
        serial_number: serial,
        component_hash: hash,
    });
    if !document.contains("\"specVersion\": \"1.5\"") {
        return Err("SBOM is not CycloneDX 1.5".to_string());
    }
    if document.matches(sbom::PINNED_TIMESTAMP).count() != 2 {
        return Err("SBOM timestamp is not pinned".to_string());
    }
    // The embedded manifest must read back.
    let parsed = sbom::manifest_of(&document);
    if parsed.len() != 1 || parsed[0].path != "rust_cli/src/main.rs" {
        return Err("SBOM manifest did not round-trip".to_string());
    }
    Ok(())
}

fn check_report_object() -> Result<(), String> {
    let mut object = crate::report::Object::new();
    object
        .bool("ok", true)
        .str("h", &"ab".repeat(32))
        .uint("n", 5);
    let text = object.finish();
    if !text.starts_with("{\"ok\":true,\"h\":\"") || !text.ends_with("\"n\":5}") {
        return Err(std::format!("unexpected object order: {}", text));
    }
    let counters = crate::report::counters(&[("b".to_string(), 2), ("a".to_string(), 1)]);
    if counters != "{\"a\":1,\"b\":2}" {
        return Err(std::format!("counters are not sorted: {}", counters));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_selftest_check_passes() {
        for (name, check) in checks() {
            if let Err(message) = check() {
                panic!("selftest check {:?} failed: {}", name, message);
            }
        }
    }

    #[test]
    fn selftest_reports_a_clean_pass_line() {
        let mut buf: Vec<u8> = Vec::new();
        run(&mut buf).expect("selftest passes");
        let text = String::from_utf8(buf).expect("utf8");
        let total = checks().len();
        assert_eq!(text.trim(), std::format!("SELFTEST PASS {}/{}", total, total));
    }

    #[test]
    fn check_names_are_unique() {
        let mut names: Vec<&str> = checks().iter().map(|(n, _)| *n).collect();
        let before = names.len();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), before, "duplicate selftest check name");
    }

    #[test]
    fn attestation_blob_indices_are_distinct() {
        assert_ne!(BLOB_SBOM, BLOB_DBC);
        assert_ne!(BLOB_DBC, BLOB_TOOLCHAIN);
    }
}
