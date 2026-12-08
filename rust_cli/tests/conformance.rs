//! Cross-implementation conformance against `fixtures/golden_crypto.json`.
//!
//! SPDX-License-Identifier: Apache-2.0
//!
//! `fixtures/gen_golden.py` generates the expected bytes independently of the
//! C and Rust implementations. Both suites compare their outputs to that table.
//!
//! If the fixture is absent (a trimmed checkout), each test prints a note and
//! returns; every value is pinned independently in the unit suites too, so the
//! build never depends on the fixture being present.

use sealed_gate_cli::bpf::{self, Insn};
use sealed_gate_cli::crypto::{crc32, ed25519, sha256, sha512};
use sealed_gate_cli::hex;
use sealed_gate_cli::json::{self, Value};
use sealed_gate_cli::seal;
use std::path::PathBuf;

/// Load the fixture, or `None` when it is not present.
fn fixture() -> Option<Value> {
    let here = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    for candidate in [
        here.join("../fixtures/golden_crypto.json"),
        here.join("fixtures/golden_crypto.json"),
    ] {
        if candidate.is_file() {
            let text = std::fs::read_to_string(&candidate).ok()?;
            match json::parse(&text) {
                Ok(value) => return Some(value),
                Err(e) => panic!("{} did not parse: {}", candidate.display(), e),
            }
        }
    }
    None
}

/// The entries of one fixture section.
fn section<'a>(fixture: &'a Value, name: &str) -> &'a [Value] {
    fixture
        .get(name)
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("fixture has no {:?} array", name))
}

fn bytes(value: &Value, key: &str) -> Vec<u8> {
    let text = value.str_field(key).unwrap_or_else(|e| panic!("{}: {}", key, e));
    hex::decode(text).unwrap_or_else(|e| panic!("{}: {}", key, e))
}

/// The message of a fixture entry.
///
/// Two encodings exist in the frozen table: `msg_hex` for an ordinary message,
/// and `msg_repeat` + `msg_len` for the 1,000,000-byte streaming vector, which
/// would otherwise be a two-megabyte hex string. Both are accepted so the table
/// can grow without the Rust side needing a special case per vector.
fn message(value: &Value) -> Vec<u8> {
    if let Some(text) = value.opt_str("msg_hex") {
        return hex::decode(text).unwrap_or_else(|e| panic!("msg_hex: {}", e));
    }
    if let (Some(pattern), Some(len)) = (
        value.opt_str("msg_repeat"),
        value.get("msg_len").and_then(Value::as_i64),
    ) {
        let unit = hex::decode(pattern).unwrap_or_else(|e| panic!("msg_repeat: {}", e));
        assert!(!unit.is_empty(), "msg_repeat must be non-empty");
        let total = usize::try_from(len).expect("msg_len must be non-negative");
        let mut out = Vec::with_capacity(total);
        while out.len() < total {
            let take = (total - out.len()).min(unit.len());
            out.extend_from_slice(&unit[..take]);
        }
        return out;
    }
    panic!("entry has neither msg_hex nor msg_repeat/msg_len");
}

fn array32(value: &Value, key: &str) -> [u8; 32] {
    let raw = bytes(value, key);
    assert_eq!(raw.len(), 32, "{} is {} bytes", key, raw.len());
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    out
}

/// Note-and-skip helper so the absence of the fixture is reported, not silent.
macro_rules! fixture_or_skip {
    () => {
        match fixture() {
            Some(f) => f,
            None => {
                eprintln!("note: fixtures/golden_crypto.json absent, skipping");
                return;
            }
        }
    };
}

#[test]
fn sha256_matches_the_c_implementation() {
    let fixture = fixture_or_skip!();
    for entry in section(&fixture, "sha256") {
        let name = entry.str_field("name").unwrap_or("?");
        let msg = message(entry);
        let want = entry.str_field("digest").expect("digest");
        assert_eq!(
            hex::encode(&sha256::sha256(&msg)),
            want,
            "sha256 vector {:?}",
            name
        );
    }
}

#[test]
fn sha512_matches_the_c_implementation() {
    let fixture = fixture_or_skip!();
    for entry in section(&fixture, "sha512") {
        let name = entry.str_field("name").unwrap_or("?");
        let msg = message(entry);
        let want = entry.str_field("digest").expect("digest");
        assert_eq!(
            hex::encode(&sha512::sha512(&msg)),
            want,
            "sha512 vector {:?}",
            name
        );
    }
}

#[test]
fn crc32_matches_the_c_implementation() {
    let fixture = fixture_or_skip!();
    for entry in section(&fixture, "crc32") {
        let name = entry.str_field("name").unwrap_or("?");
        let msg = message(entry);
        let want = entry.str_field("crc").expect("crc");
        assert_eq!(
            format!("{:08x}", crc32::crc32(&msg)),
            want,
            "crc32 vector {:?}",
            name
        );
    }
}

#[test]
fn ed25519_verification_matches_the_c_implementation() {
    let fixture = fixture_or_skip!();
    let entries = section(&fixture, "ed25519");
    assert!(entries.len() >= 3, "fixture needs the RFC 8032 vectors");

    let mut valid = 0usize;
    let mut invalid = 0usize;
    for entry in entries {
        let name = entry.str_field("name").unwrap_or("?");
        let pubkey = array32(entry, "pub");
        let msg = message(entry);
        let sig_bytes = bytes(entry, "sig");
        assert_eq!(sig_bytes.len(), 64, "vector {:?} signature length", name);
        let mut sig = [0u8; 64];
        sig.copy_from_slice(&sig_bytes);
        let expect_valid = entry
            .get("valid")
            .and_then(Value::as_bool)
            .unwrap_or(true);

        let result = ed25519::verify_checked(&pubkey, &msg, &sig);
        assert_eq!(
            result.is_ok(),
            expect_valid,
            "ed25519 vector {:?}: Rust said {:?}, the C fixture says valid={}",
            name,
            result.err().map(|e| e.as_str()),
            expect_valid
        );
        if expect_valid {
            valid += 1;
        } else {
            invalid += 1;
        }
    }
    assert!(valid >= 3, "expected the three RFC 8032 vectors");
    assert!(invalid >= 3, "expected tampered variants");
}

#[test]
fn signing_digest_matches_the_c_implementation() {
    let fixture = fixture_or_skip!();
    for entry in section(&fixture, "signing_digest") {
        let name = entry.str_field("name").unwrap_or("?");
        let signer = array32(entry, "signer_pub");
        let policy_hash = array32(entry, "policy_hash");
        let payload_len: u32 = entry
            .get("payload_len")
            .and_then(Value::as_i64)
            .unwrap_or_else(|| panic!("{:?}: payload_len", name))
            as u32;
        let blob_values = entry
            .get("blobs")
            .and_then(Value::as_array)
            .unwrap_or_else(|| panic!("{:?}: blobs", name));
        assert_eq!(blob_values.len(), 3, "vector {:?} blob count", name);
        let mut blobs = [[0u8; 32]; 3];
        for (k, blob) in blob_values.iter().enumerate() {
            let text = blob.as_str().unwrap_or_else(|| panic!("blob {}", k));
            let raw = hex::decode(text).expect("blob hex");
            assert_eq!(raw.len(), 32, "vector {:?} blob {}", name, k);
            blobs[k].copy_from_slice(&raw);
        }
        let want = entry.str_field("digest").expect("digest");

        // The preimage length is part of the contract; assert it so a layout
        // change cannot silently change what gets signed.
        let preimage = seal::signing_preimage(&signer, &policy_hash, payload_len, &blobs);
        assert_eq!(
            preimage.len(),
            seal::layout::SIGN_DIGEST_BYTES,
            "vector {:?} preimage length",
            name
        );

        let got = seal::signing_digest(&signer, &policy_hash, payload_len, &blobs);
        assert_eq!(hex::encode(&got), want, "signing digest vector {:?}", name);
    }
}

#[test]
fn policy_hash32_matches_the_c_implementation() {
    let fixture = fixture_or_skip!();
    for entry in section(&fixture, "policy_hash32") {
        let name = entry.str_field("name").unwrap_or("?");
        let insn_bytes = bytes(entry, "insn_hex");
        assert_eq!(insn_bytes.len() % 8, 0, "vector {:?} insn length", name);
        let mut insns = Vec::with_capacity(insn_bytes.len() / 8);
        for chunk in insn_bytes.chunks(8) {
            insns.push(
                Insn::decode(chunk)
                    .unwrap_or_else(|| panic!("vector {:?} has a short instruction", name)),
            );
        }

        let want_hash32 = entry.str_field("hash32").expect("hash32");
        assert_eq!(
            format!("{:08x}", bpf::policy_hash32(&insns)),
            want_hash32,
            "policy_hash32 vector {:?}",
            name
        );

        // The full SHA-256 over the instruction block is pinned too.
        if let Some(want_sha) = entry.opt_str("sha256") {
            assert_eq!(
                hex::encode(&sha256::sha256(&bpf::insn_block(&insns))),
                want_sha,
                "instruction-block sha256 vector {:?}",
                name
            );
        }
    }
}

#[test]
fn the_fixture_is_actually_populated() {
    let fixture = fixture_or_skip!();
    for name in [
        "sha256",
        "sha512",
        "crc32",
        "ed25519",
        "signing_digest",
        "policy_hash32",
    ] {
        assert!(
            !section(&fixture, name).is_empty(),
            "section {:?} is empty",
            name
        );
    }
    assert_eq!(
        fixture.get("schema").and_then(Value::as_i64),
        Some(1),
        "unexpected fixture schema"
    );
}
