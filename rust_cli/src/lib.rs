//! Sealed-SDV `/ qnx-bpf-gate` host tool library.
//!
//! SPDX-License-Identifier: Apache-2.0
//!
//! Everything here is `std`-only and dependency-free on purpose: the host tool
//! and the on-target C gateway must independently agree on the on-disk
//! formats in `docs/CONTRACTS.md`, so a shared crypto crate would defeat the
//! cross-check.
//!
//! Module map:
//! * `crypto`     SHA-256 / SHA-512 / CRC-32 / Ed25519, from scratch
//! * `seal`       SGSEALv1 envelope read/write + signing digest (CONTRACTS §3)
//! * `bpf`        eBPF instruction encoder + assembler + disassembler (§2/§5)
//! * `verifier`   mirror of the C static verifier (§5)
//! * `vm`         deterministic interpreter mirroring `sg_vm_exec()` (§5)
//! * `spec`       policy spec compiler → blob (§8 → §2)
//! * `sbom`       CycloneDX 1.5 SBOM + manifest
//! * `attack`     deterministic synthetic CAN attack JSONL (§7)
//! * `view`       telemetry JSONL parser + table/JSON report (§6)
//! * `html`       `view --html`: the self-contained Torque Envelope Gate (§8)
//! * `json`       minimal strict JSON reader (fixtures, manifests)
//! * `report`     stable JSON emission helpers shared by the subcommands
//! * `cli`        argv parsing + subcommand dispatch (§9)
//! * `selftest`   every internal assertion, one entry point

#![forbid(unsafe_code)]

pub mod attack;
pub mod bpf;
pub mod cli;
pub mod crypto;
pub mod hex;
pub mod html;
pub mod json;
pub mod report;
pub mod sbom;
pub mod seal;
pub mod selftest;
pub mod spec;
pub mod verifier;
pub mod view;
pub mod vm;

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

/// Exit-code contract from CONTRACTS §9.
pub mod exit {
    pub const OK: i32 = 0;
    /// Verification or self-test failure.
    pub const FAIL: i32 = 1;
    /// Usage error: bad grammar, unknown flag, unreadable required argument.
    pub const USAGE: i32 = 2;
}

/// One CLI-visible error with its intended exit code.
#[derive(Debug)]
pub struct CliError {
    pub code: i32,
    pub message: String,
}

impl CliError {
    pub fn usage(message: impl Into<String>) -> Self {
        CliError {
            code: exit::USAGE,
            message: message.into(),
        }
    }

    pub fn fail(message: impl Into<String>) -> Self {
        CliError {
            code: exit::FAIL,
            message: message.into(),
        }
    }

    pub fn io(what: &str, path: &Path, err: std::io::Error) -> Self {
        CliError {
            code: exit::FAIL,
            message: format!("{}: {}: {}", what, path.display(), err),
        }
    }
}

impl std::fmt::Display for CliError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for CliError {}

pub type CliResult<T> = Result<T, CliError>;

/// Read a whole file, mapping IO failure onto the exit-code contract.
pub fn read_file(path: &Path) -> CliResult<Vec<u8>> {
    std::fs::read(path).map_err(|e| CliError::io("read", path, e))
}

/// Read a file as strict UTF-8 text.
pub fn read_text(path: &Path) -> CliResult<String> {
    let bytes = read_file(path)?;
    String::from_utf8(bytes).map_err(|e| CliError {
        code: exit::FAIL,
        message: format!("{}: not valid UTF-8: {}", path.display(), e),
    })
}

/// Write a file, creating parent directories when the caller asked for a nested
/// output path (e.g. `--raw build/p.policy`).
pub fn write_file(path: &Path, bytes: &[u8]) -> CliResult<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            std::fs::create_dir_all(parent)
                .map_err(|e| CliError::io("create directory", parent, e))?;
        }
    }
    std::fs::write(path, bytes).map_err(|e| CliError::io("write", path, e))
}

/// Read a 32-byte key file holding lowercase hex text (CONTRACTS §9).
pub fn read_key_hex(path: &Path, what: &str) -> CliResult<[u8; 32]> {
    let text = read_text(path)?;
    let trimmed = text.trim();
    let bytes = hex::decode_exact(trimmed, 32)
        .map_err(|e| CliError::usage(format!("{} {}: {}", what, path.display(), e)))?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Write a 32-byte key as lowercase hex plus a trailing newline.
pub fn write_key_hex(path: &Path, key: &[u8; 32]) -> CliResult<()> {
    let mut text = hex::encode(key);
    text.push('\n');
    write_file(path, text.as_bytes())
}

/// Hex helper used by every human-readable report line.
pub fn hex32(bytes: &[u8; 32]) -> String {
    hex::encode(bytes)
}

/// Format the 4-byte telemetry policy hash the way `sgate` prints it.
pub fn policy_hash32_text(hash: &[u8; 32]) -> String {
    let mut word = [0u8; 4];
    word.copy_from_slice(&hash[..4]);
    let v = u32::from_le_bytes(word);
    format!("0x{:08x}", v)
}

/// Join path components without allocating a PathBuf per element.
pub fn join_all(base: &Path, parts: &[&str]) -> PathBuf {
    let mut p = base.to_path_buf();
    for part in parts {
        p.push(part);
    }
    p
}

/// Append one `key: value` line to a report buffer.
pub fn line(out: &mut String, key: &str, value: &str) {
    let _ = writeln!(out, "{}: {}", key, value);
}
