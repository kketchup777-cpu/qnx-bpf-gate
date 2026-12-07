//! Self-contained cryptography for the Sealed-SDV host tool.
//!
//! SPDX-License-Identifier: Apache-2.0
//!
//! Four primitives, all written from scratch with `std` only, because
//! CONTRACTS §4 requires the Rust suite and the C suite to agree byte for byte
//! on the same golden vectors and a shared crate would hide a divergence
//! instead of catching it.

pub mod crc32;
pub mod ed25519;
pub mod sha256;
pub mod sha512;
