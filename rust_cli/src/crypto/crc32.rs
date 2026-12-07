//! CRC-32 (zlib / IEEE 802.3, reflected, poly 0xEDB88320, init 0xFFFFFFFF,
//! final xor 0xFFFFFFFF).
//!
//! SPDX-License-Identifier: Apache-2.0
//!
//! CONTRACTS §2: the sigblock trailer's CRC covers `blob[0 .. len-4)`, i.e.
//! everything before the CRC field itself. `crc32_span` is the single entry
//! point both the encoder and the verifier use.

const POLY: u32 = 0xEDB8_8320;

/// Build the 256-entry reflected lookup table at compile time (no statics
/// requiring lazy init, no allocation, no `unsafe`).
const fn make_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ POLY;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

static TABLE: [u32; 256] = make_table();

/// CRC-32 over one contiguous span. `crc32("123456789") == 0xcbf43926`.
pub fn crc32(data: &[u8]) -> u32 {
    crc32_update(0xFFFF_FFFF, data) ^ 0xFFFF_FFFF
}

/// Incremental CRC-32 state update, exposed so a future streaming encoder can
/// reuse the same table. The caller owns the initial/final inversion.
pub fn crc32_update(state: u32, data: &[u8]) -> u32 {
    let mut crc = state;
    for &b in data {
        let idx = ((crc ^ b as u32) & 0xFF) as usize;
        crc = (crc >> 8) ^ TABLE[idx];
    }
    crc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_value() {
        // CONTRACTS §4.
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    }

    #[test]
    fn empty_and_known() {
        assert_eq!(crc32(b""), 0x0000_0000);
        // Well-known zlib vector.
        assert_eq!(crc32(b"The quick brown fox jumps over the lazy dog"), 0x414f_a339);
    }

    #[test]
    fn incremental_matches_oneshot() {
        let data = b"sealed-sdv sigblock trailer";
        let split = 7;
        let mut st = crc32_update(0xFFFF_FFFF, &data[..split]);
        st = crc32_update(st, &data[split..]);
        assert_eq!(st ^ 0xFFFF_FFFF, crc32(data));
    }
}
