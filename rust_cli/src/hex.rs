//! Lowercase hex formatting and strict hex parsing.
//!
//! SPDX-License-Identifier: Apache-2.0
//!
//! CONTRACTS §7 requires lowercase hex on the wire and CONTRACTS §9 requires
//! key/blob hash files to be hex text, so both directions live here and both
//! are strict: the parser accepts upper and lower case but never whitespace or
//! a partial byte.

/// Format a byte slice as lowercase hex (no separators).
pub fn encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decode hex text into bytes. Rejects odd lengths and non-hex characters.
pub fn decode(text: &str) -> Result<Vec<u8>, String> {
    let bytes = text.as_bytes();
    if bytes.len() % 2 != 0 {
        return Err(format!("hex: odd length {}", bytes.len()));
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i < bytes.len() {
        let hi = nibble(bytes[i]).ok_or_else(|| format!("hex: bad digit at {}", i))?;
        let lo = nibble(bytes[i + 1]).ok_or_else(|| format!("hex: bad digit at {}", i + 1))?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

/// Decode hex text that must be exactly `n` bytes long.
pub fn decode_exact(text: &str, n: usize) -> Result<Vec<u8>, String> {
    let v = decode(text)?;
    if v.len() != n {
        return Err(format!("hex: expected {} bytes, got {}", n, v.len()));
    }
    Ok(v)
}

fn nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let b = [0x00u8, 0x0f, 0xa5, 0xff];
        assert_eq!(encode(&b), "000fa5ff");
        assert_eq!(decode("000fa5ff").unwrap(), b);
        assert_eq!(decode("000FA5FF").unwrap(), b);
    }

    #[test]
    fn rejects_garbage() {
        assert!(decode("0").is_err());
        assert!(decode("zz").is_err());
        assert!(decode(" 0f").is_err());
        assert!(decode_exact("00", 2).is_err());
    }
}
