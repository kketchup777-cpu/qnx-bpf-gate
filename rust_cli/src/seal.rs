//! SGSEALv1 signature envelope: build, read, and verify.
//!
//! SPDX-License-Identifier: Apache-2.0
//!
//! Layout (CONTRACTS §3 and `c_gateway/include/sg_sign.h`, all integers little
//! endian):
//!
//! ```text
//! off 0     magic "SGSEALv1" (8)   version u16=1   header_len u16=152
//! off 12    flags u32=0            blobs_len u32=108  payload_len u32
//! off 24    signer_pub u8[32]
//! off 56    policy_hash u8[32]     = SHA-256(payload)
//! off 88    sig u8[64]             = Ed25519(signing_digest)
//! off 152   blobs[3], 36 bytes each { u32 len=32 ; u8 hash[32] }
//!                        SBOM, DBC, toolchain
//! off 260   payload[payload_len]   the sg_abi.h bytecode image
//! ```
//!
//! `header_len` (152) covers the fixed prefix `magic..sig`; it does **not**
//! include the blob region. `sizeof(sg_seal_hdr_t)` is 260 and equals
//! `SG_SEAL_PAYLOAD_OFF`, which is where the payload starts.
//!
//! The signing digest is built from *field values*, not from the byte layout,
//! so the layout correction above leaves it untouched:
//!
//! ```text
//! digest = SHA-256( "sealed-sdv/policy/v1" || 0x00 ||
//!                   signer_pub[32] || policy_hash[32] ||
//!                   u32le(payload_len) ||
//!                   blobs[0].hash || blobs[1].hash || blobs[2].hash )
//! ```
//!
//! That preimage is 21 + 32 + 32 + 4 + 96 = **185 bytes**: both frozen
//! artefacts write the domain term as `|| 0x00 ||`, and the domain string is 20
//! characters, so the NUL is a real 21st byte. CONTRACTS §3 prints "184" for
//! the same formula, which is the count you get by omitting that term.
//! [`layout::SIGN_DIGEST_BYTES`] is the implemented length (185) and
//! [`layout::DOCUMENTED_PREIMAGE_BYTES`] is the printed one (184), so the one
//! byte difference is a visible constant rather than an accident. If the C side
//! turns out to hash the bare 20-byte domain, only
//! [`layout::SIGN_DIGEST_DOMAIN`] changes.
//!

use crate::crypto::{ed25519, sha256};
use crate::hex;

/// Every layout number from CONTRACTS §3 and `sg_sign.h`, in one place.
pub mod layout {
    /// Domain separator hashed into the signing preimage. `sg_sign.h` writes
    /// the term as `SG_SIGN_DOMAIN "|| 0x00 ||"`, i.e. the 20-character string
    /// plus a NUL byte.
    pub const SIGN_DIGEST_DOMAIN: &[u8] = b"sealed-sdv/policy/v1\0";

    /// Bytes the preimage contributes before the three blob hashes:
    /// domain+NUL (21) + signer (32) + policy hash (32) + payload_len (4) = 89.
    pub const SIGN_DIGEST_PREFIX_BYTES: usize = 21 + 32 + 32 + 4;
    /// Total preimage length = 21 + 32 + 32 + 4 + 3*32 = 185.
    pub const SIGN_DIGEST_BYTES: usize = SIGN_DIGEST_PREFIX_BYTES + 3 * 32;
    /// The byte count CONTRACTS §3 prints for this preimage. It is 184 because
    /// the prose counts the domain as 20 characters and drops the `0x00` term;
    /// the *formula* (which the C and Rust sides both implement) has that term,
    /// so the real preimage is one byte longer. Kept as a named constant so the
    /// difference is visible instead of silently "fixed" in one place.
    pub const DOCUMENTED_PREIMAGE_BYTES: usize = 184;

    pub const MAGIC: &[u8; 8] = b"SGSEALv1";
    pub const VERSION: u16 = 1;
    /// `SG_SEAL_HEADER_LEN`: the fixed `magic..sig` prefix, excluding blobs.
    pub const PREFIX_LEN: usize = 152;
    /// `SG_SEAL_BLOB_COUNT`.
    pub const BLOB_COUNT: usize = 3;
    /// `SG_SEAL_BLOB_BYTES`: one `{ u32 len ; u8 hash[32] }` record.
    pub const BLOB_BYTES: usize = 4 + 32;
    /// `SG_SEAL_BLOBS_LEN` = 3 * 36 = 108.
    pub const BLOBS_LEN: usize = BLOB_COUNT * BLOB_BYTES;
    /// `SG_SEAL_PAYLOAD_OFF` = 152 + 108 = 260 = sizeof(sg_seal_hdr_t).
    pub const PAYLOAD_OFF: usize = PREFIX_LEN + BLOBS_LEN;
    /// Every blob record must declare `len == BLOB_HASH_BYTES`.
    pub const BLOB_HASH_BYTES: u32 = 32;
    pub const MAX_POLICY_BYTES: usize = 96 * 1024;
    pub const MAX_SEALED_BYTES: usize = PAYLOAD_OFF + MAX_POLICY_BYTES;

    // Field offsets, spelled out so the reader can diff them against §3.
    pub const OFF_MAGIC: usize = 0;
    pub const OFF_VERSION: usize = 8;
    pub const OFF_HEADER_LEN: usize = 10;
    pub const OFF_FLAGS: usize = 12;
    pub const OFF_BLOBS_LEN: usize = 16;
    pub const OFF_PAYLOAD_LEN: usize = 20;
    pub const OFF_SIGNER_PUB: usize = 24;
    pub const OFF_POLICY_HASH: usize = 56;
    pub const OFF_SIG: usize = 88;
    pub const OFF_BLOBS: usize = PREFIX_LEN;
}

use layout::*;

/// Attestation blob indices (`SG_BLOB_*`).
pub const BLOB_SBOM: usize = 0;
pub const BLOB_DBC: usize = 1;
pub const BLOB_TOOLCHAIN: usize = 2;

/// `enum sg_seal_status`, with the same numeric values so a log line and a
/// Rust error carry the same code.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SealStatus {
    Ok,
    Short,
    Magic,
    Version,
    Layout,
    PayloadLen,
    Body,
    PolicyHash,
    Signer,
    Signature,
    Attest,
}

impl SealStatus {
    pub fn code(self) -> u32 {
        match self {
            SealStatus::Ok => 0,
            SealStatus::Short => 1,
            SealStatus::Magic => 2,
            SealStatus::Version => 3,
            SealStatus::Layout => 4,
            SealStatus::PayloadLen => 5,
            SealStatus::Body => 6,
            SealStatus::PolicyHash => 7,
            SealStatus::Signer => 8,
            SealStatus::Signature => 9,
            SealStatus::Attest => 10,
        }
    }

    /// `sg_seal_status_name`.
    pub fn name(self) -> &'static str {
        match self {
            SealStatus::Ok => "SG_SEAL_OK",
            SealStatus::Short => "SG_SEAL_ERR_SHORT",
            SealStatus::Magic => "SG_SEAL_ERR_MAGIC",
            SealStatus::Version => "SG_SEAL_ERR_VERSION",
            SealStatus::Layout => "SG_SEAL_ERR_LAYOUT",
            SealStatus::PayloadLen => "SG_SEAL_ERR_PAYLOAD_LEN",
            SealStatus::Body => "SG_SEAL_ERR_BODY",
            SealStatus::PolicyHash => "SG_SEAL_ERR_POLICY_HASH",
            SealStatus::Signer => "SG_SEAL_ERR_SIGNER",
            SealStatus::Signature => "SG_SEAL_ERR_SIGNATURE",
            SealStatus::Attest => "SG_SEAL_ERR_ATTEST",
        }
    }
}

/// A rejection, named by the layer that raised it.
#[derive(Clone, Debug)]
pub struct SealError {
    pub status: SealStatus,
    pub detail: String,
}

impl SealError {
    fn new(status: SealStatus, detail: impl Into<String>) -> SealError {
        SealError {
            status,
            detail: detail.into(),
        }
    }
}

impl std::fmt::Display for SealError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.status.name(), self.detail)
    }
}

/// A parsed SGSEALv1 header. `blob_hashes` keeps them in `SG_BLOB_*` order.
#[derive(Clone, Debug)]
pub struct SealHeader {
    pub version: u16,
    pub header_len: u16,
    pub flags: u32,
    pub blobs_len: u32,
    pub payload_len: u32,
    pub signer_pub: [u8; 32],
    pub policy_hash: [u8; 32],
    pub sig: [u8; 64],
    pub blob_hashes: [[u8; 32]; BLOB_COUNT],
}

impl SealHeader {
    /// Encode the fixed 248-byte prefix: `magic..sig` plus the three bare
    /// attestation hashes. The payload follows immediately after.
    pub fn encode(&self) -> [u8; PAYLOAD_OFF] {
        let mut out = [0u8; PAYLOAD_OFF];
        out[OFF_MAGIC..OFF_MAGIC + 8].copy_from_slice(MAGIC);
        out[OFF_VERSION..OFF_VERSION + 2].copy_from_slice(&self.version.to_le_bytes());
        out[OFF_HEADER_LEN..OFF_HEADER_LEN + 2].copy_from_slice(&self.header_len.to_le_bytes());
        out[OFF_FLAGS..OFF_FLAGS + 4].copy_from_slice(&self.flags.to_le_bytes());
        out[OFF_BLOBS_LEN..OFF_BLOBS_LEN + 4].copy_from_slice(&self.blobs_len.to_le_bytes());
        out[OFF_PAYLOAD_LEN..OFF_PAYLOAD_LEN + 4].copy_from_slice(&self.payload_len.to_le_bytes());
        out[OFF_SIGNER_PUB..OFF_SIGNER_PUB + 32].copy_from_slice(&self.signer_pub);
        out[OFF_POLICY_HASH..OFF_POLICY_HASH + 32].copy_from_slice(&self.policy_hash);
        out[OFF_SIG..OFF_SIG + 64].copy_from_slice(&self.sig);
        for (k, blob) in self.blob_hashes.iter().enumerate() {
            let at = OFF_BLOBS + k * BLOB_BYTES;
            out[at..at + 4].copy_from_slice(&BLOB_HASH_BYTES.to_le_bytes());
            out[at + 4..at + BLOB_BYTES].copy_from_slice(blob);
        }
        out
    }
}

/// The exact 32-byte digest Ed25519 signs (see the module docs for the
/// preimage arithmetic). Byte-for-byte mirror of `sg_policy_signing_digest()`.
pub fn signing_digest(
    signer_pub: &[u8; 32],
    policy_hash: &[u8; 32],
    payload_len: u32,
    blob_hashes: &[[u8; 32]; BLOB_COUNT],
) -> [u8; 32] {
    let mut st = sha256::Sha256::new();
    st.update(SIGN_DIGEST_DOMAIN);
    st.update(signer_pub);
    st.update(policy_hash);
    st.update(&payload_len.to_le_bytes());
    for blob in blob_hashes {
        st.update(blob);
    }
    st.finish()
}

/// The exact preimage bytes, for tests and for `--asm`-style auditing.
pub fn signing_preimage(
    signer_pub: &[u8; 32],
    policy_hash: &[u8; 32],
    payload_len: u32,
    blob_hashes: &[[u8; 32]; BLOB_COUNT],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(SIGN_DIGEST_BYTES);
    out.extend_from_slice(SIGN_DIGEST_DOMAIN);
    out.extend_from_slice(signer_pub);
    out.extend_from_slice(policy_hash);
    out.extend_from_slice(&payload_len.to_le_bytes());
    for blob in blob_hashes {
        out.extend_from_slice(blob);
    }
    out
}

/// Seal a policy image: hash, sign, frame. `seed` is the 32-byte Ed25519 seed.
pub fn seal(
    payload: &[u8],
    seed: &[u8; 32],
    blob_hashes: &[[u8; 32]; BLOB_COUNT],
) -> Result<Vec<u8>, String> {
    if payload.is_empty() {
        return Err("refusing to seal an empty policy image".to_string());
    }
    if payload.len() > MAX_POLICY_BYTES {
        return Err(format!(
            "policy image is {} bytes, limit is {}",
            payload.len(),
            MAX_POLICY_BYTES
        ));
    }
    let payload_len = payload.len() as u32;
    let policy_hash = sha256::sha256(payload);
    let signer_pub = ed25519::public_key(seed);
    let digest = signing_digest(&signer_pub, &policy_hash, payload_len, blob_hashes);
    let sig = ed25519::sign(seed, &digest);

    let hdr = SealHeader {
        version: VERSION,
        header_len: PREFIX_LEN as u16,
        flags: 0,
        blobs_len: BLOBS_LEN as u32,
        payload_len,
        signer_pub,
        policy_hash,
        sig,
        blob_hashes: *blob_hashes,
    };

    let mut out = Vec::with_capacity(PAYLOAD_OFF + payload.len());
    out.extend_from_slice(&hdr.encode());
    out.extend_from_slice(payload);
    Ok(out)
}

/// A successfully opened sealed policy. The payload is copied out, so the
/// caller does not have to keep the file buffer alive.
#[derive(Clone, Debug)]
pub struct Opened {
    pub header: SealHeader,
    pub policy_hash: [u8; 32],
    pub payload: Vec<u8>,
}

/// Verify a sealed policy file end to end, in the rejection order of
/// CONTRACTS §3: length → magic → version → layout → payload_len → body →
/// policy_hash → signer → signature → attestation.
pub fn open(pinned_pub: &[u8; 32], bytes: &[u8]) -> Result<Opened, SealError> {
    // 1. length: at least a full header.
    if bytes.len() < PAYLOAD_OFF {
        return Err(SealError::new(
            SealStatus::Short,
            format!(
                "file is {} bytes, needs at least {} for the header and blob region",
                bytes.len(),
                PAYLOAD_OFF
            ),
        ));
    }
    // 2. magic.
    if &bytes[OFF_MAGIC..OFF_MAGIC + 8] != MAGIC {
        return Err(SealError::new(
            SealStatus::Magic,
            format!(
                "magic {:?} != {:?}",
                String::from_utf8_lossy(&bytes[OFF_MAGIC..OFF_MAGIC + 8]),
                String::from_utf8_lossy(MAGIC)
            ),
        ));
    }
    let version = u16::from_le_bytes([bytes[OFF_VERSION], bytes[OFF_VERSION + 1]]);
    let header_len = u16::from_le_bytes([bytes[OFF_HEADER_LEN], bytes[OFF_HEADER_LEN + 1]]);
    let flags = u32::from_le_bytes([
        bytes[OFF_FLAGS],
        bytes[OFF_FLAGS + 1],
        bytes[OFF_FLAGS + 2],
        bytes[OFF_FLAGS + 3],
    ]);
    let blobs_len = u32::from_le_bytes([
        bytes[OFF_BLOBS_LEN],
        bytes[OFF_BLOBS_LEN + 1],
        bytes[OFF_BLOBS_LEN + 2],
        bytes[OFF_BLOBS_LEN + 3],
    ]);
    let payload_len = u32::from_le_bytes([
        bytes[OFF_PAYLOAD_LEN],
        bytes[OFF_PAYLOAD_LEN + 1],
        bytes[OFF_PAYLOAD_LEN + 2],
        bytes[OFF_PAYLOAD_LEN + 3],
    ]);

    // 3. version.
    if version != VERSION {
        return Err(SealError::new(
            SealStatus::Version,
            format!("version {} != {}", version, VERSION),
        ));
    }
    // 4. layout.
    if header_len as usize != PREFIX_LEN {
        return Err(SealError::new(
            SealStatus::Layout,
            format!("header_len {} != {}", header_len, PREFIX_LEN),
        ));
    }
    if flags != 0 {
        return Err(SealError::new(
            SealStatus::Layout,
            format!("flags 0x{:08x} != 0", flags),
        ));
    }
    if blobs_len as usize != BLOBS_LEN {
        return Err(SealError::new(
            SealStatus::Layout,
            format!("blobs_len {} != {}", blobs_len, BLOBS_LEN),
        ));
    }
    // 5. payload_len.
    if payload_len == 0 {
        return Err(SealError::new(
            SealStatus::PayloadLen,
            "payload_len is 0".to_string(),
        ));
    }
    if payload_len as usize > MAX_POLICY_BYTES {
        return Err(SealError::new(
            SealStatus::PayloadLen,
            format!("payload_len {} > {}", payload_len, MAX_POLICY_BYTES),
        ));
    }
    // 6. body: the file must be exactly header + blobs + payload.
    let want_len = PAYLOAD_OFF + payload_len as usize;
    if bytes.len() != want_len {
        return Err(SealError::new(
            SealStatus::Body,
            format!(
                "file is {} bytes, header + payload is exactly {}",
                bytes.len(),
                want_len
            ),
        ));
    }

    let mut signer_pub = [0u8; 32];
    signer_pub.copy_from_slice(&bytes[OFF_SIGNER_PUB..OFF_SIGNER_PUB + 32]);
    let mut policy_hash = [0u8; 32];
    policy_hash.copy_from_slice(&bytes[OFF_POLICY_HASH..OFF_POLICY_HASH + 32]);
    let mut sig = [0u8; 64];
    sig.copy_from_slice(&bytes[OFF_SIG..OFF_SIG + 64]);
    // The blob region is read before the payload so the attestation length
    // check can run in its documented slot (last) rather than here.
    let mut blob_hashes = [[0u8; 32]; BLOB_COUNT];
    let mut blob_lens = [0u32; BLOB_COUNT];
    for k in 0..BLOB_COUNT {
        let at = OFF_BLOBS + k * BLOB_BYTES;
        blob_lens[k] = u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]);
        blob_hashes[k].copy_from_slice(&bytes[at + 4..at + BLOB_BYTES]);
    }

    // 7. policy_hash.
    let payload = &bytes[PAYLOAD_OFF..want_len];
    let computed = sha256::sha256(payload);
    if computed != policy_hash {
        return Err(SealError::new(
            SealStatus::PolicyHash,
            format!(
                "stored {} but payload hashes to {}",
                hex::encode(&policy_hash),
                hex::encode(&computed)
            ),
        ));
    }
    // 8. signer must be the pinned key.
    if signer_pub != *pinned_pub {
        return Err(SealError::new(
            SealStatus::Signer,
            format!(
                "signed by {}, pinned key is {}",
                hex::encode(&signer_pub),
                hex::encode(pinned_pub)
            ),
        ));
    }
    // 9. signature.
    let digest = signing_digest(&signer_pub, &policy_hash, payload_len, &blob_hashes);
    if let Err(e) = ed25519::verify_checked(&signer_pub, &digest, &sig) {
        return Err(SealError::new(
            SealStatus::Signature,
            format!("Ed25519: {}", e.as_str()),
        ));
    }
    // 10. attestation blob lengths: `SG_SEAL_ERR_ATTEST` means "an attestation
    //     blob len != 32", so that is exactly what is checked. An all-zero hash
    //     is a valid 32-byte length and is therefore *not* rejected here.
    for (k, &declared) in blob_lens.iter().enumerate() {
        if declared != BLOB_HASH_BYTES {
            return Err(SealError::new(
                SealStatus::Attest,
                format!(
                    "attestation blob {} ({}) declares len {}, expected {}",
                    k,
                    blob_name(k),
                    declared,
                    BLOB_HASH_BYTES
                ),
            ));
        }
    }

    Ok(Opened {
        header: SealHeader {
            version,
            header_len,
            flags,
            blobs_len,
            payload_len,
            signer_pub,
            policy_hash,
            sig,
            blob_hashes,
        },
        policy_hash,
        payload: payload.to_vec(),
    })
}

/// Human name of an attestation blob index.
pub fn blob_name(index: usize) -> &'static str {
    match index {
        BLOB_SBOM => "SBOM",
        BLOB_DBC => "DBC",
        BLOB_TOOLCHAIN => "toolchain",
        _ => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn blobs(tag: u8) -> [[u8; 32]; BLOB_COUNT] {
        let mut out = [[0u8; 32]; BLOB_COUNT];
        for (k, blob) in out.iter_mut().enumerate() {
            for (i, byte) in blob.iter_mut().enumerate() {
                *byte = tag.wrapping_add((k * 32 + i) as u8).wrapping_add(1);
            }
        }
        out
    }

    #[test]
    fn preimage_length_is_pinned() {
        // 21 (domain + NUL) + 32 + 32 + 4 + 3*32 = 185.
        assert_eq!(SIGN_DIGEST_DOMAIN.len(), 21);
        assert_eq!(SIGN_DIGEST_PREFIX_BYTES, 89);
        assert_eq!(SIGN_DIGEST_BYTES, 185);
        // The printed byte count differs from the implemented one by exactly
        // the NUL terminator CONTRACTS §3's prose drops.
        assert_eq!(DOCUMENTED_PREIMAGE_BYTES + 1, SIGN_DIGEST_BYTES);
        let pre = signing_preimage(&[0u8; 32], &[0u8; 32], 7, &blobs(0));
        assert_eq!(pre.len(), SIGN_DIGEST_BYTES);
        // The domain term is exactly the C string plus its NUL terminator.
        assert_eq!(&pre[..20], b"sealed-sdv/policy/v1");
        assert_eq!(pre[20], 0x00);
        // Then signer_pub, policy_hash and the little-endian payload length.
        assert_eq!(&pre[21..53], &[0u8; 32][..]);
        assert_eq!(&pre[53..85], &[0u8; 32][..]);
        assert_eq!(&pre[85..89], &7u32.to_le_bytes()[..]);
        // ... and the three blob hashes fill the rest.
        assert_eq!(&pre[89..], &blobs(0).concat()[..]);
    }

    #[test]
    fn header_field_offsets_match_contract() {
        // CONTRACTS §3 / sg_sign.h, frozen.
        assert_eq!(OFF_VERSION, 8);
        assert_eq!(OFF_HEADER_LEN, 10);
        assert_eq!(OFF_FLAGS, 12);
        assert_eq!(OFF_BLOBS_LEN, 16);
        assert_eq!(OFF_PAYLOAD_LEN, 20);
        assert_eq!(OFF_SIGNER_PUB, 24);
        assert_eq!(OFF_POLICY_HASH, 56);
        assert_eq!(OFF_SIG, 88);
        assert_eq!(OFF_BLOBS, 152);
        // The derived numbers, all cross-checked against each other.
        assert_eq!(PREFIX_LEN, 152); // SG_SEAL_HEADER_LEN, prefix only
        assert_eq!(BLOB_BYTES, 36); // { u32 len ; u8 hash[32] }
        assert_eq!(BLOBS_LEN, 108); // SG_SEAL_BLOBS_LEN
        assert_eq!(PAYLOAD_OFF, 260); // SG_SEAL_PAYLOAD_OFF == sizeof(hdr)
        assert_eq!(PREFIX_LEN + BLOBS_LEN, PAYLOAD_OFF);
        assert_eq!(BLOB_COUNT * BLOB_BYTES, BLOBS_LEN);
        // The signing preimage is built from field values, so it is
        // independent of the payload offset above.
        assert_eq!(SIGN_DIGEST_DOMAIN.len(), 21);
        assert_eq!(SIGN_DIGEST_BYTES, 185);
        assert_eq!(DOCUMENTED_PREIMAGE_BYTES, 184);
    }

    #[test]
    fn sealed_size_is_payload_off_plus_payload() {
        let seed = [4u8; 32];
        let payload = vec![0xabu8; 100];
        let sealed = seal(&payload, &seed, &blobs(1)).expect("seals");
        assert_eq!(sealed.len(), 260 + 100);
    }

    #[test]
    fn every_blob_record_declares_len_32() {
        let seed = [8u8; 32];
        let sealed = seal(b"payload", &seed, &blobs(2)).expect("seals");
        for k in 0..BLOB_COUNT {
            let at = OFF_BLOBS + k * BLOB_BYTES;
            let declared = u32::from_le_bytes([
                sealed[at],
                sealed[at + 1],
                sealed[at + 2],
                sealed[at + 3],
            ]);
            assert_eq!(declared, 32, "blob {} len word", k);
        }
    }

    #[test]
    fn seal_open_roundtrip() {
        let seed = [3u8; 32];
        let payload = b"SGBF-fake-policy-image".to_vec();
        let sealed = seal(&payload, &seed, &blobs(1)).expect("seals");
        assert_eq!(sealed.len(), PAYLOAD_OFF + payload.len());
        let pubkey = ed25519::public_key(&seed);
        let opened = open(&pubkey, &sealed).expect("verifies");
        assert_eq!(opened.payload, payload);
        assert_eq!(opened.policy_hash, sha256::sha256(&payload));
        assert!(open(&seed, &sealed).is_err(), "the seed is not a public key");
    }

    #[test]
    fn every_single_byte_flip_is_rejected() {
        let seed = [5u8; 32];
        let payload: Vec<u8> = (0..64u8).collect();
        let sealed = seal(&payload, &seed, &blobs(2)).expect("seals");
        let pubkey = ed25519::public_key(&seed);
        for i in 0..sealed.len() {
            for bit in [0u8, 7u8] {
                let mut bad = sealed.clone();
                bad[i] ^= 1 << bit;
                if bad == sealed {
                    continue;
                }
                assert!(
                    open(&pubkey, &bad).is_err(),
                    "byte {} bit {} flip accepted",
                    i,
                    bit
                );
            }
        }
    }

    #[test]
    fn rejection_order_is_respected() {
        let seed = [9u8; 32];
        let payload = b"payload".to_vec();
        let sealed = seal(&payload, &seed, &blobs(3)).expect("seals");
        let pubkey = ed25519::public_key(&seed);

        // Short file.
        let e = open(&pubkey, &sealed[..100]).unwrap_err();
        assert_eq!(e.status, SealStatus::Short);
        // Bad magic.
        let mut bad = sealed.clone();
        bad[0] = b'X';
        assert_eq!(open(&pubkey, &bad).unwrap_err().status, SealStatus::Magic);
        // Bad version.
        let mut bad = sealed.clone();
        bad[8] = 2;
        assert_eq!(open(&pubkey, &bad).unwrap_err().status, SealStatus::Version);
        // Bad flags.
        let mut bad = sealed.clone();
        bad[12] = 1;
        assert_eq!(open(&pubkey, &bad).unwrap_err().status, SealStatus::Layout);
        // Zero payload_len.
        let mut bad = sealed.clone();
        bad[20..24].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(
            open(&pubkey, &bad).unwrap_err().status,
            SealStatus::PayloadLen
        );
        // Trailing byte.
        let mut bad = sealed.clone();
        bad.push(0);
        assert_eq!(open(&pubkey, &bad).unwrap_err().status, SealStatus::Body);
        // Payload tamper -> policy hash before signature.
        let mut bad = sealed.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0x01;
        assert_eq!(
            open(&pubkey, &bad).unwrap_err().status,
            SealStatus::PolicyHash
        );
        // Wrong pinned key -> signer rejection.
        let other = ed25519::public_key(&[11u8; 32]);
        assert_eq!(open(&other, &sealed).unwrap_err().status, SealStatus::Signer);
        // Signature tamper -> signature rejection (policy hash still matches).
        let mut bad = sealed.clone();
        bad[OFF_SIG] ^= 0x01;
        assert_eq!(
            open(&pubkey, &bad).unwrap_err().status,
            SealStatus::Signature
        );
    }

    #[test]
    fn rejects_wrong_blobs_len_and_blob_lengths() {
        let seed = [1u8; 32];
        let payload = b"payload".to_vec();
        let sealed = seal(&payload, &seed, &blobs(4)).expect("seals");
        let pubkey = ed25519::public_key(&seed);

        // The old, superseded 96-byte reading must now be a layout error.
        let mut bad = sealed.clone();
        bad[OFF_BLOBS_LEN..OFF_BLOBS_LEN + 4].copy_from_slice(&96u32.to_le_bytes());
        let e = open(&pubkey, &bad).unwrap_err();
        assert_eq!(e.status, SealStatus::Layout);
        assert!(e.detail.contains("blobs_len 96 != 108"), "{}", e.detail);

        // A blob record that does not declare len == 32 is SG_SEAL_ERR_ATTEST.
        let mut bad = sealed.clone();
        let at = OFF_BLOBS + BLOB_DBC * BLOB_BYTES;
        bad[at..at + 4].copy_from_slice(&31u32.to_le_bytes());
        let e = open(&pubkey, &bad).unwrap_err();
        assert_eq!(e.status, SealStatus::Attest);
        assert!(e.detail.contains("declares len 31"), "{}", e.detail);
    }

    #[test]
    fn determinism() {
        let seed = [42u8; 32];
        let payload = b"deterministic".to_vec();
        let a = seal(&payload, &seed, &blobs(6)).unwrap();
        let b = seal(&payload, &seed, &blobs(6)).unwrap();
        assert_eq!(a, b);
    }
}
