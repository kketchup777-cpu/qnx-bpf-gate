//! Ed25519 (RFC 8032) — deterministic signing and verification, from scratch.
//!
//! SPDX-License-Identifier: Apache-2.0
//!
//! * Field: GF(2^255 - 19) in 5 × 51-bit limbs with u128 intermediates.
//! * Group: twisted Edwards curve `-x^2 + y^2 = 1 + d x^2 y^2`, extended
//!   coordinates (X : Y : Z : T).
//! * Scalars: arithmetic modulo `L = 2^252 + 27742317777372353535851937790883648493`.
//! * Hash: SHA-512 (see `crypto::sha512`).
//!
//! CONTRACTS §4 pins RFC 8032 §7.1 TEST 1/2/3 signing byte-for-byte, so the
//! test module below asserts the published signatures exactly. Verification
//! rejects `S >= L`, non-canonical point encodings (y >= p, or x == 0 with the
//! sign bit set) and small-order public keys — RFC 8032 §5.1.7 plus the
//! stricter stance CONTRACTS §4 asks for, so a malleated signature that a
//! lazy implementation would accept is rejected here.

use super::sha512::{self, Sha512};

// ---------------------------------------------------------------------------
// Field arithmetic: 5 × 51-bit limbs
// ---------------------------------------------------------------------------

const MASK51: u64 = (1u64 << 51) - 1;
/// 2p limbs, added in `fe_sub` to keep every limb positive.
const SUB0: u64 = 0x000F_FFFF_FFFF_FFDA; // 2*(2^51 - 19)
const SUB14: u64 = 0x000F_FFFF_FFFF_FFFE; // 2*(2^51 -  1)

/// An element of GF(2^255-19). Limbs are kept below 2^52 by `carry_reduce`,
/// so `a + b` and `a + 2p - b` never overflow a u64.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub struct Fe([u64; 5]);

impl core::fmt::Debug for Fe {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&crate::hex::encode(&self.to_bytes()))
    }
}

impl Fe {
    pub const ZERO: Fe = Fe([0, 0, 0, 0, 0]);
    pub const ONE: Fe = Fe([1, 0, 0, 0, 0]);

    pub fn from_u64(v: u64) -> Fe {
        Fe([v, 0, 0, 0, 0])
    }

    /// Decode 32 little-endian bytes, ignoring the top bit (RFC 8032 §5.1.3).
    pub fn from_bytes(b: &[u8; 32]) -> Fe {
        fn load8(b: &[u8; 32], i: usize) -> u64 {
            let mut w = [0u8; 8];
            w.copy_from_slice(&b[i..i + 8]);
            u64::from_le_bytes(w)
        }
        Fe([
            load8(b, 0) & MASK51,
            (load8(b, 6) >> 3) & MASK51,
            (load8(b, 12) >> 6) & MASK51,
            (load8(b, 19) >> 1) & MASK51,
            (load8(b, 24) >> 12) & MASK51,
        ])
    }

    /// Canonical 32-byte little-endian encoding (fully reduced mod p).
    pub fn to_bytes(&self) -> [u8; 32] {
        let mut t = self.0;
        // Carry chain, then fold bit 255 back in: standard ref10 sequence.
        let mut c = t[0] >> 51;
        t[0] &= MASK51;
        t[1] += c;
        c = t[1] >> 51;
        t[1] &= MASK51;
        t[2] += c;
        c = t[2] >> 51;
        t[2] &= MASK51;
        t[3] += c;
        c = t[3] >> 51;
        t[3] &= MASK51;
        t[4] += c;
        c = t[4] >> 51;
        t[4] &= MASK51;
        t[0] += c * 19;
        c = t[0] >> 51;
        t[0] &= MASK51;
        t[1] += c;

        // Now t < 2^255 + 19. Compute q = 1 iff t >= p, add 19*q, mask to 255 bits.
        let mut q = (t[0] + 19) >> 51;
        q = (t[1] + q) >> 51;
        q = (t[2] + q) >> 51;
        q = (t[3] + q) >> 51;
        q = (t[4] + q) >> 51;

        t[0] += 19 * q;
        c = t[0] >> 51;
        t[0] &= MASK51;
        t[1] += c;
        c = t[1] >> 51;
        t[1] &= MASK51;
        t[2] += c;
        c = t[2] >> 51;
        t[2] &= MASK51;
        t[3] += c;
        c = t[3] >> 51;
        t[3] &= MASK51;
        t[4] += c;
        t[4] &= MASK51;

        let mut out = [0u8; 32];
        out[0] = t[0] as u8;
        out[1] = (t[0] >> 8) as u8;
        out[2] = (t[0] >> 16) as u8;
        out[3] = (t[0] >> 24) as u8;
        out[4] = (t[0] >> 32) as u8;
        out[5] = (t[0] >> 40) as u8;
        out[6] = ((t[0] >> 48) | (t[1] << 3)) as u8;
        out[7] = (t[1] >> 5) as u8;
        out[8] = (t[1] >> 13) as u8;
        out[9] = (t[1] >> 21) as u8;
        out[10] = (t[1] >> 29) as u8;
        out[11] = (t[1] >> 37) as u8;
        out[12] = ((t[1] >> 45) | (t[2] << 6)) as u8;
        out[13] = (t[2] >> 2) as u8;
        out[14] = (t[2] >> 10) as u8;
        out[15] = (t[2] >> 18) as u8;
        out[16] = (t[2] >> 26) as u8;
        out[17] = (t[2] >> 34) as u8;
        out[18] = (t[2] >> 42) as u8;
        out[19] = ((t[2] >> 50) | (t[3] << 1)) as u8;
        out[20] = (t[3] >> 7) as u8;
        out[21] = (t[3] >> 15) as u8;
        out[22] = (t[3] >> 23) as u8;
        out[23] = (t[3] >> 31) as u8;
        out[24] = (t[3] >> 39) as u8;
        out[25] = ((t[3] >> 47) | (t[4] << 4)) as u8;
        out[26] = (t[4] >> 4) as u8;
        out[27] = (t[4] >> 12) as u8;
        out[28] = (t[4] >> 20) as u8;
        out[29] = (t[4] >> 28) as u8;
        out[30] = (t[4] >> 36) as u8;
        out[31] = (t[4] >> 44) as u8;
        out
    }

    /// True when this element is the canonical encoding of a value < p, i.e.
    /// the byte form round-trips. Used to reject non-canonical point encodings.
    pub fn is_canonical_bytes(b: &[u8; 32]) -> bool {
        Fe::from_bytes(b).to_bytes() == *b
    }

    pub fn add(&self, other: &Fe) -> Fe {
        let mut t = [0u64; 5];
        for i in 0..5 {
            t[i] = self.0[i] + other.0[i];
        }
        Fe(carry_reduce(t))
    }

    pub fn sub(&self, other: &Fe) -> Fe {
        let t = [
            self.0[0] + SUB0 - other.0[0],
            self.0[1] + SUB14 - other.0[1],
            self.0[2] + SUB14 - other.0[2],
            self.0[3] + SUB14 - other.0[3],
            self.0[4] + SUB14 - other.0[4],
        ];
        Fe(carry_reduce(t))
    }

    pub fn neg(&self) -> Fe {
        Fe::ZERO.sub(self)
    }

    pub fn mul(&self, other: &Fe) -> Fe {
        let a0 = self.0[0] as u128;
        let a1 = self.0[1] as u128;
        let a2 = self.0[2] as u128;
        let a3 = self.0[3] as u128;
        let a4 = self.0[4] as u128;
        let b0 = other.0[0] as u128;
        let b1 = other.0[1] as u128;
        let b2 = other.0[2] as u128;
        let b3 = other.0[3] as u128;
        let b4 = other.0[4] as u128;

        let mut h0 = a0 * b0 + 19 * (a1 * b4 + a2 * b3 + a3 * b2 + a4 * b1);
        let mut h1 = a0 * b1 + a1 * b0 + 19 * (a2 * b4 + a3 * b3 + a4 * b2);
        let mut h2 = a0 * b2 + a1 * b1 + a2 * b0 + 19 * (a3 * b4 + a4 * b3);
        let mut h3 = a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0 + 19 * (a4 * b4);
        let mut h4 = a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0;

        let m = MASK51 as u128;
        let mut c = h0 >> 51;
        h0 &= m;
        h1 += c;
        c = h1 >> 51;
        h1 &= m;
        h2 += c;
        c = h2 >> 51;
        h2 &= m;
        h3 += c;
        c = h3 >> 51;
        h3 &= m;
        h4 += c;
        c = h4 >> 51;
        h4 &= m;

        // c < 2^59, so c*19 fits comfortably in a u64.
        let fold = c as u64 * 19;
        let mut t = [h0 as u64, h1 as u64, h2 as u64, h3 as u64, h4 as u64];
        let sum = t[0] as u128 + fold as u128;
        t[0] = sum as u64 & MASK51;
        t[1] += (sum >> 51) as u64;
        Fe(carry_reduce(t))
    }

    pub fn square(&self) -> Fe {
        self.mul(self)
    }

    /// Multiply by a small integer (used for the curve constant 121666).
    pub fn mul_small(&self, s: u32) -> Fe {
        let s = s as u128;
        let mut t = [0u64; 5];
        let mut carry = 0u128;
        for i in 0..5 {
            let v = self.0[i] as u128 * s + carry;
            t[i] = v as u64 & MASK51;
            carry = v >> 51;
        }
        t[0] += (carry as u64) * 19;
        let c = t[0] >> 51;
        t[0] &= MASK51;
        t[1] += c;
        Fe(carry_reduce(t))
    }

    /// `a^e` where `e` is given big-endian (MSB first).
    pub fn pow_be(&self, exp: &[u8]) -> Fe {
        let mut result = Fe::ONE;
        for byte in exp {
            for bit in (0..8).rev() {
                result = result.square();
                if (byte >> bit) & 1 == 1 {
                    result = result.mul(self);
                }
            }
        }
        result
    }

    pub fn invert(&self) -> Fe {
        self.pow_be(&exp_p_minus_2())
    }

    /// `true` when the element is zero in canonical form.
    pub fn is_zero(&self) -> bool {
        self.to_bytes() == [0u8; 32]
    }

    pub fn is_odd(&self) -> bool {
        self.to_bytes()[0] & 1 == 1
    }
}

fn carry_reduce(mut h: [u64; 5]) -> [u64; 5] {
    for _ in 0..2 {
        let c0 = h[0] >> 51;
        h[0] &= MASK51;
        h[1] += c0;
        let c1 = h[1] >> 51;
        h[1] &= MASK51;
        h[2] += c1;
        let c2 = h[2] >> 51;
        h[2] &= MASK51;
        h[3] += c2;
        let c3 = h[3] >> 51;
        h[3] &= MASK51;
        h[4] += c3;
        let c4 = h[4] >> 51;
        h[4] &= MASK51;
        h[0] += c4 * 19;
    }
    let c0 = h[0] >> 51;
    h[0] &= MASK51;
    h[1] += c0;
    h
}

/// Build a 32-byte big-endian exponent: `first`, then 30 × 0xff, then `last`.
/// `p = 2^255-19` is 0x7f ff .. ff ed, so its relatives share that shape.
fn be_exp(first: u8, last: u8) -> [u8; 32] {
    let mut e = [0xffu8; 32];
    e[0] = first;
    e[31] = last;
    e
}

fn exp_p_minus_2() -> [u8; 32] {
    be_exp(0x7f, 0xeb) // 2^255 - 21
}

fn exp_sqrt() -> [u8; 32] {
    be_exp(0x0f, 0xfe) // (p+3)/8 = 2^252 - 2
}

fn exp_sqrtm1() -> [u8; 32] {
    be_exp(0x1f, 0xfb) // (p-1)/4 = 2^253 - 5
}

// ---------------------------------------------------------------------------
// Curve constants
// ---------------------------------------------------------------------------

/// d = -121665/121666 mod p.
const EDWARDS_D: Fe = Fe([
    929955233495203,
    466365720129213,
    1662059464998953,
    2033849074728123,
    1442794654840575,
]);

/// 2d.
const EDWARDS_D2: Fe = Fe([
    1859910466990425,
    932731440258426,
    1072319116312658,
    1815898335770999,
    633789495995903,
]);

/// Base point x = 15112221349535400772501151409588531511454012693041857206046113283949847762202.
const BASE_X_BYTES: [u8; 32] = [
    0x1a, 0xd5, 0x25, 0x8f, 0x60, 0x2d, 0x56, 0xc9, 0xb2, 0xa7, 0x25, 0x95, 0x60, 0xc7, 0x2c, 0x69,
    0x5c, 0xdc, 0xd6, 0xfd, 0x31, 0xe2, 0xa4, 0xc0, 0xfe, 0x53, 0x6e, 0xcd, 0xd3, 0x36, 0x69, 0x21,
];

/// Base point y = 46316835694926478169428394003475163141307993866256225615783033603165251855960.
const BASE_Y_BYTES: [u8; 32] = [
    0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
];

// ---------------------------------------------------------------------------
// Group arithmetic (extended coordinates)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
struct Ge {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,
}

impl Ge {
    fn identity() -> Ge {
        Ge {
            x: Fe::ZERO,
            y: Fe::ONE,
            z: Fe::ONE,
            t: Fe::ZERO,
        }
    }

    fn base() -> Ge {
        let x = Fe::from_bytes(&BASE_X_BYTES);
        let y = Fe::from_bytes(&BASE_Y_BYTES);
        Ge {
            x,
            y,
            z: Fe::ONE,
            t: x.mul(&y),
        }
    }

    /// Unified addition for a = -1 twisted Edwards curves (HWCD16).
    fn add(&self, other: &Ge) -> Ge {
        let a = self.y.sub(&self.x).mul(&other.y.sub(&other.x));
        let b = self.y.add(&self.x).mul(&other.y.add(&other.x));
        let c = self.t.mul(&EDWARDS_D2).mul(&other.t);
        let d = self.z.mul(&other.z).mul_small(2);
        let e = b.sub(&a);
        let f = d.sub(&c);
        let g = d.add(&c);
        let h = b.add(&a);
        Ge {
            x: e.mul(&f),
            y: g.mul(&h),
            t: e.mul(&h),
            z: f.mul(&g),
        }
    }

    fn double(&self) -> Ge {
        let a = self.x.square();
        let b = self.y.square();
        let c = self.z.square().mul_small(2);
        let e = self.x.add(&self.y).square().sub(&a).sub(&b);
        let g = b.sub(&a);
        let f = g.sub(&c);
        let h = a.add(&b).neg();
        Ge {
            x: e.mul(&f),
            y: g.mul(&h),
            t: e.mul(&h),
            z: f.mul(&g),
        }
    }

    /// `[scalar] self`, MSB-first double-and-add over 256 bits.
    fn mul_scalar(&self, scalar: &[u8; 32]) -> Ge {
        let mut acc = Ge::identity();
        let mut started = false;
        for i in (0..256).rev() {
            let bit = (scalar[i / 8] >> (i % 8)) & 1;
            if started {
                acc = acc.double();
            }
            if bit == 1 {
                if started {
                    acc = acc.add(self);
                } else {
                    acc = *self;
                    started = true;
                }
            }
        }
        if !started {
            return Ge::identity();
        }
        acc
    }

    fn is_identity(&self) -> bool {
        // X == 0 and Y == Z in projective form.
        self.x.is_zero() && self.y.sub(&self.z).is_zero()
    }

    fn equal(&self, other: &Ge) -> bool {
        // X1*Z2 == X2*Z1 and Y1*Z2 == Y2*Z1.
        let x1 = self.x.mul(&other.z);
        let x2 = other.x.mul(&self.z);
        let y1 = self.y.mul(&other.z);
        let y2 = other.y.mul(&self.z);
        x1.sub(&x2).is_zero() && y1.sub(&y2).is_zero()
    }

    fn encode(&self) -> [u8; 32] {
        let zinv = self.z.invert();
        let x = self.x.mul(&zinv);
        let y = self.y.mul(&zinv);
        let mut out = y.to_bytes();
        out[31] |= (x.to_bytes()[0] & 1) << 7;
        out
    }

    /// Decode a compressed point, rejecting non-canonical encodings.
    fn decode(bytes: &[u8; 32]) -> Option<Ge> {
        if !Fe::is_canonical_bytes(&mask_sign(bytes)) {
            return None;
        }
        let y = Fe::from_bytes(bytes);
        let sign = (bytes[31] >> 7) & 1;

        let y2 = y.square();
        let u = y2.sub(&Fe::ONE);
        let v = EDWARDS_D.mul(&y2).add(&Fe::ONE);
        if v.is_zero() {
            return None;
        }
        let uv = u.mul(&v.invert());
        let mut x = uv.pow_be(&exp_sqrt());
        // x^2 should now equal u/v; if not, try the other square root branch.
        if x.square().sub(&uv).is_zero() {
            // x is the root
        } else if x.square().add(&uv).is_zero() {
            x = x.mul(&sqrt_m1());
        } else {
            return None;
        }
        // Canonical x: sign bit must agree with x's parity.
        if x.is_zero() && sign == 1 {
            return None;
        }
        if x.is_odd() != (sign == 1) {
            x = x.neg();
        }
        Some(Ge {
            x,
            y,
            z: Fe::ONE,
            t: x.mul(&y),
        })
    }
}

fn mask_sign(bytes: &[u8; 32]) -> [u8; 32] {
    let mut b = *bytes;
    b[31] &= 0x7f;
    b
}

fn sqrt_m1() -> Fe {
    // 2^((p-1)/4) is the standard value; recompute it so no magic constant
    // has to be trusted by hand.
    Fe::from_u64(2).pow_be(&exp_sqrtm1())
}

// ---------------------------------------------------------------------------
// Scalar arithmetic modulo L
// ---------------------------------------------------------------------------

/// L = 2^252 + 27742317777372353535851937790883648493
///   = 0x1000_0000_14DE_F9DE_A2F7_9CD6_5812_631A_5CF5_D3ED,
/// little-endian 32-bit limbs.
const L: [u32; 8] = [
    0x5cf5_d3ed,
    0x5812_631a,
    0xa2f7_9cd6,
    0x14de_f9de,
    0x0000_0000,
    0x0000_0000,
    0x0000_0000,
    0x1000_0000,
];

fn sc_cmp_lt(a: &[u32; 8], b: &[u32; 8]) -> bool {
    for i in (0..8).rev() {
        if a[i] < b[i] {
            return true;
        }
        if a[i] > b[i] {
            return false;
        }
    }
    false
}

fn sc_sub_assign(a: &mut [u32; 8], b: &[u32; 8]) {
    let mut borrow = 0u64;
    for i in 0..8 {
        let d = (a[i] as u64).wrapping_sub(b[i] as u64).wrapping_sub(borrow);
        a[i] = d as u32;
        borrow = (d >> 63) & 1;
    }
}

fn sc_from_le_bytes(b: &[u8; 32]) -> [u32; 8] {
    let mut out = [0u32; 8];
    for i in 0..8 {
        let mut w = [0u8; 4];
        w.copy_from_slice(&b[i * 4..i * 4 + 4]);
        out[i] = u32::from_le_bytes(w);
    }
    out
}

fn sc_to_le_bytes(a: &[u32; 8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..8 {
        out[i * 4..i * 4 + 4].copy_from_slice(&a[i].to_le_bytes());
    }
    out
}

/// Reduce a 512-bit little-endian value modulo L by bit-serial long division.
/// Slow but obviously correct, and signing happens a handful of times.
fn sc_reduce_wide(wide: &[u32; 16]) -> [u32; 8] {
    let mut r = [0u32; 8];
    for bit in (0..512).rev() {
        // r = r * 2 + bit
        let mut carry = (wide[bit / 32] >> (bit % 32)) & 1;
        for limb in r.iter_mut() {
            let next = *limb >> 31;
            *limb = (*limb << 1) | carry;
            carry = next;
        }
        // r < L holds, so after doubling r < 2L: at most one subtraction.
        if !sc_cmp_lt(&r, &L) {
            sc_sub_assign(&mut r, &L);
        }
    }
    r
}

/// Reduce arbitrary 64 little-endian bytes modulo L (RFC 8032 `SHA512 -> s`).
fn sc_reduce64(bytes: &[u8; 64]) -> [u8; 32] {
    let mut wide = [0u32; 16];
    for i in 0..16 {
        let mut w = [0u8; 4];
        w.copy_from_slice(&bytes[i * 4..i * 4 + 4]);
        wide[i] = u32::from_le_bytes(w);
    }
    sc_to_le_bytes(&sc_reduce_wide(&wide))
}

fn sc_mul(a: &[u32; 8], b: &[u32; 8]) -> [u32; 8] {
    let mut acc = [0u128; 16];
    for i in 0..8 {
        for j in 0..8 {
            acc[i + j] += (a[i] as u128) * (b[j] as u128);
        }
    }
    let mut wide = [0u32; 16];
    let mut carry = 0u128;
    for i in 0..16 {
        let v = acc[i] + carry;
        wide[i] = v as u32;
        carry = v >> 32;
    }
    sc_reduce_wide(&wide)
}

fn sc_add(a: &[u32; 8], b: &[u32; 8]) -> [u32; 8] {
    let mut out = [0u32; 8];
    let mut carry = 0u64;
    for i in 0..8 {
        let v = a[i] as u64 + b[i] as u64 + carry;
        out[i] = v as u32;
        carry = v >> 32;
    }
    // a + b < 2L < 2^253 here, so one conditional subtraction suffices.
    if !sc_cmp_lt(&out, &L) {
        sc_sub_assign(&mut out, &L);
    }
    out
}

/// `(a*b + c) mod L`.
fn sc_muladd(a: &[u8; 32], b: &[u8; 32], c: &[u8; 32]) -> [u8; 32] {
    let prod = sc_mul(&sc_from_le_bytes(a), &sc_from_le_bytes(b));
    let sum = sc_add(&prod, &sc_from_le_bytes(c));
    sc_to_le_bytes(&sum)
}

/// True when the 32 LE bytes encode a scalar `< L` (RFC 8032 §5.1.7 check).
fn sc_is_canonical(bytes: &[u8; 32]) -> bool {
    sc_cmp_lt(&sc_from_le_bytes(bytes), &L)
}

/// RFC 8032 §5.1.5 clamp of the first half of the secret hash.
fn sc_clamp(h: &mut [u8; 32]) {
    h[0] &= 248;
    h[31] &= 127;
    h[31] |= 64;
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Public key derived from a 32-byte secret seed.
pub fn public_key(seed: &[u8; 32]) -> [u8; 32] {
    let h = sha512::sha512(seed);
    let mut a = [0u8; 32];
    a.copy_from_slice(&h[..32]);
    sc_clamp(&mut a);
    Ge::base().mul_scalar(&a).encode()
}

/// Deterministic Ed25519 signature (RFC 8032 §5.1.6).
pub fn sign(seed: &[u8; 32], message: &[u8]) -> [u8; 64] {
    let h = sha512::sha512(seed);
    let mut a = [0u8; 32];
    a.copy_from_slice(&h[..32]);
    sc_clamp(&mut a);
    let prefix = &h[32..];

    let public = Ge::base().mul_scalar(&a).encode();

    let mut st = Sha512::new();
    st.update(prefix);
    st.update(message);
    let r = sc_reduce64(&st.finish());

    let r_point = Ge::base().mul_scalar(&r).encode();

    let mut st = Sha512::new();
    st.update(&r_point);
    st.update(&public);
    st.update(message);
    let k = sc_reduce64(&st.finish());

    let s = sc_muladd(&k, &a, &r);

    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&r_point);
    sig[32..].copy_from_slice(&s);
    sig
}

/// Detailed verification failure, so the CLI can explain a rejection instead of
/// printing a bare "bad signature".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyError {
    /// Public key bytes are not a canonical curve point.
    BadPublicKeyEncoding,
    /// Public key is a small-order (torsion) point.
    SmallOrderPublicKey,
    /// Signature `R` bytes are not a canonical curve point.
    BadSignatureEncoding,
    /// `S >= L` — malleable/non-canonical scalar.
    NonCanonicalScalar,
    /// The algebraic check failed.
    Mismatch,
}

impl VerifyError {
    pub fn as_str(self) -> &'static str {
        match self {
            VerifyError::BadPublicKeyEncoding => "public key is not a canonical curve point",
            VerifyError::SmallOrderPublicKey => "public key has small order",
            VerifyError::BadSignatureEncoding => "signature R is not a canonical curve point",
            VerifyError::NonCanonicalScalar => "signature S is >= L (non-canonical)",
            VerifyError::Mismatch => "signature does not verify",
        }
    }
}

/// Ed25519 verification with the CONTRACTS §4 strictness.
pub fn verify_checked(
    public: &[u8; 32],
    message: &[u8],
    sig: &[u8; 64],
) -> Result<(), VerifyError> {
    // (a) public key: canonical encoding, not small order.
    let a_point = Ge::decode(public).ok_or(VerifyError::BadPublicKeyEncoding)?;
    let mut torsion = a_point;
    for _ in 0..3 {
        torsion = torsion.double();
    }
    if torsion.is_identity() {
        return Err(VerifyError::SmallOrderPublicKey);
    }

    // (b) R: canonical encoding. S: canonical scalar.
    let mut r_bytes = [0u8; 32];
    r_bytes.copy_from_slice(&sig[..32]);
    let r_point = Ge::decode(&r_bytes).ok_or(VerifyError::BadSignatureEncoding)?;
    let mut s_bytes = [0u8; 32];
    s_bytes.copy_from_slice(&sig[32..]);
    if !sc_is_canonical(&s_bytes) {
        return Err(VerifyError::NonCanonicalScalar);
    }

    // (c) k = SHA-512(R || A || M) mod L, then check [S]B == R + [k]A.
    let mut st = Sha512::new();
    st.update(&r_bytes);
    st.update(public);
    st.update(message);
    let k = sc_reduce64(&st.finish());

    let lhs = Ge::base().mul_scalar(&s_bytes);
    let rhs = r_point.add(&a_point.mul_scalar(&k));
    if lhs.equal(&rhs) {
        Ok(())
    } else {
        Err(VerifyError::Mismatch)
    }
}

/// Boolean verification convenience wrapper.
pub fn verify(public: &[u8; 32], message: &[u8], sig: &[u8; 64]) -> bool {
    verify_checked(public, message, sig).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex;

    fn seed(s: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        out.copy_from_slice(&hex::decode(s).unwrap());
        out
    }

    fn sig64(s: &str) -> [u8; 64] {
        let mut out = [0u8; 64];
        out.copy_from_slice(&hex::decode(s).unwrap());
        out
    }

    fn msg(s: &str) -> Vec<u8> {
        hex::decode(s).unwrap()
    }

    // RFC 8032 §7.1 TEST 1 — empty message.
    const T1_SEED: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
    const T1_PUB: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    const T1_MSG: &str = "";
    const T1_SIG: &str = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555f\
                          b8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";

    // RFC 8032 §7.1 TEST 2 — one-byte message.
    const T2_SEED: &str = "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb";
    const T2_PUB: &str = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";
    const T2_MSG: &str = "72";
    const T2_SIG: &str = "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
                          085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00";

    // RFC 8032 §7.1 TEST 3 — two-byte message.
    const T3_SEED: &str = "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7";
    const T3_PUB: &str = "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025";
    const T3_MSG: &str = "af82";
    const T3_SIG: &str = "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac\
                          18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a";

    fn vectors() -> [(&'static str, &'static str, &'static str, &'static str); 3] {
        [
            (T1_SEED, T1_PUB, T1_MSG, T1_SIG),
            (T2_SEED, T2_PUB, T2_MSG, T2_SIG),
            (T3_SEED, T3_PUB, T3_MSG, T3_SIG),
        ]
    }

    #[test]
    fn rfc8032_test1_sign() {
        let sd = seed(T1_SEED);
        assert_eq!(hex::encode(&public_key(&sd)), T1_PUB);
        assert_eq!(hex::encode(&sign(&sd, &msg(T1_MSG))), T1_SIG);
    }

    #[test]
    fn rfc8032_test2_sign() {
        let sd = seed(T2_SEED);
        assert_eq!(hex::encode(&public_key(&sd)), T2_PUB);
        assert_eq!(hex::encode(&sign(&sd, &msg(T2_MSG))), T2_SIG);
    }

    #[test]
    fn rfc8032_test3_sign() {
        let sd = seed(T3_SEED);
        assert_eq!(hex::encode(&public_key(&sd)), T3_PUB);
        assert_eq!(hex::encode(&sign(&sd, &msg(T3_MSG))), T3_SIG);
    }

    #[test]
    fn rfc8032_verify_all_vectors() {
        for (sd, pk, m, sg) in vectors() {
            let mut pubk = [0u8; 32];
            pubk.copy_from_slice(&hex::decode(pk).unwrap());
            assert!(verify(&pubk, &msg(m), &sig64(sg)), "verify failed for {}", pk);
            assert_eq!(hex::encode(&public_key(&seed(sd))), pk);
        }
    }

    #[test]
    fn rejects_bitflipped_signature() {
        let mut pubk = [0u8; 32];
        pubk.copy_from_slice(&hex::decode(T2_PUB).unwrap());
        for byte in 0..64 {
            for bit in 0..8 {
                let mut bad = sig64(T2_SIG);
                bad[byte] ^= 1 << bit;
                assert!(
                    !verify(&pubk, &msg(T2_MSG), &bad),
                    "accepted flipped sig byte {} bit {}",
                    byte,
                    bit
                );
            }
        }
    }

    #[test]
    fn rejects_bitflipped_message_and_key() {
        let mut pubk = [0u8; 32];
        pubk.copy_from_slice(&hex::decode(T3_PUB).unwrap());
        let s = sig64(T3_SIG);
        let mut m = msg(T3_MSG);
        m[0] ^= 0x01;
        assert!(!verify(&pubk, &m, &s));
        let mut bad_key = pubk;
        bad_key[0] ^= 0x01;
        assert!(!verify(&bad_key, &msg(T3_MSG), &s));
    }

    #[test]
    fn rejects_s_ge_l() {
        let mut pubk = [0u8; 32];
        pubk.copy_from_slice(&hex::decode(T3_PUB).unwrap());
        // S + L: same value mod L, so a cofactorless check would accept it.
        let mut bad = sig64(T3_SIG);
        let mut tmp = [0u8; 32];
        tmp.copy_from_slice(&bad[32..]);
        let mut s = sc_from_le_bytes(&tmp);
        let l = L;
        let mut carry = 0u64;
        for i in 0..8 {
            let v = s[i] as u64 + l[i] as u64 + carry;
            s[i] = v as u32;
            carry = v >> 32;
        }
        assert_eq!(carry, 0, "S+L should still fit in 32 bytes");
        bad[32..].copy_from_slice(&sc_to_le_bytes(&s));
        assert_eq!(
            verify_checked(&pubk, &msg(T3_MSG), &bad),
            Err(VerifyError::NonCanonicalScalar)
        );
    }

    #[test]
    fn rejects_noncanonical_r() {
        let mut pubk = [0u8; 32];
        pubk.copy_from_slice(&hex::decode(T1_PUB).unwrap());
        // R = y = p, which is the encoding of 0 and must be rejected.
        let mut bad = sig64(T1_SIG);
        bad[..32].copy_from_slice(&hex::decode(
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        ).unwrap());
        assert_eq!(
            verify_checked(&pubk, &msg(T1_MSG), &bad),
            Err(VerifyError::BadSignatureEncoding)
        );
    }

    #[test]
    fn rejects_small_order_public_key() {
        // The order-1 (identity) and order-2 encodings.
        for pk_hex in [
            "0100000000000000000000000000000000000000000000000000000000000000",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        ] {
            let mut pk = [0u8; 32];
            pk.copy_from_slice(&hex::decode(pk_hex).unwrap());
            let sig = sig64(T1_SIG);
            assert_eq!(
                verify_checked(&pk, b"", &sig),
                Err(VerifyError::SmallOrderPublicKey),
                "small-order key {} was accepted",
                pk_hex
            );
        }
    }

    #[test]
    fn field_arithmetic_identities() {
        let a = Fe::from_bytes(&hex::decode(
            "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
        ).unwrap().try_into().unwrap());
        let b = Fe::from_bytes(&[9u8; 32]);
        assert_eq!(a.add(&b).sub(&b), a);
        assert!(a.mul(&a.invert()).sub(&Fe::ONE).is_zero());
        assert!(a.mul(&Fe::ZERO).is_zero());
        // d is the curve parameter: d = -121665 / 121666.
        let num = Fe::from_u64(121665).neg();
        let den = Fe::from_u64(121666).invert();
        assert!(EDWARDS_D.sub(&num.mul(&den)).is_zero());
        assert!(EDWARDS_D2.sub(&EDWARDS_D.add(&EDWARDS_D)).is_zero());
    }

    #[test]
    fn base_point_is_on_curve() {
        let p = Ge::base();
        let x2 = p.x.square();
        let y2 = p.y.square();
        // -x^2 + y^2 == 1 + d x^2 y^2
        let lhs = y2.sub(&x2);
        let rhs = Fe::ONE.add(&EDWARDS_D.mul(&x2).mul(&y2));
        assert!(lhs.sub(&rhs).is_zero());
    }

    #[test]
    fn base_point_encoding_roundtrip() {
        let enc = Ge::base().encode();
        assert_eq!(hex::encode(&enc), hex::encode(&{
            let mut b = BASE_Y_BYTES;
            b[31] |= BASE_X_BYTES[0] & 1;
            b
        }));
        let dec = Ge::decode(&enc).expect("base point decodes");
        assert!(dec.equal(&Ge::base()));
    }

    #[test]
    fn sign_is_deterministic_and_verifies() {
        let sd = [7u8; 32];
        let m = b"sealed-sdv policy signing digest";
        let s1 = sign(&sd, m);
        let s2 = sign(&sd, m);
        assert_eq!(s1, s2);
        let pk = public_key(&sd);
        assert!(verify(&pk, m, &s1));
    }

    #[test]
    fn scalar_reduction_bounds() {
        assert!(sc_is_canonical(&[0u8; 32]));
        assert!(!sc_is_canonical(&sc_to_le_bytes(&L)));
        let ones = [0xffu8; 64];
        assert!(sc_is_canonical(&sc_reduce64(&ones)));

        // (L-1) * 1 + 1 == 0 mod L.
        let mut lm1_limbs = L;
        sc_sub_assign(&mut lm1_limbs, &[1, 0, 0, 0, 0, 0, 0, 0]);
        let lm1 = sc_to_le_bytes(&lm1_limbs);
        let mut one = [0u8; 32];
        one[0] = 1;
        assert_eq!(sc_muladd(&lm1, &one, &one), [0u8; 32]);

        // L-1 is the largest canonical scalar.
        assert!(sc_is_canonical(&lm1));
        assert_eq!(sc_add(&L, &[1, 0, 0, 0, 0, 0, 0, 0]), [1, 0, 0, 0, 0, 0, 0, 0]);
    }
}
