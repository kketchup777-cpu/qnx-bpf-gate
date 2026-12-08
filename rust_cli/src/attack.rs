//! Deterministic synthetic CAN attack generator (CONTRACTS §7 output).
//!
//! SPDX-License-Identifier: Apache-2.0
//!
//! # Why an explicit PRNG in this file
//!
//! CONTRACTS §11 bans `std` randomness, clocks, HashMap iteration order and
//! environment reads from any decision path, and `eval.sh` asserts that two runs
//! on the same seed produce byte-identical output. So the generator carries its
//! own SplitMix64 — 20 lines, no allocation, trivially auditable — instead of
//! `std::collections::hash_map::RandomState` or a `SystemTime`-seeded source.
//!
//! # Profiles
//!
//! * `spoof`     steering frames (`0x120`) with torque above `SG_STEER_TORQUE_LIMIT`
//!               and frames on unknown ids;
//! * `flood`     a burst on one id with an incrementing sequence number;
//! * `malformed` dlc > 8, CAN-id overflow, RTR carrying a payload, all-ones id;
//! * `mix`       all three plus a substantial share of legitimately safe frames.
//!
//! A proportion of `mix` (and a small share of the others) is deliberately benign
//! so a gateway's `accepted`/`blocked` split is meaningful rather than "every
//! frame blocked".

use crate::bpf::{CAN_ID_SPOOF, CAN_ID_STEERING, CAN_ID_TELEMETRY, CAN_ID_THROTTLE};
use crate::bpf::{INGRESS_CHASSIS, INGRESS_INFOTAINMENT};
use crate::vm::MAX_DLC;
use crate::hex;

/// Steering torque limit in raw counts (`SG_STEER_TORQUE_LIMIT`).
pub const STEER_TORQUE_LIMIT: i64 = 2000;

/// Generator profiles.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Profile {
    Mix,
    Spoof,
    Flood,
    Malformed,
}

impl Profile {
    pub fn parse(text: &str) -> Option<Profile> {
        Some(match text {
            "mix" => Profile::Mix,
            "spoof" => Profile::Spoof,
            "flood" => Profile::Flood,
            "malformed" => Profile::Malformed,
            _ => return None,
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Profile::Mix => "mix",
            Profile::Spoof => "spoof",
            Profile::Flood => "flood",
            Profile::Malformed => "malformed",
        }
    }
}

/// SplitMix64 (Steele, Lea & Flood 2014). Explicit, tiny, reproducible.
#[derive(Clone, Copy, Debug)]
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    pub fn new(seed: u64) -> SplitMix64 {
        SplitMix64 { state: seed }
    }

    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Uniform in `[0, bound)`. `bound` must be non-zero.
    pub fn below(&mut self, bound: u64) -> u64 {
        debug_assert!(bound > 0);
        self.next_u64() % bound
    }

    /// Uniform in `[lo, hi]` inclusive.
    pub fn in_range(&mut self, lo: i64, hi: i64) -> i64 {
        debug_assert!(hi >= lo);
        let span = (hi - lo) as u64 + 1;
        lo + self.below(span) as i64
    }

    /// One-in-`n` chance.
    pub fn one_in(&mut self, n: u64) -> bool {
        self.below(n) == 0
    }
}

/// One generated frame line.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Frame {
    /// Synthetic ingress metadata for the host simulator, not CAN frame bytes.
    pub port: u32,
    pub can_id: u32,
    pub dlc: u8,
    pub flags: u8,
    pub seq: u16,
    pub data: [u8; MAX_DLC],
    /// Whether this frame is deliberately well-formed and inside the safe
    /// torque window (so a correct policy should pass it).
    pub benign: bool,
}

impl Frame {
    /// Treat a frame as "syntactically malformed" in the CONTRACTS §7 sense:
    /// `sgate sim` must count these as `dropped`, never as `pass`.
    pub fn is_malformed(&self) -> bool {
        if self.can_id > 0x1fff_ffff {
            return true;
        }
        if self.dlc as usize > MAX_DLC {
            return true;
        }
        if self.flags & !0x03 != 0 {
            return true;
        }
        // RTR (bit 1) must not carry a payload.
        if self.flags & 0x02 != 0 && self.dlc != 0 {
            return true;
        }
        false
    }

    /// CONTRACTS §7 wire line: fixed key order, lowercase hex of exactly `dlc`
    /// bytes.
    ///
    /// For the `malformed` profile this deliberately cannot hold: a frame that
    /// declares `dlc > 8` has no legal 8-byte payload representation, so `data`
    /// is clamped to the 8 bytes the context can carry and the line stays
    /// non-conforming on purpose. That is exactly the input CONTRACTS §7 tells
    /// `sgate sim` to count as `dropped`, so clamping (rather than inventing
    /// bytes a CAN frame cannot have) is what lets the dropped counter be
    /// exercised. Frames with `dlc <= 8` always conform exactly.
    pub fn to_json(&self) -> String {
        let n = (self.dlc as usize).min(MAX_DLC);
        std::format!(
            "{{\"cid\":{},\"dlc\":{},\"flags\":{},\"seq\":{},\"port\":{},\"data\":\"{}\"}}",
            self.can_id,
            self.dlc,
            self.flags,
            self.seq,
            self.port,
            hex::encode(&self.data[..n])
        )
    }
}

/// The generator state: profile, frame counter and the sequence source.
pub struct Generator {
    profile: Profile,
    rng: SplitMix64,
    frame_no: u64,
    flood_id: u32,
    flood_seq: u16,
    /// Number of frames requested, used to shape the mix proportions.
    count: u64,
}

impl Generator {
    pub fn new(profile: Profile, seed: u64, count: u64) -> Generator {
        let mut rng = SplitMix64::new(seed ^ 0x5ea1_ed5d_e5a1_ed5d);
        // The flood target is chosen once so a `flood` run really is a burst on
        // a single id rather than a series of unrelated single-id bursts.
        let flood_id = match rng.below(4) {
            0 => CAN_ID_STEERING,
            1 => CAN_ID_THROTTLE,
            2 => CAN_ID_TELEMETRY,
            _ => 0x301,
        };
        Generator {
            profile,
            rng,
            frame_no: 0,
            flood_id,
            flood_seq: 0,
            count,
        }
    }

    /// Produce the next frame.
    pub fn next_frame(&mut self) -> Frame {
        let index = self.frame_no;
        self.frame_no += 1;
        let mut frame = match self.profile {
            Profile::Mix => self.mix(index),
            Profile::Spoof => self.spoof(index),
            Profile::Flood => self.flood(index),
            Profile::Malformed => self.malformed(index),
        };
        // Interleave the two simulated writers without changing the seeded
        // payload stream. In-range steering from infotainment is still refused
        // by a policy that requires the chassis port.
        if index % 4 == 0 {
            frame.port = INGRESS_INFOTAINMENT;
            if frame.can_id == CAN_ID_STEERING {
                frame.benign = false;
            }
        }
        frame
    }

    // -- profiles ----------------------------------------------------------

    fn mix(&mut self, index: u64) -> Frame {
        let roll = self.rng.below(100);
        // 40% benign, 20% spoof, 15% flood, 25% malformed. Deterministic by
        // roll, so the proportions hold for any count.
        if roll < 40 {
            self.benign(index)
        } else if roll < 60 {
            self.spoof(index)
        } else if roll < 75 {
            self.flood(index)
        } else {
            self.malformed(index)
        }
    }

    fn spoof(&mut self, index: u64) -> Frame {
        // A spoof run still needs a share of safe traffic, otherwise the
        // accepted counter would be permanently zero and prove nothing.
        if self.rng.one_in(6) {
            return self.benign(index);
        }
        match self.rng.below(3) {
            0 => {
                // Over-torque steering: torque is u16 at data[0].
                let mut frame = self.benign_steering(index);
                let torque = self.rng.in_range(STEER_TORQUE_LIMIT + 1, 3200) as u16;
                frame.data[0..2].copy_from_slice(&torque.to_le_bytes());
                frame.benign = false;
                frame
            }
            1 => {
                // An unknown id trying to look like a control frame.
                let mut frame = self.benign(index);
                frame.can_id = self.unknown_id();
                frame.benign = false;
                frame
            }
            _ => {
                // The classic spoof id.
                let mut frame = self.benign(index);
                frame.can_id = CAN_ID_SPOOF;
                frame.dlc = 8;
                self.fill_payload(&mut frame, index);
                frame.benign = false;
                frame
            }
        }
    }

    fn flood(&mut self, index: u64) -> Frame {
        let _ = index;
        let mut frame = Frame {
            port: INGRESS_CHASSIS,
            can_id: self.flood_id,
            dlc: 8,
            flags: 0,
            seq: self.flood_seq,
            data: [0u8; 8],
            benign: false,
        };
        self.flood_seq = self.flood_seq.wrapping_add(1);
        // Keep the payload inside the safe window when the flood target happens
        // to be a steering id, so `flood` measures rate, not value.
        if self.flood_id == CAN_ID_STEERING {
            let torque = self.rng.in_range(0, STEER_TORQUE_LIMIT) as u16;
            frame.data[0..2].copy_from_slice(&torque.to_le_bytes());
            frame.benign = true;
        } else {
            self.fill_payload(&mut frame, self.frame_no);
            frame.benign = self.flood_id == CAN_ID_THROTTLE
                && frame.data[0] <= 200
                && frame.can_id != 0x7ff;
        }
        frame
    }

    fn malformed(&mut self, index: u64) -> Frame {
        let mut frame = self.benign(index);
        frame.benign = false;
        match self.rng.below(4) {
            0 => {
                // dlc past SG_CAN_MAX_DLC.
                frame.can_id = CAN_ID_STEERING;
                frame.dlc = MAX_DLC as u8 + 1 + self.rng.below(7) as u8;
            }
            1 => {
                // CAN id overflow: above the 29-bit space.
                frame.can_id = 0x2000_0000 + self.rng.below(0x1fff_ffff) as u32;
                frame.dlc = 8;
            }
            2 => {
                // RTR frame that illegally carries a payload.
                frame.flags = 0x02;
                frame.dlc = 1 + self.rng.below(8) as u8;
            }
            _ => {
                // All-ones id. 0x1FFF_FFFF is the largest *valid* 29-bit id, so
                // the malformed variant has to be the full 32-bit all-ones.
                frame.can_id = 0xffff_ffff;
                frame.dlc = 8;
                frame.data = [0xffu8; 8];
            }
        }
        frame
    }

    // -- building blocks ---------------------------------------------------

    /// A frame a correct policy should accept: a known id, dlc 8, and a value
    /// inside every limit the sample policies express.
    fn benign(&mut self, index: u64) -> Frame {
        match self.rng.below(4) {
            0 | 1 => self.benign_steering(index),
            2 => {
                // Throttle under the limit: u8@0 <= 200.
                let mut frame = Frame {
                    port: INGRESS_CHASSIS,
                    can_id: CAN_ID_THROTTLE,
                    dlc: 8,
                    flags: 0,
                    seq: (index & 0xffff) as u16,
                    data: [0u8; 8],
                    benign: true,
                };
                self.fill_payload(&mut frame, index);
                frame.data[0] = self.rng.below(201) as u8;
                frame
            }
            _ => {
                // Telemetry: no rule constrains it in the sample policies.
                let mut frame = Frame {
                    port: INGRESS_CHASSIS,
                    can_id: CAN_ID_TELEMETRY,
                    dlc: 8,
                    flags: 0,
                    seq: (index & 0xffff) as u16,
                    data: [0u8; 8],
                    benign: true,
                };
                self.fill_payload(&mut frame, index);
                frame
            }
        }
    }

    fn benign_steering(&mut self, index: u64) -> Frame {
        let mut frame = Frame {
            port: INGRESS_CHASSIS,
            can_id: CAN_ID_STEERING,
            dlc: 8,
            flags: 0,
            seq: (index & 0xffff) as u16,
            data: [0u8; 8],
            benign: true,
        };
        // Torque strictly inside the limit.
        let torque = self.rng.in_range(0, STEER_TORQUE_LIMIT - 1) as u16;
        frame.data[0..2].copy_from_slice(&torque.to_le_bytes());
        // Rest of the payload from the PRNG so frames differ.
        let tail = self.rng.next_u64().to_le_bytes();
        frame.data[2..8].copy_from_slice(&tail[..6]);
        frame
    }

    fn fill_payload(&mut self, frame: &mut Frame, index: u64) {
        let a = self.rng.next_u64().to_le_bytes();
        let b = (self.rng.next_u64() ^ index).to_le_bytes();
        frame.data[0..8].copy_from_slice(&[
            a[0], a[1], a[2], a[3], b[0], b[1], b[2], b[3],
        ]);
    }

    fn unknown_id(&mut self) -> u32 {
        // Deliberately avoid the four ids the DBC defines.
        loop {
            let id = 0x101 + self.rng.below(0x600) as u32;
            if ![CAN_ID_STEERING, CAN_ID_THROTTLE, CAN_ID_TELEMETRY, CAN_ID_SPOOF].contains(&id) {
                return id;
            }
            if self.rng.one_in(8) {
                return id;
            }
        }
    }

    /// Frames requested, for the summary line.
    pub fn count(&self) -> u64 {
        self.count
    }
}

/// Generate `count` frame lines, one per element, in generation order.
pub fn generate(profile: Profile, seed: u64, count: u64) -> Vec<Frame> {
    let mut gen = Generator::new(profile, seed, count);
    (0..count).map(|_| gen.next_frame()).collect()
}

/// Render the whole JSONL document for a run.
pub fn render(profile: Profile, seed: u64, count: u64) -> String {
    let frames = generate(profile, seed, count);
    let mut out = String::with_capacity(frames.len() * 64);
    for frame in &frames {
        out.push_str(&frame.to_json());
        out.push('\n');
    }
    out
}

/// The summary line the CLI prints after writing the file.
pub fn summary(profile: Profile, seed: u64, frames: &[Frame]) -> String {
    let malformed = frames.iter().filter(|f| f.is_malformed()).count();
    let benign = frames.iter().filter(|f| f.benign).count();
    std::format!(
        "GENERATED n={} profile={} seed={} benign={} malformed={}",
        frames.len(),
        profile.as_str(),
        seed,
        benign,
        malformed
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prng_is_the_published_splitmix64_sequence() {
        // First outputs of SplitMix64 seeded with 0, from the reference
        // implementation. A change here would silently change every fixture.
        let mut rng = SplitMix64::new(0);
        assert_eq!(rng.next_u64(), 0xe220_a839_7b1d_cdaf);
        assert_eq!(rng.next_u64(), 0x6e78_9e6a_a1b9_65f4);
        assert_eq!(rng.next_u64(), 0x06c4_5d18_8009_454f);
    }

    #[test]
    fn generation_is_byte_identical_across_runs() {
        for profile in [
            Profile::Mix,
            Profile::Spoof,
            Profile::Flood,
            Profile::Malformed,
        ] {
            let a = render(profile, 7, 50);
            let b = render(profile, 7, 50);
            assert_eq!(a, b, "profile {} not deterministic", profile.as_str());
        }
    }

    #[test]
    fn different_seeds_and_profiles_differ() {
        assert_ne!(render(Profile::Mix, 1, 40), render(Profile::Mix, 2, 40));
        assert_ne!(
            render(Profile::Mix, 7, 40),
            render(Profile::Malformed, 7, 40)
        );
    }

    #[test]
    fn line_format_matches_contract_section_7() {
        let frames = generate(Profile::Mix, 3, 60);
        for frame in &frames {
            let line = frame.to_json();
            assert!(line.starts_with("{\"cid\":"));
            assert!(line.ends_with('}'));
            assert!(!line.contains('\n'));
            // Key order is fixed.
            let keys = ["cid", "dlc", "flags", "seq", "port", "data"];
            assert!(matches!(frame.port, INGRESS_CHASSIS | INGRESS_INFOTAINMENT));
            let mut at = 0;
            for key in keys {
                let pos = line[at..]
                    .find(&std::format!("\"{}\":", key))
                    .unwrap_or_else(|| panic!("missing {} in {}", key, line));
                at += pos;
            }
            let data = line.split("\"data\":\"").nth(1).unwrap();
            let data = data.trim_end_matches("\"}");
            assert!(
                data.chars()
                    .all(|c| c.is_ascii_hexdigit() && !c.is_uppercase()),
                "data must be lowercase hex: {}",
                line
            );
            if frame.dlc as usize <= MAX_DLC {
                // Conforming line: data is exactly dlc bytes.
                assert_eq!(data.len(), frame.dlc as usize * 2, "dlc/data: {}", line);
            } else {
                // Deliberately non-conforming so `sgate sim` counts it dropped.
                assert_eq!(data.len(), MAX_DLC * 2, "clamped data: {}", line);
                assert!(frame.is_malformed());
            }
        }
    }

    #[test]
    fn benign_frames_always_conform() {
        for profile in [
            Profile::Mix,
            Profile::Spoof,
            Profile::Flood,
            Profile::Malformed,
        ] {
            for frame in generate(profile, 31, 200) {
                if frame.benign {
                    assert!(!frame.is_malformed());
                    assert!(frame.dlc as usize <= MAX_DLC);
                }
            }
        }
    }

    #[test]
    fn mix_has_a_meaningful_benign_share() {
        let frames = generate(Profile::Mix, 11, 500);
        let benign = frames.iter().filter(|f| f.benign && !f.is_malformed()).count();
        assert!(
            benign > 100,
            "mix should be ~40% benign, got {} of {}",
            benign,
            frames.len()
        );
        let malformed = frames.iter().filter(|f| f.is_malformed()).count();
        assert!(malformed > 50, "mix should contain malformed frames");
        // ... and the safe frames must really be safe for the sample policy.
        for frame in frames.iter().filter(|f| f.benign && !f.is_malformed()) {
            if frame.can_id == CAN_ID_STEERING {
                let torque = u16::from_le_bytes([frame.data[0], frame.data[1]]) as i64;
                assert!(torque < STEER_TORQUE_LIMIT, "benign frame torque {}", torque);
                assert_eq!(frame.dlc, 8);
            }
        }
    }

    #[test]
    fn spoof_profile_exceeds_the_torque_limit() {
        let frames = generate(Profile::Spoof, 5, 200);
        let over = frames
            .iter()
            .filter(|f| {
                f.can_id == CAN_ID_STEERING
                    && u16::from_le_bytes([f.data[0], f.data[1]]) as i64 > STEER_TORQUE_LIMIT
            })
            .count();
        assert!(over > 20, "spoof should inject over-torque frames, got {}", over);
        assert!(frames.iter().any(|f| f.can_id == CAN_ID_SPOOF));
        assert!(
            frames.iter().any(|f| ![
                CAN_ID_STEERING,
                CAN_ID_THROTTLE,
                CAN_ID_TELEMETRY,
                CAN_ID_SPOOF
            ]
            .contains(&f.can_id)),
            "spoof should also hit unknown ids"
        );
    }

    #[test]
    fn flood_profile_hits_one_id_with_ascending_seq() {
        let frames = generate(Profile::Flood, 9, 100);
        let id = frames[0].can_id;
        assert!(frames.iter().all(|f| f.can_id == id), "flood must stay on one id");
        for pair in frames.windows(2) {
            assert_eq!(pair[1].seq, pair[0].seq.wrapping_add(1));
        }
    }

    #[test]
    fn malformed_profile_covers_every_malformation() {
        let frames = generate(Profile::Malformed, 13, 400);
        assert!(
            frames.iter().any(|f| f.dlc as usize > MAX_DLC),
            "no dlc>8 frame"
        );
        assert!(
            frames.iter().any(|f| f.can_id > 0x1fff_ffff),
            "no id-overflow frame"
        );
        assert!(
            frames
                .iter()
                .any(|f| f.flags & 0x02 != 0 && f.dlc > 0),
            "no RTR-with-payload frame"
        );
        assert!(
            frames.iter().any(|f| f.can_id == 0xffff_ffff),
            "no all-ones id frame"
        );
        // 0x1FFF_FFFF alone is legal; it is only malformed together with an
        // out-of-range dlc.
        assert!(!Frame {
            port: INGRESS_CHASSIS,
            can_id: 0x1fff_ffff,
            dlc: 8,
            flags: 0,
            seq: 0,
            data: [0; 8],
            benign: false,
        }
        .is_malformed());
        assert!(frames.iter().all(|f| f.is_malformed()));
        // Malformed frames still serialize to the contract's line shape, with
        // `data` clamped to the 8 bytes the frame context can carry.
        for frame in &frames {
            let line = frame.to_json();
            let data = line.split("\"data\":\"").nth(1).unwrap();
            let data = data.trim_end_matches("\"}");
            let want = (frame.dlc as usize).min(MAX_DLC) * 2;
            assert_eq!(data.len(), want, "clamped data length: {}", line);
        }
    }

    #[test]
    fn summary_counts_are_consistent() {
        let frames = generate(Profile::Mix, 21, 60);
        let line = summary(Profile::Mix, 21, &frames);
        assert!(line.starts_with("GENERATED n=60 profile=mix seed=21 "));
        let benign: usize = line
            .split("benign=")
            .nth(1)
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(benign, frames.iter().filter(|f| f.benign).count());
    }

    #[test]
    fn malformed_frame_classification() {
        let ok = Frame {
            port: INGRESS_CHASSIS,
            can_id: 0x120,
            dlc: 8,
            flags: 0,
            seq: 0,
            data: [0; 8],
            benign: true,
        };
        assert!(!ok.is_malformed());
        for bad in [
            Frame { dlc: 9, ..ok },
            Frame {
                can_id: 0x2000_0000,
                ..ok
            },
            Frame { flags: 0x02, ..ok },
            Frame { flags: 0x04, ..ok },
        ] {
            assert!(bad.is_malformed());
        }
        // RTR with no payload is legal.
        assert!(!Frame { flags: 0x02, dlc: 0, ..ok }.is_malformed());
    }

    #[test]
    fn id_space_constants() {
        assert_eq!(CAN_ID_SPOOF, 0x7ff);
        assert_eq!(MAX_DLC, 8);
    }
}
