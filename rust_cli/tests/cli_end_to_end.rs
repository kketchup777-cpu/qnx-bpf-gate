//! End-to-end tests for the host CLI: the same flow the acceptance run uses,
//! driven through the library API so failures point at the right layer.
//!
//! SPDX-License-Identifier: Apache-2.0
//!
//! These deliberately re-check the cross-layer properties the unit tests cannot:
//! a spec compiled here must load, verify, execute and seal, and the telemetry
//! that a *gateway* would emit for it must parse back through `view`.

use sealed_gate_cli::attack::{self, Profile};
use sealed_gate_cli::bpf::{self, Loaded, ProgramSpec};
use sealed_gate_cli::crypto::{ed25519, sha256};
use sealed_gate_cli::seal;
use sealed_gate_cli::spec;
use sealed_gate_cli::verifier;
use sealed_gate_cli::view;
use sealed_gate_cli::vm::CanFrame;

/// Compile the CONTRACTS §8 sample all the way to a loaded program.
fn sample_program() -> (spec::Spec, ProgramSpec, Loaded, Vec<u8>) {
    let parsed = spec::parse(spec::SAMPLE_SPEC).expect("sample spec parses");
    let digest = sha256::sha256(spec::SAMPLE_SPEC.as_bytes());
    let program = spec::compile(&parsed, digest);
    let blob = bpf::build(&program);
    let loaded = bpf::load(&blob).expect("blob loads");
    (parsed, program, loaded, blob)
}

fn frame(can_id: u32, dlc: u8, data: [u8; 8]) -> CanFrame {
    CanFrame {
        can_id,
        dlc,
        flags: 0,
        seq: 1,
        data,
    }
}

/// Cumulative gateway counters, as the wire format carries them.
#[derive(Default, Clone, Copy)]
struct Counters {
    accepted: u64,
    blocked: u64,
    dropped: u64,
    faults: u64,
}

/// Render one CONTRACTS §6 telemetry line for a frame/result pair.
fn telemetry_line(
    frame: &CanFrame,
    result: &sealed_gate_cli::vm::VmResult,
    c: Counters,
    policy32: u32,
) -> String {
    std::format!(
        "{{\"v\":1,\"cid\":{},\"dlc\":{},\"verdict\":{},\"rule\":{},\"insn\":{},\
\"policy\":{},\"gen\":1,\"accepted\":{},\"blocked\":{},\"dropped\":{},\"faults\":{},\
\"tamper\":0,\"latched\":0,\"runs\":1,\"panics\":0}}",
        frame.can_id,
        frame.dlc,
        result.verdict,
        result.rule,
        result.insn_used,
        policy32,
        c.accepted,
        c.blocked,
        c.dropped,
        c.faults
    )
}

#[test]
fn compile_verify_seal_roundtrip() {
    let (_parsed, program, loaded, blob) = sample_program();

    // The verifier accepts what the compiler emits.
    let report = verifier::verify(&loaded).expect("verifier accepts the sample");
    assert_eq!(report.insn_count, program.insns.len());
    assert!(report.frame_reads >= 1, "grant rule needs a frame read");

    // Seal it, then open it with the matching public key.
    let seed = [0x5au8; 32];
    let blobs = [[0x11u8; 32], [0x22u8; 32], [0x33u8; 32]];
    let sealed = seal::seal(&blob, &seed, &blobs).expect("seals");
    let pubkey = ed25519::public_key(&seed);
    let opened = seal::open(&pubkey, &sealed).expect("opens");

    assert_eq!(opened.payload, blob);
    assert_eq!(opened.header.payload_len as usize, blob.len());
    assert_eq!(opened.header.blobs_len as usize, seal::layout::BLOBS_LEN);
    assert_eq!(sealed.len(), seal::layout::PAYLOAD_OFF + blob.len());

    // The payload that came out of the envelope must still load and verify.
    let reloaded = bpf::load(&opened.payload).expect("payload reloads");
    verifier::verify(&reloaded).expect("payload re-verifies");
    assert_eq!(reloaded.header.insn_count as usize, program.insns.len());
}

#[test]
fn policy_gates_real_frames_correctly() {
    let (_parsed, _program, loaded, _blob) = sample_program();

    // Over-torque steering: blocked.
    let mut hot = [0u8; 8];
    hot[0] = 0xd1;
    hot[1] = 0x07; // 2001
    let over_torque = frame(0x120, 8, hot);
    let result = loaded.exec(&over_torque);
    assert_eq!(result.verdict, bpf::VERDICT_BLOCK);
    assert_eq!(result.fault_code, 0);

    // Short steering frame: blocked by the dlc guard.
    let result = loaded.exec(&frame(0x120, 4, hot));
    assert_eq!(result.verdict, bpf::VERDICT_BLOCK);

    // Unknown id: blocked by the class rule.
    let result = loaded.exec(&frame(0x321, 8, hot));
    assert_eq!(result.verdict, bpf::VERDICT_BLOCK);

    // The §8 sample blocks everything by construction (default block, four
    // block rules), so no frame passes. Assert that explicitly: it is the
    // policy's intent, not a bug, and a demo that expects accepts needs the
    // pass-rule variant.
    let mut safe = [0u8; 8];
    safe[0] = 10;
    assert_eq!(loaded.exec(&frame(0x120, 8, safe)).verdict, bpf::VERDICT_BLOCK);

    // Execution is deterministic and stays within budget.
    let first = loaded.exec(&over_torque);
    for _ in 0..8 {
        let again = loaded.exec(&over_torque);
        assert_eq!(again, first, "execution is not deterministic");
        assert!(again.insn_used <= loaded.header.budget);
    }
}

#[test]
fn telemetry_from_a_simulated_run_parses_back() {
    // `SAMPLE_SPEC` blocks everything by design, so a pass/block split needs
    // the variant that carries explicit `action=pass` rules.
    let parsed = spec::parse(spec::SAMPLE_SPEC_PASS).expect("pass spec parses");
    let program = spec::compile(&parsed, sha256::sha256(spec::SAMPLE_SPEC_PASS.as_bytes()));
    let blob = bpf::build(&program);
    let loaded = bpf::load(&blob).expect("pass policy loads");
    verifier::verify(&loaded).expect("pass policy verifies");
    let policy32 = bpf::policy_hash32(&loaded.insns);

    let mut counters = Counters::default();
    let mut lines = String::new();
    let frames = attack::generate(Profile::Mix, 7, 50);

    for gen_frame in &frames {
        let can = CanFrame {
            can_id: gen_frame.can_id,
            dlc: gen_frame.dlc,
            flags: gen_frame.flags,
            seq: gen_frame.seq,
            data: gen_frame.data,
        };
        // CONTRACTS §7: a frame line that violates the format is `dropped`
        // before the VM runs, never counted as a pass.
        let result = if gen_frame.is_malformed() {
            counters.dropped += 1;
            sealed_gate_cli::vm::VmResult {
                verdict: bpf::VERDICT_FAULT,
                rule: 0,
                insn_used: 0,
                fault_code: 1,
            }
        } else {
            let result = loaded.exec(&CanFrame {
                dlc: gen_frame.dlc.min(8),
                ..can
            });
            match result.verdict {
                bpf::VERDICT_PASS => counters.accepted += 1,
                bpf::VERDICT_BLOCK => counters.blocked += 1,
                _ => counters.faults += 1,
            }
            result
        };
        lines.push_str(&telemetry_line(&can, &result, counters, policy32));
        lines.push('\n');
    }

    // Every line must parse...
    let mut summary = view::Summary::new();
    for (idx, line) in lines.lines().enumerate() {
        match view::parse_line(line, idx + 1) {
            Ok(record) => summary.push(&record),
            Err(e) => panic!("line {} did not parse: {} ({})", idx + 1, e, line),
        }
    }
    assert_eq!(summary.frames, 50);
    assert_eq!(summary.bad_lines, 0);

    // ... and the counters must match what we tracked while emitting.
    assert_eq!(summary.accepted, counters.accepted);
    assert_eq!(summary.blocked, counters.blocked);
    assert_eq!(summary.dropped, counters.dropped);
    assert_eq!(summary.faults, counters.faults);
    assert_eq!(
        summary.accepted + summary.blocked + summary.dropped + summary.faults,
        summary.frames,
        "every frame must land in exactly one counter"
    );
    // The mix must produce a real split, not "everything one way".
    assert!(summary.accepted > 0, "no accepted frames: {}", summary.accepted);
    assert!(summary.dropped > 0, "no dropped frames: {}", summary.dropped);

    // The JSON report must be stable and complete.
    let json = summary.to_json();
    assert_eq!(json, summary.to_json());
    for key in ["\"frames\":50", "\"per_rule\":", "\"verdicts\":"] {
        assert!(json.contains(key), "missing {} in {}", key, json);
    }

    // The table must have fixed-width rows matching its header.
    let first = view::parse_line(lines.lines().next().unwrap(), 1).unwrap();
    assert_eq!(summary.row(1, &first).len(), view::Summary::header().len());
}

#[test]
fn attack_frames_are_stable_and_well_formed() {
    let a = attack::render(Profile::Mix, 7, 50);
    let b = attack::render(Profile::Mix, 7, 50);
    assert_eq!(a, b);
    assert_eq!(a.lines().count(), 50);

    // Every non-malformed frame must be a shape `sgate sim` would accept.
    let frames = attack::generate(Profile::Mix, 7, 50);
    for f in frames.iter().filter(|f| !f.is_malformed()) {
        let line = f.to_json();
        let data = line
            .split("\"data\":\"")
            .nth(1)
            .and_then(|s| s.strip_suffix("\"}"))
            .expect("data field");
        assert_eq!(data.len(), f.dlc as usize * 2);
        assert!(data.chars().all(|c| c.is_ascii_hexdigit() && !c.is_uppercase()));
    }
}

#[test]
fn spec_errors_are_reported_not_ignored() {
    // CONTRACTS §8 rejection list.
    let bad_specs = [
        // unknown key
        "rule a id=0x1 field=dlc op=ne value=8 action=block extra=1",
        // duplicate rule name
        "rule a id=0x1 field=dlc op=ne value=8 action=block\nrule a id=0x2 field=dlc op=ne value=8 action=block",
        // budget out of range
        "budget 0\nrule a id=0x1 field=dlc op=ne value=8 action=block",
        "budget 4097\nrule a id=0x1 field=dlc op=ne value=8 action=block",
        // field offset out of range
        "rule a id=0x1 field=u8@8 op=ne value=1 action=block",
        "rule a id=0x1 field=u32@5 op=ne value=1 action=block",
        // empty rule list
        "name only_default\nbudget 64\ndefault block\n",
    ];
    for text in bad_specs {
        assert!(
            spec::parse(text).is_err(),
            "spec should have been rejected:\n{}",
            text
        );
    }
}

/// The repository's own reference policies must compile, verify, and then gate
/// representative frames the way their own comments say they do.
///
/// This is the check that caught the `unknown_id` helper reading a register
/// instead of the frame context: a policy that compiles and verifies can still
/// be wrong at runtime, and only running real frames through it proves the
/// compiler emitted the intended comparison.
#[test]
fn reference_policies_gate_frames_as_documented() {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..");
    let policies = root.join("dbc/policies");

    // (policy file, frame, expected verdict, why)
    struct Case {
        policy: &'static str,
        label: &'static str,
        can_id: u32,
        dlc: u8,
        data: [u8; 8],
        want: u32,
        /// C7: the port these frames arrive on. steer_guard now requires the
        /// chassis port for 0x120, so this table has to say which port it is
        /// testing -- otherwise it silently tests the unbound case, where the
        /// correct answer is BLOCK for every steering frame.
        ingress: u32,
    }

    let mut data_in_range = [0u8; 8];
    data_in_range[0] = 0x64; // 100 counts
    let mut over_torque = [0u8; 8];
    over_torque[0] = 0xd1;
    over_torque[1] = 0x07; // 2001 counts
    let mut throttle_ok = [0u8; 8];
    throttle_ok[0] = 200;
    let mut throttle_over = [0u8; 8];
    throttle_over[0] = 251;

    let cases = [
        // steer_guard: default pass, five block rules. C7 added the source
        // identity rule, so a steering frame is only PASSable from the chassis
        // port -- the ingress field below is what makes that explicit.
        Case { policy: "steer_guard.spec", label: "steering in range", can_id: 0x120, dlc: 8, data: data_in_range, want: bpf::VERDICT_PASS, ingress: bpf::INGRESS_CHASSIS },
        Case { policy: "steer_guard.spec", label: "steering over torque", can_id: 0x120, dlc: 8, data: over_torque, want: bpf::VERDICT_BLOCK, ingress: bpf::INGRESS_CHASSIS },
        Case { policy: "steer_guard.spec", label: "steering short dlc", can_id: 0x120, dlc: 4, data: data_in_range, want: bpf::VERDICT_BLOCK, ingress: bpf::INGRESS_CHASSIS },
        // C7 headline: byte-identical frame, wrong port -> BLOCK.
        Case { policy: "steer_guard.spec", label: "steering from infotainment", can_id: 0x120, dlc: 8, data: data_in_range, want: bpf::VERDICT_BLOCK, ingress: bpf::INGRESS_INFOTAINMENT },
        Case { policy: "steer_guard.spec", label: "steering unbound", can_id: 0x120, dlc: 8, data: data_in_range, want: bpf::VERDICT_BLOCK, ingress: bpf::INGRESS_UNBOUND },
        Case { policy: "steer_guard.spec", label: "throttle in range", can_id: 0x130, dlc: 8, data: throttle_ok, want: bpf::VERDICT_PASS, ingress: bpf::INGRESS_CHASSIS },
        Case { policy: "steer_guard.spec", label: "throttle over range", can_id: 0x130, dlc: 8, data: throttle_over, want: bpf::VERDICT_BLOCK, ingress: bpf::INGRESS_CHASSIS },
        Case { policy: "steer_guard.spec", label: "unknown id", can_id: 0x7ff, dlc: 8, data: data_in_range, want: bpf::VERDICT_BLOCK, ingress: bpf::INGRESS_CHASSIS },
        // actuator_lockdown: default block; only telemetry with dlc <= 8 passes.
        Case { policy: "actuator_lockdown.spec", label: "telemetry passes", can_id: 0x1a0, dlc: 8, data: data_in_range, want: bpf::VERDICT_PASS, ingress: bpf::INGRESS_UNBOUND },
        Case { policy: "actuator_lockdown.spec", label: "steering locked down", can_id: 0x120, dlc: 8, data: data_in_range, want: bpf::VERDICT_BLOCK, ingress: bpf::INGRESS_CHASSIS },
        Case { policy: "actuator_lockdown.spec", label: "throttle locked down", can_id: 0x130, dlc: 8, data: throttle_ok, want: bpf::VERDICT_BLOCK, ingress: bpf::INGRESS_CHASSIS },
    ];

    let mut by_policy: std::collections::BTreeMap<&str, Loaded> = std::collections::BTreeMap::new();
    for case in &cases {
        let loaded = by_policy.entry(case.policy).or_insert_with(|| {
            let path = policies.join(case.policy);
            let text = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("read {}: {}", path.display(), e));
            let parsed = spec::parse(&text)
                .unwrap_or_else(|e| panic!("{} did not parse: {}", case.policy, e));
            let program = spec::compile(&parsed, sha256::sha256(text.as_bytes()));
            let blob = bpf::build(&program);
            let loaded = bpf::load(&blob)
                .unwrap_or_else(|(s, d)| panic!("{} did not load: {} {}", case.policy, s.name(), d));
            verifier::verify(&loaded)
                .unwrap_or_else(|e| panic!("{} did not verify: {}", case.policy, e));
            loaded
        });

        let frame = CanFrame {
            can_id: case.can_id,
            dlc: case.dlc,
            flags: 0,
            seq: 1,
            data: case.data,
        };
        let result = loaded.exec_from(&frame, case.ingress);
        assert_eq!(result.fault_code, 0, "{} / {}: faulted", case.policy, case.label);
        assert_eq!(
            result.verdict, case.want,
            "{} / {}: verdict {} ({}), want {} ({})",
            case.policy,
            case.label,
            result.verdict,
            sealed_gate_cli::vm::verdict_name(result.verdict),
            case.want,
            sealed_gate_cli::vm::verdict_name(case.want)
        );
    }
}
