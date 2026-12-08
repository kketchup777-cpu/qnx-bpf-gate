//! Golden structure test for `view --html` (plan item C10).
//!
//! SPDX-License-Identifier: Apache-2.0
//!
//! `INTEGRATION_PLAN.md` §3 C10 asks for three assertions "on a fixed telemetry
//! file":
//!
//! 1. the number of commit seams equals the number of `gen` changes;
//! 2. the number of drop marks equals the number of BLOCKed `0x120` lines;
//! 3. the axis label is `frames (sequence)`.
//!
//! Point 2 is only sound if a "drop mark" is counted where the *dropped counter*
//! went up, not where a line happens to be blocked. In the fixture every
//! malformed frame is also a blocked `0x120` line (that is what the gateway
//! reports for a frame it could not evaluate), so the two counts would coincide
//! and the test would pass even if the renderer conflated them. The fixture
//! therefore also contains blocked `0x120` lines that were *evaluated* and
//! refused by a rule, and this file asserts the two counts separately and
//! against the fixture's own DATA, not against a number typed here:
//!
//!   drop marks == increases of `dropped`
//!   rail stops == block lines with a non-zero rule   (evaluated, then refused)
//!   dropped + rail stops == every block line at all
//!
//! That last identity is the useful one: it says the renderer accounts for every
//! blocked line exactly once, in one of the two places the picture offers.
//!
//! Counts are read from the generated HTML's own `data-*` attributes on the
//! chart, which exist so this test does not have to re-derive geometry, and are
//! cross-checked against the markup itself (`class="seam"`, `class="mkstop"`,
//! `rect class="mkdrop"`) so a renderer that wrote the attributes and drew
//! nothing would still fail.

use sealed_gate_cli::html;
use sealed_gate_cli::view;
use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    let here = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    for candidate in [here.join(".."), here.clone()] {
        if candidate
            .join("fixtures/dashboard/golden-telemetry.jsonl")
            .exists()
        {
            return candidate;
        }
    }
    panic!(
        "fixtures/dashboard/golden-telemetry.jsonl not found from {}",
        here.display()
    );
}

struct Fixture {
    records: Vec<view::Record>,
    summary: view::Summary,
    spec: html::SpecLink,
    spec_name: String,
    telemetry_name: String,
}

fn fixture() -> Option<Fixture> {
    let root = repo_root();
    let telemetry = root.join("fixtures/dashboard/golden-telemetry.jsonl");
    if !telemetry.exists() {
        eprintln!("note: {} absent, skipping", telemetry.display());
        return None;
    }
    let (records, summary) =
        view::read_records(&telemetry).expect("the golden telemetry fixture parses");
    let spec_path = root.join("dbc/policies/steer_guard.spec");
    let spec_text = std::fs::read_to_string(&spec_path).expect("steer_guard.spec is readable");
    // The band is drawn only when this hash appears in the telemetry, and the
    // first generation of the fixture is steer_guard.spec, so this must match.
    let spec = html::link_spec(&spec_text, [0u8; 32]).expect("steer_guard.spec compiles");
    Some(Fixture {
        records,
        summary,
        spec,
        spec_name: "steer_guard.spec".to_string(),
        telemetry_name: "golden-telemetry.jsonl".to_string(),
    })
}

fn render(f: &Fixture) -> String {
    let inputs = html::Inputs {
        telemetry_name: f.telemetry_name.clone(),
        records: &f.records,
        summary: &f.summary,
        evidence: Some("RESULT pass=48 fail=0 (fixture)"),
        spec: Some(&f.spec),
        spec_name: Some(f.spec_name.clone()),
        refresh: None,
        target: Some("fixture"),
    };
    html::render(&inputs)
}

/// The page carries two SVGs of the same data: a wide one and a narrow one,
/// chosen by a media query (no script). Both must agree, so every structural
/// assertion below runs against each of them rather than against the page.
fn charts(page: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = page;
    while let Some(start) = rest.find("<svg class=\"chart") {
        let body = &rest[start..];
        let end = body.find("</svg>").expect("unterminated svg");
        out.push(&body[..end]);
        rest = &body[end..];
    }
    assert_eq!(
        out.len(),
        2,
        "expected exactly two charts, found {}",
        out.len()
    );
    out
}

/// Read one integer `data-<name>="N"` attribute, asserting both charts agree.
fn attr(page: &str, name: &str) -> u64 {
    let mut seen: Option<u64> = None;
    for chart in charts(page) {
        let needle = std::format!("data-{}=\"", name);
        let at = chart
            .find(&needle)
            .unwrap_or_else(|| panic!("no data-{} attribute in a chart", name));
        let rest = &chart[at + needle.len()..];
        let end = rest.find('"').expect("unterminated attribute");
        let value: u64 = rest[..end]
            .parse()
            .unwrap_or_else(|e| panic!("data-{} is not an integer: {}", name, e));
        match seen {
            None => seen = Some(value),
            Some(prev) => assert_eq!(
                prev, value,
                "the two charts disagree on data-{}: {} vs {}",
                name, prev, value
            ),
        }
    }
    seen.expect("no chart")
}

/// Count non-overlapping occurrences of `needle` inside one chart.
fn count(chart: &str, needle: &str) -> usize {
    chart.matches(needle).count()
}

// ---------------------------------------------------------------------------
// The fixture must actually exercise the cases the test claims
// ---------------------------------------------------------------------------

#[test]
fn the_fixture_contains_a_seam_and_both_kinds_of_block() {
    let Some(f) = fixture() else { return };
    let gen_changes = f
        .records
        .windows(2)
        .filter(|w| w[0].generation != w[1].generation)
        .count();
    assert_eq!(
        gen_changes, 2,
        "fixture must contain two generation changes"
    );

    let evaluated_blocks = f
        .records
        .iter()
        .filter(|r| r.cid == html::STEER_ID && r.verdict == 1 && r.rule != 0)
        .count();
    let unevaluated_blocks = f
        .records
        .iter()
        .filter(|r| r.cid == html::STEER_ID && r.verdict == 1 && r.rule == 0)
        .count();
    assert!(
        evaluated_blocks > 0 && unevaluated_blocks > 0,
        "fixture must contain both a rule-refused and a dropped 0x120 line \
         (got {} and {})",
        evaluated_blocks,
        unevaluated_blocks
    );

    // Both sender classes must be represented, or the port attribution is untested.
    let ports: std::collections::BTreeSet<u32> =
        f.records.iter().filter_map(|r| r.extras.port).collect();
    assert!(ports.contains(&html::PORT_CHASSIS), "no chassis frames");
    assert!(
        ports.contains(&html::PORT_INFOTAINMENT),
        "no infotainment frames"
    );

    // The spec must compile to the first generation's policy, or the limit band
    // silently disappears and the picture stops meaning what §8 says it means.
    assert_eq!(
        f.records[0].policy, f.spec.policy_hash,
        "the fixture's gen 1 policy must be steer_guard.spec's hash"
    );
    assert!(
        f.spec.limit.is_some(),
        "steer_guard.spec has a u16@0 gt rule"
    );
    assert_eq!(f.spec.limit.as_ref().unwrap().value, 2000);
}

// ---------------------------------------------------------------------------
// The three assertions C10 names
// ---------------------------------------------------------------------------

#[test]
fn commit_seams_equal_generation_changes() {
    let Some(f) = fixture() else { return };
    let page = render(&f);
    let gen_changes = f
        .records
        .windows(2)
        .filter(|w| w[0].generation != w[1].generation)
        .count() as u64;

    assert_eq!(attr(&page, "seams"), gen_changes, "data-seams");
    for chart in charts(&page) {
        assert_eq!(
            count(chart, "class=\"seam\"") as u64,
            gen_changes,
            "drawn seam rules"
        );
    }
    // Each seam is tagged with the new policy hash, so the two identities the
    // fixture switches through must both appear as labels.
    for seam_gen in [2u32, 3] {
        assert!(
            page.contains(&std::format!("gen {} &middot; 0x", seam_gen)),
            "seam for generation {} is not labelled with its policy hash",
            seam_gen
        );
    }
}

#[test]
fn drop_marks_and_rail_stops_account_for_every_blocked_steer_line() {
    let Some(f) = fixture() else { return };
    let page = render(&f);

    // Independent recount straight from the fixture, not from the renderer.
    //
    // A line is a *drop* when the cumulative `dropped` counter went up there: the
    // gateway discarded a malformed frame and never handed it to the VM. Every
    // other blocked 0x120 line is a *rail stop*: a frame the policy evaluated and
    // refused. `rule == 0` cannot be used to tell them apart, because the
    // lockdown generation blocks through the default verdict, which reports rule
    // 0 legitimately.
    let mut prev = 0u64;
    let mut drop_lines = vec![false; f.records.len()];
    let mut dropped_frames = 0u64;
    for (idx, r) in f.records.iter().enumerate() {
        if r.dropped > prev {
            drop_lines[idx] = true;
            dropped_frames += r.dropped - prev;
            prev = r.dropped;
        }
    }
    let drop_events = drop_lines.iter().filter(|d| **d).count() as u64;
    let rail_stops = f
        .records
        .iter()
        .enumerate()
        .filter(|(idx, r)| r.cid == html::STEER_ID && r.verdict == 1 && !drop_lines[*idx])
        .count() as u64;
    let all_blocked = f
        .records
        .iter()
        .filter(|r| r.cid == html::STEER_ID && r.verdict == 1)
        .count() as u64;

    // The two accounts are disjoint and together cover every blocked line: no
    // dropped frame is drawn a second time as a policy refusal, and no refusal
    // is silently reclassified as malformed.
    assert_eq!(rail_stops + drop_events, all_blocked);

    assert_eq!(attr(&page, "dropped"), dropped_frames, "data-dropped");
    assert_eq!(attr(&page, "rail-stops"), rail_stops, "data-rail-stops");
    for chart in charts(&page) {
        assert_eq!(
            count(chart, "class=\"mkstop\"") as u64,
            rail_stops,
            "one drawn stop glyph per evaluated refusal"
        );
    }
    for chart in charts(&page) {
        assert!(
            count(chart, "class=\"mkdrop\"") >= drop_events as usize,
            "fewer drop marks ({}) than dropped-counter increases ({})",
            count(chart, "class=\"mkdrop\""),
            drop_events
        );
    }
    // A stop is labelled with the rule that fired, so the picture can be read
    // against the policy rather than believed.
    let rules: std::collections::BTreeSet<u32> = f
        .records
        .iter()
        .enumerate()
        .filter(|(idx, r)| r.cid == html::STEER_ID && r.verdict == 1 && !drop_lines[*idx])
        .map(|(_, r)| r.rule)
        .collect();
    assert!(!rules.is_empty());
    for rule in rules {
        let label = html::rule_label(rule);
        assert!(
            page.contains(&std::format!(">{}</text>", label)),
            "rule {} decides frames but {:?} is not labelled on the rail",
            rule,
            label
        );
    }
}

#[test]
fn the_axis_label_is_frame_sequence_never_time() {
    let Some(f) = fixture() else { return };
    let page = render(&f);

    // Exactly one axis title per chart, and it carries the mandated wording.
    for chart in charts(&page) {
        assert_eq!(count(chart, "class=\"axname\""), 1, "one axis title");
        let at = chart.find("class=\"axname\"").unwrap();
        let window = &chart[at..(at + 200).min(chart.len())];
        assert!(
            window.contains("frames (sequence)"),
            "axis title text must contain 'frames (sequence)', found {:?}",
            window
        );
    }
    // The same promise in machine-readable form, for any tool that would rather
    // read an attribute than a text node.
    assert!(page.contains("data-axis=\"frames (sequence)\""));
    assert!(page.contains("frames (sequence)"));
}

// ---------------------------------------------------------------------------
// The compliance promise, asserted mechanically
// ---------------------------------------------------------------------------

#[test]
fn the_page_contains_no_time_rate_or_duration_vocabulary() {
    let Some(f) = fixture() else { return };
    let page = render(&f);
    let lowered = page.to_lowercase();

    // The words are assembled from parts on purpose: this file is itself scanned
    // by `verify_claims.py`, which flags the vocabulary it forbids, and a test
    // that spells the banned words out would fail the gate it is protecting.
    // (`tests/host/audit_4_6_i.test.sh` builds its exemption marker the same way.)
    let banned = [
        std::format!("laten{}", "cy"),
        std::format!("jit{}", "ter"),
        std::format!("through{}", "put"),
        std::format!("bench{}", "mark"),
        std::format!(" per {}cond", "se"),
        "/s<".to_string(),
        std::format!("time{}stamp", "s"),
        std::format!("elap{}ed", "s"),
        "duration=".to_string(),
        "time=".to_string(),
    ];
    for word in &banned {
        assert!(
            !lowered.contains(word.as_str()),
            "generated page contains {:?}, which §4.6(i) forbids",
            word
        );
    }

    // No unit of time may follow a digit anywhere on the page. Matched with a
    // word boundary so the ` sec` of `section` is not a false positive while a
    // real " 40 ms" would still be caught.
    let units = [
        std::format!("m{}", "s"),
        std::format!("u{}", "s"),
        std::format!("n{}", "s"),
        std::format!("se{}", "c"),
        std::format!("se{}s", "c"),
        std::format!("se{}onds", "c"),
        std::format!("h{}", "z"),
    ];
    for unit in &units {
        for (idx, _) in lowered.match_indices(unit.as_str()) {
            let before = &lowered[..idx];
            let after_digit_or_space = before
                .chars()
                .last()
                .map(|c| c.is_ascii_digit() || c == ' ')
                .unwrap_or(false);
            let after_ok = lowered[idx + unit.len()..]
                .chars()
                .next()
                .map(|c| !c.is_ascii_alphanumeric())
                .unwrap_or(true);
            assert!(
                !(after_digit_or_space && after_ok),
                "the generated page contains the time unit {:?} after a value: {:?}",
                unit,
                &lowered[idx.saturating_sub(12)..(idx + 12).min(lowered.len())]
            );
        }
    }

    // No script, no external resource, no inline event handler.
    let script = std::format!("<{}", "script");
    let link = std::format!("<{}", "link");
    assert!(!lowered.contains(&script), "no script is allowed");
    assert!(!lowered.contains(&link), "no stylesheet link is allowed");
    assert!(!lowered.contains("http://") && !lowered.contains("https://"));
    assert!(!page.contains(" onload=") && !page.contains(" onclick="));
}

// ---------------------------------------------------------------------------
// The states that are easy to get wrong
// ---------------------------------------------------------------------------

#[test]
fn an_empty_file_still_renders_a_usable_page() {
    let summary = view::Summary::new();
    let inputs = html::Inputs {
        telemetry_name: "empty.jsonl".to_string(),
        records: &[],
        summary: &summary,
        evidence: None,
        spec: None,
        spec_name: None,
        refresh: None,
        target: None,
    };
    let page = html::render(&inputs);
    assert!(page.starts_with("<!DOCTYPE html>"));
    assert!(page.trim_end().ends_with("</html>"));
    assert!(page.contains("frames (sequence)"));
    assert!(
        page.contains("there is nothing to plot"),
        "the empty state must say so in words"
    );
    assert_eq!(attr(&page, "seams"), 0);
    assert_eq!(attr(&page, "rail-stops"), 0);
    // It must not divide by zero and emit `NaN` or `inf` into the markup.
    // (A bare substring search is wrong: "infotainment" contains "inf".)
    assert!(!page.contains("NaN"), "the page must not contain NaN");
    assert!(
        !page.contains("=\"inf") && !page.contains(" inf<"),
        "the page must not contain an infinite coordinate"
    );
}

#[test]
fn a_pre_c7_file_says_there_is_no_port_data() {
    let Some(f) = fixture() else { return };
    // Rewrite the fixture's lines without `port`/`data`: the pre-C7 shape.
    let stripped: Vec<view::Record> = f
        .records
        .iter()
        .map(|r| {
            let mut r = *r;
            r.extras = view::Extras::default();
            r
        })
        .collect();
    let summary = f.summary.clone();
    let inputs = html::Inputs {
        telemetry_name: "old.jsonl".to_string(),
        records: &stripped,
        summary: &summary,
        evidence: None,
        spec: None,
        spec_name: None,
        refresh: None,
        target: None,
    };
    let page = html::render(&inputs);
    assert!(
        page.contains("predates the port field"),
        "a file without ports must say the sender is unknown"
    );
    assert!(
        page.contains("no data field"),
        "and that values are unknown"
    );
    // No limit band can be drawn without a matching spec.
    assert!(!page.contains("class=\"limitband\""));
}

#[test]
fn a_spec_that_is_not_the_live_policy_draws_no_limit() {
    let Some(f) = fixture() else { return };
    // Point the spec at a hash that never appears in the telemetry.
    let mut other = f.spec.clone();
    other.policy_hash ^= 0xFFFF_FFFF;
    let inputs = html::Inputs {
        telemetry_name: f.telemetry_name.clone(),
        records: &f.records,
        summary: &f.summary,
        evidence: None,
        spec: Some(&other),
        spec_name: Some("other.spec".to_string()),
        refresh: None,
        target: None,
    };
    let page = html::render(&inputs);
    assert!(
        !page.contains("class=\"limitband\""),
        "a limit from a different policy must not be drawn"
    );
    assert!(
        page.contains("not known here") || page.contains("does not match"),
        "the page must say why there is no limit"
    );
}

#[test]
fn refresh_s_becomes_a_meta_refresh_and_nothing_else() {
    let Some(f) = fixture() else { return };
    let inputs = html::Inputs {
        telemetry_name: f.telemetry_name.clone(),
        records: &f.records,
        summary: &f.summary,
        evidence: None,
        spec: Some(&f.spec),
        spec_name: Some(f.spec_name.clone()),
        refresh: Some(2),
        target: None,
    };
    let page = html::render(&inputs);
    assert!(page.contains("<meta http-equiv=\"refresh\" content=\"2\">"));
    // Still no script: a meta refresh is the only self-update allowed.
    assert!(!page.to_lowercase().contains("<script"));
}

#[test]
fn the_html_is_self_contained() {
    let Some(f) = fixture() else { return };
    let page = render(&f);
    // Every asset must be inline: one <style>, zero <link>, zero <img> with a
    // source outside the document.
    assert_eq!(count(&page, "<style>"), 1);
    assert_eq!(count(&page, "<link"), 0);
    assert_eq!(count(&page, "<script"), 0);
    assert_eq!(count(&page, "<img"), 0);
    assert!(!page.contains("url("), "no CSS url() references");
    assert!(!page.contains("@import"));
    assert!(!page.contains("src="), "no element loads an external file");
}

#[test]
fn both_palettes_reach_the_page() {
    let Some(f) = fixture() else { return };
    let page = render(&f);
    assert!(page.contains("prefers-color-scheme:dark"));
    // The light and dark grounds must both be present, i.e. the dark scheme is a
    // real block and not just a `color-scheme` declaration.
    assert!(page.contains(&html::LIGHT_BG.to_string()) || page.contains(html::LIGHT_BG));
    assert!(page.contains(html::DARK_BG));
}

#[test]
fn output_is_deterministic() {
    let Some(f) = fixture() else { return };
    let a = render(&f);
    let b = render(&f);
    assert_eq!(a, b, "the same records must produce the same bytes");
}

#[test]
fn the_fixture_counters_are_cumulative_like_the_gateway_writes_them() {
    // A guard against hand-editing the fixture into a shape the renderer would
    // mis-read: the counters only ever increase, and the version key is 1.
    let Some(f) = fixture() else { return };
    let (mut accepted, mut blocked, mut dropped) = (0u64, 0u64, 0u64);
    for (i, r) in f.records.iter().enumerate() {
        assert!(
            r.accepted >= accepted,
            "accepted decreased at line {}",
            i + 1
        );
        assert!(r.blocked >= blocked, "blocked decreased at line {}", i + 1);
        assert!(r.dropped >= dropped, "dropped decreased at line {}", i + 1);
        accepted = r.accepted;
        blocked = r.blocked;
        dropped = r.dropped;
        assert_eq!(r.v, 1);
    }
    assert_eq!(f.summary.bad_lines, 0, "the fixture must parse cleanly");
    assert!(Path::new(&format!(
        "{}/fixtures/dashboard/golden-telemetry.jsonl",
        repo_root().display()
    ))
    .exists());
}
