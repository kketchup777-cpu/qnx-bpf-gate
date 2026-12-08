//! `view --html`: one self-contained dashboard from a telemetry file.
//!
//! SPDX-License-Identifier: Apache-2.0
//!
//! The specification is `docs/ARCHITECTURE.md` §8. The output is
//! one file with no external asset of any kind — no web font, no script, no
//! image, no stylesheet link. That is the delivery constraint, not minimalism:
//! the page is rendered on a host that may have no network and opened on a
//! laptop that may have no network, often from a telemetry file pulled off the
//! target by copying the JSONL file over and rendering it here.
//!
//! # The rule this module exists to obey
//!
//! **x is telemetry line order, never time.** QNX licence §4.6(i) forbids
//! publishing a performance or functional evaluation of QNX-provided software,
//! and every frame here crosses QNX IPC, so a per-frame time would partly be a
//! time for `MsgSend`, the resource manager and the scheduler. The telemetry
//! format therefore has no timestamp (`ARCHITECTURE.md` §5.6), this renderer has
//! no clock to read, and the axis says `frames (sequence)`. That label is
//! asserted by a test, and `tests/host/audit_4_6_i.sh` is run over the generated
//! HTML itself.
//!
//! No rate, duration or resource figure appears either. Every number on the page
//! is a count of events, a policy hash, an instruction count or a configured
//! limit.
//!
//! # What is drawn
//!
//! One full-width SVG, roughly 2:1, then four cards as plain tables. The SVG has
//! three horizontal zones and no rotated text:
//!
//! ```text
//!   REQUESTED     ◇ port 2 (infotainment)   ● port 1 (chassis)
//!   ── limit ──────────────────────────────  dashed, from the --spec rule
//!   GATE          ╳ rule id                 a blocked request stops here
//!   DELIVERED     step line                 a passed request continues
//! ```

use crate::report::Object;
use crate::spec::{Action, CmpOp, Field, Spec};
use crate::view::{Record, Summary};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// CAN id of the steering torque request the picture is about.
pub const STEER_ID: u32 = 0x120;

/// Ingress port numbers from the ABI (`ARCHITECTURE.md` §5.1, helper 2).
pub const PORT_CHASSIS: u32 = 1;
pub const PORT_INFOTAINMENT: u32 = 2;
pub const PORT_UNBOUND: u32 = 0;

/// Vertical space between the request lane and the gate rail, in percent of the
/// drawn height. The lower lane starts the same distance below the rail, so the
/// rail glyphs never overlap either lane.
const GAP_PCT: f64 = 15.0;

/// Space reserved under the request lane for dropped (malformed) frames.
const DROP_BAND_PCT: f64 = 13.0;

/// Most marks drawn in the request lane. A million-line file must not produce a
/// 200 MB SVG, and a sampled picture that does not say so is a lie, so the page
/// states the stride when it samples.
const MAX_MARKS: usize = 1400;

/// Neither the record format nor the machine rendering it identifies the producer.
pub const DEFAULT_TARGET: &str = "source not specified";

/// How many blocked marks carry their rule id before the labels stop (the video
/// frame needs a handful of legible ones, not a wall of text).
const RULE_LABELS: usize = 3;

// ---------------------------------------------------------------------------
// Palette
// ---------------------------------------------------------------------------

/// The 4–6 named values the page is built from, in one place so the two schemes
/// cannot drift apart.
#[derive(Clone, Copy)]
struct Palette {
    bg: &'static str,
    panel: &'static str,
    ink: &'static str,
    muted: &'static str,
    rule: &'static str,
    slate: &'static str,
    amber: &'static str,
    signal: &'static str,
    band: &'static str,
}

/// Light ground, exposed for the tests that check both schemes reach the page.
pub const LIGHT_BG: &str = "#f4f2ee";

/// Dark ground, likewise.
pub const DARK_BG: &str = "#12151a";

/// Light: a lit room, a projector, and print.
const LIGHT: Palette = Palette {
    bg: LIGHT_BG,
    panel: "#fffdfa",
    ink: "#16181a",
    muted: "#61686e",
    rule: "#d5d1c9",
    slate: "#2f4653",
    amber: "#a3610c",
    signal: "#a3202a",
    band: "#e8e4dc",
};

/// Dark: the laptop of someone watching the video at night.
const DARK: Palette = Palette {
    bg: DARK_BG,
    panel: "#1a1f26",
    ink: "#e8e6e1",
    muted: "#9aa4ad",
    rule: "#333b44",
    slate: "#9dc0d2",
    amber: "#e0a03c",
    signal: "#e8626c",
    band: "#242b34",
};

// ---------------------------------------------------------------------------
// The contract link: which rule draws the limit, and is it the live policy?
// ---------------------------------------------------------------------------

/// The `field=u16@0 op=gt` block rule the limit band comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LimitRule {
    pub rule_name: String,
    /// 1-based rule index, i.e. the `rule` value telemetry reports.
    pub rule_index: u32,
    pub value: u32,
}

/// Find the steering-torque limit rule in a parsed spec.
///
/// The gate in `ARCHITECTURE.md` §8 is "the rule that blocks a `0x120` request
/// whose `u16@0` is over a limit", so that is what is looked for: the first
/// `action=block` rule with `field=u16@0`, `op=gt`, scoped either to `0x120` or
/// to any id. A spec without one gets no band, and the page says why rather than
/// drawing a limit nobody signed.
pub fn limit_rule(spec: &Spec) -> Option<LimitRule> {
    spec.rules
        .iter()
        .enumerate()
        .find(|(_, rule)| {
            rule.action == Action::Block
                && matches!(rule.field, Field::Data { width: 2, off: 0 })
                && rule.op == CmpOp::Gt
                && (rule.id.is_none() || rule.id == Some(STEER_ID))
                && rule.value >= 0
        })
        .map(|(idx, rule)| LimitRule {
            rule_name: rule.name.clone(),
            rule_index: idx as u32 + 1,
            value: rule.value as u32,
        })
}

/// A spec plus the policy hash it compiles to.
///
/// The band is drawn only when this hash equals a `policy` value in the
/// telemetry: a limit printed next to frames decided by a *different* policy
/// would be a claim about enforcement that nobody made.
#[derive(Clone, Debug)]
pub struct SpecLink {
    pub limit: Option<LimitRule>,
    pub policy_hash: u32,
    pub rule_count: usize,
    pub budget: u32,
    /// Instructions the verifier admitted. A count of our own interpreter's
    /// steps, not a duration.
    pub insn_count: u32,
}

/// Compile a spec and reduce it to what the page needs.
///
/// The program is built and verified here rather than trusted from the caller:
/// the hash printed next to the limit must be the hash of a program that the
/// verifier would actually admit, otherwise the card would vouch for something
/// the gate would refuse.
pub fn link_spec(spec_text: &str, initial_hash: [u8; 32]) -> Result<SpecLink, String> {
    let spec = crate::spec::parse(spec_text).map_err(|e| e.to_string())?;
    let program = crate::spec::compile(&spec, initial_hash);
    let loaded = crate::bpf::load(&crate::bpf::build(&program))
        .map_err(|(status, detail)| std::format!("{:?}: {}", status, detail))?;
    let report = crate::verifier::verify(&loaded).map_err(|e| e.to_string())?;
    Ok(SpecLink {
        limit: limit_rule(&spec),
        policy_hash: crate::bpf::policy_hash32(&program.insns),
        rule_count: spec.rules.len(),
        budget: loaded.header.budget,
        insn_count: report.insn_count as u32,
    })
}

// ---------------------------------------------------------------------------
// What the page is built from
// ---------------------------------------------------------------------------

/// Everything the renderer needs, assembled by the caller.
pub struct Inputs<'a> {
    /// Telemetry file name, printed in the header.
    pub telemetry_name: String,
    /// One record per parsed telemetry line, in file order.
    pub records: &'a [Record],
    /// Aggregate over the same records.
    pub summary: &'a Summary,
    /// An evidence line (the suite result this render belongs to), if given.
    pub evidence: Option<&'a str>,
    /// The `--spec` file, when one was given.
    pub spec: Option<&'a SpecLink>,
    /// Where the spec came from, for the card.
    pub spec_name: Option<String>,
    /// `--refresh-s`. A configured poll period the operator chose, never a
    /// measurement; `meta refresh` is the only self-update that needs no script.
    pub refresh: Option<u32>,
    /// Known provenance, if available. Never infer a source OS from a record.
    pub target: Option<&'a str>,
}

/// One drawn point in the request lane.
struct RequestMark {
    x: f64,
    value: u32,
    port: u32,
    verdict: u32,
    rule: u32,
}

/// One generation seam.
struct Seam {
    x: f64,
    gen: u32,
    policy: u32,
}

/// A line where the gateway's cumulative `dropped` counter increased, i.e. where
/// frames were discarded as malformed before the VM ever saw them.
struct DropMark {
    x: f64,
    port: u32,
    count: u64,
}

/// The reduced series the SVG is drawn from. Pure function of the records.
struct Series {
    requests: Vec<RequestMark>,
    delivered: Vec<(f64, u32)>,
    drops: Vec<DropMark>,
    seams: Vec<Seam>,
    /// Highest `u16@0` among the drawn requests.
    peak: u32,
    /// Top of the drawn range; always a multiple of 100 and never 0.
    scale_max: u32,
    /// True when the lane was sampled to stay inside `MAX_MARKS`.
    sampled: bool,
    stride: usize,
    /// Lines carrying a `port` key at all.
    lines_with_port: u64,
    /// Lines requesting the steer id that a rule decided, drawn or not.
    requests_total: u64,
    /// Lines where the dropped counter went up, i.e. how often the gateway
    /// discarded a malformed frame.
    drop_events: usize,
    /// Contiguous line ranges (in x units) that were decided by the spec's
    /// policy. The limit band is drawn only inside these: a policy that was
    /// replaced two generations ago does not govern the frames after its seam,
    /// and drawing its limit across the whole picture would say that it did.
    band_ranges: Vec<(f64, f64)>,
    /// The generation the spec's policy was active in, for the band's label.
    band_gen: Option<u32>,
    /// Requests whose `data` was absent or shorter than two bytes.
    value_missing: u64,
    /// Cumulative dropped frames over the whole file.
    dropped_total: u64,
    first_gen: u32,
    last_gen: u32,
    latched_lines: u64,
    fault_lines: u64,
}

impl Default for Series {
    fn default() -> Series {
        Series {
            requests: Vec::new(),
            delivered: Vec::new(),
            drops: Vec::new(),
            seams: Vec::new(),
            peak: 0,
            scale_max: 0,
            sampled: false,
            stride: 1,
            lines_with_port: 0,
            requests_total: 0,
            drop_events: 0,
            band_ranges: Vec::new(),
            band_gen: None,
            value_missing: 0,
            dropped_total: 0,
            first_gen: 0,
            last_gen: 0,
            latched_lines: 0,
            fault_lines: 0,
        }
    }
}

/// Fold records into the drawn series.
///
/// `plot_w` is passed in because a mark's x is its line's position on the axis,
/// and the axis is as wide as the SVG. Keeping the geometry here (rather than in
/// the writer) means the tests can assert positions without parsing SVG.
fn series(records: &[Record], scale_from_spec: Option<u32>, live_policy: Option<u32>) -> Series {
    // A denominator is needed even when nothing is plotted; 100 keeps the axis
    // sane and every division finite. (An empty file used to reach the drawing
    // code with 0 here and emit NaN coordinates.)
    let mut s = Series {
        scale_max: 100,
        ..Series::default()
    };
    if records.is_empty() {
        return s;
    }

    // A line where the cumulative `dropped` counter went up is a frame the
    // gateway discarded as malformed: it was never handed to the VM, so its
    // "block, rule 0" verdict is not a decision the policy took. Such a line is
    // drawn once, as a drop mark, and never again on the rail -- otherwise a
    // dropped frame would look like a refusal and the two counts could not be
    // reconciled.
    let mut is_drop = vec![false; records.len()];
    let mut prev_seen = 0u64;
    let mut drop_events = 0usize;
    for (idx, r) in records.iter().enumerate() {
        if r.dropped > prev_seen {
            is_drop[idx] = true;
            drop_events += 1;
        }
        prev_seen = r.dropped;
    }
    s.drop_events = drop_events;

    s.requests_total = records
        .iter()
        .enumerate()
        .filter(|(idx, r)| r.cid == STEER_ID && !is_drop[*idx])
        .count() as u64;
    s.stride = if s.requests_total as usize > MAX_MARKS {
        s.sampled = true;
        (s.requests_total as usize / MAX_MARKS) + 1
    } else {
        1
    };

    // x is the line's position as a fraction of the axis, not a pixel: the same
    // Series is drawn at two sizes, so the geometry has to be resolution-free.
    // A seam's position is therefore still the line's position.
    let n = records.len() as f64;
    let x_of = |line: u64| line as f64 / n;

    let mut prev_gen: Option<u32> = None;
    let mut prev_dropped = 0u64;
    let mut seen_request = 0usize;

    for (idx, r) in records.iter().enumerate() {
        let line = idx as u64 + 1;
        if r.extras.port.is_some() {
            s.lines_with_port += 1;
        }
        if r.latched != 0 {
            s.latched_lines += 1;
        }
        if r.verdict == 2 {
            s.fault_lines += 1;
        }

        match prev_gen {
            None => s.first_gen = r.generation,
            Some(prev) if r.generation != prev => s.seams.push(Seam {
                x: x_of(line),
                gen: r.generation,
                policy: r.policy,
            }),
            Some(_) => {}
        }
        prev_gen = Some(r.generation);
        s.last_gen = r.generation;

        // `dropped` is cumulative, so a *drop* is an increase, not a non-zero
        // value: otherwise every line after the first malformed frame would be
        // drawn as one.
        if r.dropped > prev_dropped {
            s.drops.push(DropMark {
                x: x_of(line),
                port: r.extras.port.unwrap_or(PORT_UNBOUND),
                count: r.dropped - prev_dropped,
            });
            s.dropped_total = r.dropped;
        }
        prev_dropped = r.dropped;

        if r.cid != STEER_ID || is_drop[idx] {
            continue;
        }
        seen_request += 1;
        if s.stride > 1 && seen_request % s.stride != 0 {
            continue;
        }
        let value = match r.value_u16_at_0() {
            Some(v) => v,
            None => {
                s.value_missing += 1;
                continue;
            }
        };
        s.peak = s.peak.max(value);
        let port = r.extras.port.unwrap_or(PORT_UNBOUND);
        if r.verdict == 0 {
            s.delivered.push((x_of(line), value));
        }
        s.requests.push(RequestMark {
            x: x_of(line),
            value,
            port,
            verdict: r.verdict,
            rule: r.rule,
        });
    }

    s.scale_max = match scale_from_spec {
        // The limit sits near the top with a little air above it, which is what
        // makes "over the limit" read as a small dangerous strip rather than as
        // half the picture. Traffic that really did go higher still sets the top.
        Some(limit) => {
            let head = limit + (limit.max(100) / 10);
            round_up_to_100(head.max(s.peak + 40))
        }
        None => round_up_to_100((s.peak + 40).max(400)),
    };
    if s.scale_max == 0 {
        s.scale_max = 100;
    }

    // Where did the spec's policy actually decide frames?
    if let Some(target) = live_policy {
        let mut run_start: Option<usize> = None;
        for (idx, r) in records.iter().enumerate() {
            let matches = r.policy == target;
            if matches && s.band_gen.is_none() {
                s.band_gen = Some(r.generation);
            }
            match (matches, run_start) {
                (true, None) => run_start = Some(idx),
                (false, Some(start)) => {
                    push_range(&mut s, records.len(), start, idx);
                    run_start = None;
                }
                _ => {}
            }
        }
        if let Some(start) = run_start {
            push_range(&mut s, records.len(), start, records.len());
        }
    }
    s
}

/// Record one contiguous range of lines a single policy decided.
/// Record one contiguous range of lines a single policy decided, as fractions.
fn push_range(s: &mut Series, total: usize, start: usize, end: usize) {
    let n = total as f64;
    let x0 = start as f64 / n;
    let x1 = end as f64 / n;
    if x1 > x0 {
        s.band_ranges.push((x0, x1));
    }
}

fn round_up_to_100(v: u32) -> u32 {
    (((v + 99) / 100) * 100).max(100)
}

// ---------------------------------------------------------------------------
// HTML
// ---------------------------------------------------------------------------

/// Escape text for HTML body and attribute contexts.
///
/// `crate::sbom::json_escape` is for JSON and leaves `<` alone, so it is not
/// enough here: a telemetry path or a spec name containing `<` must not become
/// markup.
pub fn esc(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

/// How a stop's rule id is shown to a reader.
///
/// `rule 0` means "no rule fired, the policy's default verdict decided", which is
/// exactly what the lockdown generation does. Printing `rule 0` is accurate but
/// reads like a numbering bug, so it is spelled out.
pub fn rule_label(rule: u32) -> String {
    if rule == 0 {
        "default verdict".to_string()
    } else {
        std::format!("rule {}", rule)
    }
}

/// `0x` plus eight lowercase hex digits, the form `sg_policy_info_t` reports.
pub fn hash_text(hash: u32) -> String {
    std::format!("0x{:08x}", hash)
}

/// What the limit band resolved to, if anything.
enum Band<'a> {
    /// The spec compiles to the policy these frames were decided by.
    Known(&'a SpecLink, &'a LimitRule),
    /// A spec was given but it is not this policy. Drawing its limit would lie.
    OtherPolicy(&'a SpecLink),
    /// The supplied policy matches but does not define a steering limit.
    NoLimit,
    /// No spec at all.
    NoSpec,
}

/// The policy hash the spec compiles to, when the band may be drawn at all.
fn live_policy(band: &Band) -> Option<u32> {
    match band {
        Band::Known(link, _) => Some(link.policy_hash),
        _ => None,
    }
}

fn band<'a>(input: &'a Inputs) -> Band<'a> {
    match input.spec {
        None => Band::NoSpec,
        Some(link) => {
            let matches = input.records.iter().any(|r| r.policy == link.policy_hash);
            match (matches, link.limit.as_ref()) {
                (true, Some(limit)) => Band::Known(link, limit),
                (true, None) => Band::NoLimit,
                (false, _) => Band::OtherPolicy(link),
            }
        }
    }
}

/// Render the whole page.
pub fn render(input: &Inputs) -> String {
    let band = band(input);
    let scale_from_spec = match band {
        Band::Known(_, l) => Some(l.value),
        _ => None,
    };
    let s = series(input.records, scale_from_spec, live_policy(&band));

    let mut out = String::with_capacity(96 * 1024);
    out.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n");
    out.push_str("<meta charset=\"utf-8\">\n");
    out.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
    out.push_str("<title>Sealed-SDV gate telemetry</title>\n");
    if let Some(secs) = input.refresh {
        let _ = writeln!(out, "<meta http-equiv=\"refresh\" content=\"{}\">", secs);
    }
    out.push_str("<style>");
    out.push_str(&style_sheet());
    out.push_str("</style>\n</head>\n<body>\n<main>\n");

    write_header(&mut out, input);
    write_gate(&mut out, input, &s, &band);
    out.push_str("<div class=\"cards\">\n");
    write_policy_card(&mut out, input, &s, &band);
    write_decisions_card(&mut out, input, &s);
    write_loads_card(&mut out, input, &s);
    write_evidence_card(&mut out, input);
    out.push_str("</div>\n<footer>\n<p>");
    out.push_str(
        "Every value on this page is a count of events, a policy hash, an \
instruction count or a configured limit. The horizontal axis is telemetry line \
order: the gateway records no frame time, so none can be shown here.",
    );
    out.push_str("</p>\n</footer>\n</main>\n</body>\n</html>\n");
    out
}

fn write_header(out: &mut String, input: &Inputs) {
    out.push_str("<header>\n<h1>Sealed-SDV gate telemetry</h1>\n");
    let _ = writeln!(
        out,
        "<p class=\"sub\">telemetry from <span class=\"mono\">{}</span> &middot; {}</p>",
        esc(&input.telemetry_name),
        esc(input.target.unwrap_or(DEFAULT_TARGET))
    );
    let mut notes: Vec<String> = Vec::new();
    if input.records.is_empty() {
        notes.push("the file holds no telemetry line".to_string());
    } else {
        notes.push(std::format!("{} telemetry line(s)", input.records.len()));
    }
    if input.summary.bad_lines > 0 {
        notes.push(std::format!(
            "{} line(s) did not parse and are not counted as decisions",
            input.summary.bad_lines
        ));
    }
    let _ = writeln!(out, "<p class=\"note\">{}</p>", esc(&notes.join("; ")));
    out.push_str("</header>\n");
}

// --- the signature object --------------------------------------------------

/// Geometry for the SVG, in the viewBox's own units.
struct Geo {
    w: f64,
    h: f64,
    left: f64,
    top: f64,
    plot_w: f64,
    plot_h: f64,
    req_top: f64,
    req_bottom: f64,
    rail_y: f64,
    low_top: f64,
    low_bottom: f64,
}

/// What changes between the wide and the narrow drawing.
///
/// The SVG keeps the 1440-unit coordinate system because all the geometry below
/// is expressed in it, but a 1440-wide picture displayed at 390 px is a 0.27
/// scale: 13 px type becomes 3.5 px and nothing is legible. So a second SVG is
/// emitted for narrow screens with a narrow viewBox, fewer grid lines, no
/// per-stop stems and bigger type. The two are chosen with a media query, not
/// with script, so the single-file promise holds.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Shape {
    Wide,
    Narrow,
}

impl Shape {
    fn is_narrow(self) -> bool {
        self == Shape::Narrow
    }
}

impl Geo {
    fn new(shape: Shape) -> Geo {
        let (w, h, left, right) = match shape {
            Shape::Wide => (1440.0, 660.0, 86.0, 36.0),
            // Wide enough margins that the labels live *inside* the viewBox: the
            // SVG must not paint outside its own box, or its text is clipped by
            // whatever container it lands in.
            Shape::Narrow => (430.0, 620.0, 96.0, 24.0),
        };
        let top = 46.0;
        let bottom = 44.0;
        let plot_w = w - left - right;
        let plot_h = h - top - bottom;
        let gap = plot_h * GAP_PCT / 100.0;
        let drop_band = plot_h * DROP_BAND_PCT / 100.0;
        // The delivered lane holds one step line, so it gets a fixed small share
        // of the height; the request lane gets everything above the rail. A lane
        // three times taller than its content reads as an empty box.
        let low_band = plot_h * 0.16;
        let low_bottom = top + plot_h;
        let low_top = low_bottom - low_band;
        let rail_y = low_top - gap / 2.0;
        let req_top = top;
        let req_bottom = rail_y - gap / 2.0 - drop_band;
        Geo {
            w,
            h,
            left,
            top,
            plot_w,
            plot_h,
            req_top,
            req_bottom,
            rail_y,
            low_top,
            low_bottom: top + plot_h,
        }
    }

    /// Absolute x for a fraction of the axis (0 at the first line, 1 at the last).
    fn x_abs(&self, frac: f64) -> f64 {
        self.left + frac * self.plot_w
    }

    /// y for a torque value in the request lane.
    fn y_req(&self, value: u32, max: u32) -> f64 {
        let span = self.req_bottom - self.req_top;
        self.req_bottom - (value.min(max) as f64 / max as f64) * span
    }

    /// y for a torque value in the delivered lane, inset so the line is never on
    /// the lane's own edge.
    fn y_low(&self, value: u32, max: u32) -> f64 {
        let span = self.low_bottom - self.low_top - 8.0;
        self.low_bottom - 6.0 - (value.min(max) as f64 / max as f64) * span
    }
}

fn write_gate(out: &mut String, input: &Inputs, s: &Series, band: &Band) {
    out.push_str("<section class=\"gate\" aria-labelledby=\"gate-title\">\n");
    out.push_str("<h2 id=\"gate-title\">Torque Envelope Gate</h2>\n");

    let lead = match band {
        Band::Known(_, l) => std::format!(
            "Every steering request on CAN id 0x120 in this file, in line order. \
The dashed limit is {} from rule {} ({}) in {}. Only passed requests reach the \
delivered lane; the gate can also refuse an in-range request.",
            l.value,
            l.rule_index,
            esc(&l.rule_name),
            esc(input.spec_name.as_deref().unwrap_or("the spec")),
        ),
        Band::OtherPolicy(link) => std::format!(
            "Every steering request on CAN id 0x120 in this file, in line order. \
No limit is drawn: {} compiles to policy {}, and this telemetry was decided by \
another policy, so the limit that governed these frames is not known here.",
            esc(input.spec_name.as_deref().unwrap_or("the spec")),
            hash_text(link.policy_hash)
        ),
        Band::NoLimit => "The matching policy has no steering torque limit. Requests and verdicts are shown without a limit line.".to_string(),
        Band::NoSpec => "Every steering request on CAN id 0x120 in this file, in \
line order. No limit is drawn because no policy spec was supplied; pass --spec to \
show the boundary the gate was enforcing."
            .to_string(),
    };
    let _ = writeln!(out, "<p class=\"lead\">{}</p>", lead);

    write_legend(out, input, s);

    write_chart(out, input, s, band, Shape::Wide);
    write_chart(out, input, s, band, Shape::Narrow);

    write_state_notes(out, input, s, band);
    out.push_str("</section>\n");
}

/// The `data-*` attributes carried by both SVGs.
///
/// They repeat the counts the picture is built from, so a test (or any other
/// tool) can check the drawing against the data without re-deriving geometry
/// from the markup. `data-axis` is the 4.6(i) promise in machine-readable form.
fn chart_attrs(input: &Inputs, s: &Series) -> String {
    std::format!(
        "role=\"img\" data-axis=\"frames (sequence)\" data-frames=\"{}\" \
data-requests=\"{}\" data-seams=\"{}\" data-rail-stops=\"{}\" \
data-delivered=\"{}\" data-dropped=\"{}\"",
        input.records.len(),
        s.requests_total,
        s.seams.len(),
        s.requests.iter().filter(|m| m.verdict != 0).count(),
        s.delivered.len(),
        s.dropped_total
    )
}

/// One rendered chart, for one shape.
///
/// The narrow variant is the same data at a size a phone can actually show:
/// fewer grid lines, no per-stop stems, larger type, and the long lane tags
/// shortened. Both carry the same `data-*` counts, so the test asserts once
/// against whichever comes first.
fn write_chart(out: &mut String, input: &Inputs, s: &Series, band: &Band, shape: Shape) {
    let geo = Geo::new(shape);
    let max = s.scale_max;
    let drop_strip = geo.plot_h * DROP_BAND_PCT / 100.0;

    let stopped = s.requests.iter().filter(|m| m.verdict != 0).count();
    let _ = writeln!(
        out,
        "<svg class=\"chart {}\" viewBox=\"0 0 {:.0} {:.0}\" width=\"{:.0}\" \
height=\"{:.0}\" aria-labelledby=\"chart-title chart-desc\" {}>",
        if shape.is_narrow() { "narrow" } else { "wide" },
        geo.w,
        geo.h,
        geo.w,
        geo.h,
        chart_attrs(input, s)
    );
    out.push_str("<title id=\"chart-title\">Torque Envelope Gate</title>\n");
    let _ = writeln!(
        out,
        "<desc id=\"chart-desc\">{} steering request(s) across {} telemetry \
line(s). {} continued into the delivered lane; {} stopped on the gate rail; {} \
frame(s) were dropped as malformed; {} policy change seam(s).</desc>",
        s.requests_total,
        input.records.len(),
        s.delivered.len(),
        stopped,
        s.dropped_total,
        s.seams.len()
    );
    for (y0, y1) in [
        (geo.req_top, geo.req_bottom + drop_strip),
        (geo.low_top, geo.low_bottom),
    ] {
        let _ = writeln!(
            out,
            "<rect class=\"lane\" x=\"{:.1}\" y=\"{:.1}\" width=\"{:.1}\" height=\"{:.1}\"/>",
            geo.left,
            y0,
            geo.plot_w,
            y1 - y0
        );
    }

    write_band(out, &geo, band, s, max);

    for seam in &s.seams {
        let sx = geo.x_abs(seam.x);
        let _ = writeln!(
            out,
            "<line class=\"seam\" x1=\"{:.1}\" y1=\"{:.1}\" x2=\"{:.1}\" y2=\"{:.1}\"/>",
            sx,
            geo.top,
            sx,
            geo.top + geo.plot_h
        );
        // Right-most seams are labelled to the left of the rule so the text
        // stays inside the viewBox; the rest to the right.
        let (anchor, tx) = if seam.x > 0.55 {
            ("end", sx - 7.0)
        } else {
            ("start", sx + 7.0)
        };
        let label = if shape.is_narrow() {
            std::format!("gen {}", seam.gen)
        } else {
            std::format!("gen {} &middot; {}", seam.gen, hash_text(seam.policy))
        };
        let _ = writeln!(
            out,
            "<text class=\"seamlabel\" x=\"{:.1}\" y=\"{:.1}\" text-anchor=\"{}\">{}</text>",
            tx,
            geo.top - 12.0,
            anchor,
            label
        );
    }

    write_delivered(out, &geo, s, max);
    write_stops(out, &geo, s, max, shape);
    write_requests(out, &geo, s, max);
    write_drops(out, &geo, s);
    write_axes(out, &geo, input, s, max, shape);
    out.push_str("</svg>\n");
}

fn write_legend(out: &mut String, input: &Inputs, s: &Series) {
    out.push_str("<div class=\"legend\">\n");
    let _ = writeln!(
        out,
        "<span class=\"k\"><svg width=\"16\" height=\"10\" aria-hidden=\"true\">\
<circle cx=\"8\" cy=\"5\" r=\"3.6\" class=\"p1\"/></svg>port 1 &middot; chassis</span>"
    );
    let _ = writeln!(
        out,
        "<span class=\"k\"><svg width=\"16\" height=\"12\" aria-hidden=\"true\">\
<path d=\"M8 1 L13 6 L8 11 L3 6 Z\" class=\"p2\"/></svg>port 2 &middot; infotainment</span>"
    );
    if s.lines_with_port == 0 && !input.records.is_empty() {
        let _ = writeln!(
            out,
            "<span class=\"k\"><svg width=\"16\" height=\"10\" aria-hidden=\"true\">\
<circle cx=\"8\" cy=\"5\" r=\"3.6\" class=\"p0\"/></svg>no port field in telemetry</span>"
        );
    }
    let _ = writeln!(
        out,
        "<span class=\"k\"><svg width=\"16\" height=\"12\" aria-hidden=\"true\">\
<path d=\"M3.5 1.5 L12.5 10.5 M12.5 1.5 L3.5 10.5\" class=\"sig\"/></svg>\
stopped on the rail, with its rule id</span>"
    );
    out.push_str("</div>\n");
}

/// The limit band and line, drawn only where the linked policy was live.
///
/// A spec whose hash matches the *first* generation does not describe the frames
/// after the next seam; drawing its limit across the whole picture would claim
/// that it did. So the line and the shaded strip stop at the seam, and the
/// segment's end is where the reader learns "this is the limit until gen 2".
fn write_band(out: &mut String, geo: &Geo, band: &Band, s: &Series, max: u32) {
    let Band::Known(link, limit) = band else {
        return;
    };
    let y = geo.y_req(limit.value, max);
    // The shaded strip is the strip above the line: "anything in here is over
    // the limit" without covering the traffic below it.
    let y_top = geo.y_req(
        limit
            .value
            .saturating_add(limit.value / 25)
            .max(limit.value + 1),
        max,
    );
    let height = (y - y_top).max(2.0);

    let ranges: Vec<(f64, f64)> = if s.band_ranges.is_empty() {
        vec![(0.0, 1.0)]
    } else {
        s.band_ranges.clone()
    };
    for (x0, x1) in &ranges {
        let xa = geo.x_abs(*x0);
        let xb = geo.x_abs(*x1);
        let _ = writeln!(
            out,
            "<rect class=\"limitband\" x=\"{:.1}\" y=\"{:.1}\" width=\"{:.1}\" height=\"{:.1}\"/>",
            xa,
            y_top,
            (xb - xa).max(1.0),
            height
        );
        let _ = writeln!(
            out,
            "<line class=\"limit\" x1=\"{:.1}\" y1=\"{:.1}\" x2=\"{:.1}\" y2=\"{:.1}\"/>",
            xa, y, xb, y
        );
    }

    // If the band stops before the last line, say which generation's policy it
    // belongs to; otherwise the reader has no way to know why the line ends.
    let ends_early = s
        .band_ranges
        .last()
        .map(|(_, x1)| *x1 < 0.999)
        .unwrap_or(false);
    let qualifier = if ends_early || (!s.seams.is_empty() && s.band_gen != Some(s.last_gen)) {
        format!(
            " &middot; gen {} policy only",
            s.band_gen.unwrap_or(s.first_gen)
        )
    } else {
        String::new()
    };
    let label = if geo.plot_w < 400.0 {
        // A 310-unit plot cannot hold "limit 2000 · rule 1 steer_torque_limit";
        // the rule name is in the card and the lead paragraph, so the chart only
        // has to say which number matters.
        std::format!(
            "limit {} &middot; rule {}{}",
            limit.value,
            limit.rule_index,
            if qualifier.is_empty() {
                ""
            } else {
                " &middot; gen 1"
            }
        )
    } else {
        std::format!(
            "limit {} &middot; rule {} {}{}",
            limit.value,
            limit.rule_index,
            esc(&limit.rule_name),
            qualifier
        )
    };
    let _ = writeln!(
        out,
        "<text class=\"axlim\" x=\"{:.1}\" y=\"{:.1}\">{}</text>",
        geo.left + 9.0,
        y + 17.0,
        label
    );
    let _ = link;
}

fn write_delivered(out: &mut String, geo: &Geo, s: &Series, max: u32) {
    if s.delivered.len() >= 2 {
        let mut d = String::new();
        let (x0, v0) = s.delivered[0];
        let _ = write!(d, "M{:.1} {:.1}", geo.x_abs(x0), geo.y_low(v0, max));
        for (x, v) in s.delivered.iter().skip(1) {
            let _ = write!(d, " H{:.1} V{:.1}", geo.x_abs(*x), geo.y_low(*v, max));
        }
        let _ = writeln!(out, "<path class=\"delivered\" d=\"{}\"/>", d);
    } else if let Some((x, v)) = s.delivered.first() {
        let cx = geo.x_abs(*x);
        let cy = geo.y_low(*v, max);
        let _ = writeln!(
            out,
            "<line class=\"delivered\" x1=\"{:.1}\" y1=\"{:.1}\" x2=\"{:.1}\" y2=\"{:.1}\"/>",
            cx - 7.0,
            cy,
            cx + 7.0,
            cy
        );
    }
}

/// The rail, its `GATE` tag and every blocked request's stop glyph.
fn write_stops(out: &mut String, geo: &Geo, s: &Series, max: u32, shape: Shape) {
    let _ = writeln!(
        out,
        "<line class=\"rail\" x1=\"{:.1}\" y1=\"{:.1}\" x2=\"{:.1}\" y2=\"{:.1}\"/>",
        geo.left,
        geo.rail_y,
        geo.left + geo.plot_w,
        geo.rail_y
    );
    let _ = writeln!(
        out,
        "<text class=\"railtag\" x=\"{:.1}\" y=\"{:.1}\">GATE</text>",
        geo.left - 12.0,
        geo.rail_y + 5.0
    );

    let blocked: Vec<&RequestMark> = s.requests.iter().filter(|m| m.verdict != 0).collect();
    for m in &blocked {
        let mx = geo.x_abs(m.x);
        // Stem from the requested value down to the rail: it shows how far over
        // the limit the request was, which a glyph alone cannot. Skipped on the
        // narrow chart, where a 1-unit hairline per stop is just texture.
        if !shape.is_narrow() {
            let _ = writeln!(
                out,
                "<line class=\"stem\" x1=\"{:.1}\" y1=\"{:.1}\" x2=\"{:.1}\" y2=\"{:.1}\"/>",
                mx,
                geo.y_req(m.value, max),
                mx,
                geo.rail_y - 6.0
            );
        }
        let _ = writeln!(
            out,
            "<path class=\"mkstop\" d=\"M{:.1} {:.1} L{:.1} {:.1} M{:.1} {:.1} L{:.1} {:.1}\"/>",
            mx - 4.6,
            geo.rail_y - 4.6,
            mx + 4.6,
            geo.rail_y + 4.6,
            mx + 4.6,
            geo.rail_y - 4.6,
            mx - 4.6,
            geo.rail_y + 4.6
        );
    }

    // A few stops carry the rule that fired, because a cross with no rule id does
    // not tell a judge *why* the frame was refused. Labels are placed left to
    // right into free space: a label that would overlap one already placed is
    // skipped, since two labels printed on top of each other are worse than one
    // label fewer, and a label that would run past the right edge is flipped to
    // the left of its stop.
    let label_font = 12.5;
    let label_gap = if shape.is_narrow() { 10.0 } else { 14.0 };
    let max_labels = if shape.is_narrow() { 2 } else { 4 };
    let left_edge = geo.left;
    let right_edge = geo.left + geo.plot_w;
    let mut occupied: Vec<(f64, f64)> = Vec::new();
    let mut per_rule: BTreeMap<u32, usize> = BTreeMap::new();
    let mut placed = 0usize;

    for m in &blocked {
        if placed >= max_labels {
            break;
        }
        let seen = per_rule.entry(m.rule).or_insert(0);
        *seen += 1;
        if *seen > RULE_LABELS {
            continue;
        }
        let text = rule_label(m.rule);
        let est_w = text.chars().count() as f64 * label_font * 0.56;
        let stop_x = geo.x_abs(m.x);
        for anchor in ["start", "end"] {
            let (x0, x1) = if anchor == "start" {
                (stop_x + 7.0, stop_x + 7.0 + est_w)
            } else {
                (stop_x - 7.0 - est_w, stop_x - 7.0)
            };
            if x0 < left_edge || x1 > right_edge {
                continue;
            }
            if occupied
                .iter()
                .any(|(a, b)| x0 < *b + label_gap && *a - label_gap < x1)
            {
                continue;
            }
            occupied.push((x0, x1));
            placed += 1;
            let _ = writeln!(
                out,
                "<text class=\"ruleid\" x=\"{:.1}\" y=\"{:.1}\" text-anchor=\"{}\">{}</text>",
                if anchor == "start" { x0 } else { x1 },
                geo.rail_y + 22.0,
                anchor,
                text
            );
            break;
        }
    }
}

fn write_requests(out: &mut String, geo: &Geo, s: &Series, max: u32) {
    for m in &s.requests {
        let cx = geo.x_abs(m.x);
        let cy = geo.y_req(m.value, max);
        let opacity = if m.verdict == 0 { "1" } else { "0.72" };
        if m.port == PORT_INFOTAINMENT {
            // Amber diamond: the untrusted producer.
            let _ = writeln!(
                out,
                "<path class=\"p2\" opacity=\"{}\" d=\"M{:.1} {:.1} L{:.1} {:.1} L{:.1} {:.1} L{:.1} {:.1} Z\"/>",
                opacity,
                cx,
                cy - 5.2,
                cx + 5.2,
                cy,
                cx,
                cy + 5.2,
                cx - 5.2,
                cy
            );
        } else {
            let class = if m.port == PORT_CHASSIS { "p1" } else { "p0" };
            let _ = writeln!(
                out,
                "<circle class=\"{}\" opacity=\"{}\" cx=\"{:.1}\" cy=\"{:.1}\" r=\"3.8\"/>",
                class, opacity, cx, cy
            );
        }
    }
}

/// Dropped (malformed) frames.
///
/// They never reach the VM, so they belong under the request lane rather than on
/// the rail: a drop is not a decision the policy took. Staggering them vertically
/// keeps a burst of drops at the same line from collapsing into one square.
fn write_drops(out: &mut String, geo: &Geo, s: &Series) {
    const ROWS: usize = 4;
    let band_top = geo.req_bottom + 5.0;
    let step_h = (geo.plot_h * DROP_BAND_PCT / 100.0 - 9.0) / ROWS as f64;
    let mut slot = 0usize;
    for (_drop_port, m) in s.drops.iter().map(|m| (m.port, m)) {
        let extra = m.count.min(ROWS as u64 - 1) as usize;
        for k in 0..=extra {
            let my = band_top + ((slot + k) % ROWS) as f64 * step_h;
            let _ = writeln!(
                out,
                "<rect class=\"mkdrop\" x=\"{:.1}\" y=\"{:.1}\" width=\"5\" height=\"5\"/>",
                geo.x_abs(m.x) - 2.5,
                my
            );
        }
        slot = (slot + 1) % ROWS;
    }
    if !s.drops.is_empty() {
        // Above the drop band, left of centre: the rail sits underneath it and a
        // note printed on the rail is a note nobody reads.
        let _ = writeln!(
            out,
            "<text class=\"dropnote\" x=\"{:.1}\" y=\"{:.1}\">{}</text>",
            geo.left + 7.0,
            geo.req_bottom - 6.0,
            if geo.plot_w < 400.0 {
                std::format!("{} dropped, malformed", s.dropped_total)
            } else {
                std::format!(
                    "{} frame(s) dropped as malformed, before any rule ran \u{2193}",
                    s.dropped_total
                )
            }
        );
    }
}

fn write_axes(out: &mut String, geo: &Geo, input: &Inputs, s: &Series, max: u32, shape: Shape) {
    let _ = writeln!(
        out,
        "<line class=\"axis\" x1=\"{:.1}\" y1=\"{:.1}\" x2=\"{:.1}\" y2=\"{:.1}\"/>",
        geo.left,
        geo.top + geo.plot_h,
        geo.left + geo.plot_w,
        geo.top + geo.plot_h
    );
    let fracs: &[f64] = if shape.is_narrow() {
        &[0.0, 1.0]
    } else {
        &[0.0, 0.5, 1.0]
    };
    for frac in fracs.iter().copied() {
        let v = (max as f64 * frac).round() as u32;
        let y = geo.y_req(v, max);
        let _ = writeln!(
            out,
            "<line class=\"grid\" x1=\"{:.1}\" y1=\"{:.1}\" x2=\"{:.1}\" y2=\"{:.1}\"/>",
            geo.left,
            y,
            geo.left + geo.plot_w,
            y
        );
        let _ = writeln!(
            out,
            "<text class=\"axtick\" x=\"{:.1}\" y=\"{:.1}\">{}</text>",
            geo.left - 12.0,
            y + 4.5,
            v
        );
    }
    // x labels: 0 at the left edge, the line count at the right, the axis name
    // under them. `frames (sequence)` is a fixed string, not a variable.
    let base = geo.top + geo.plot_h + 26.0;
    let _ = writeln!(
        out,
        "<text class=\"axtick start\" x=\"{:.1}\" y=\"{:.1}\">1</text>",
        geo.left, base
    );
    let _ = writeln!(
        out,
        "<text class=\"axtick end\" x=\"{:.1}\" y=\"{:.1}\">{}</text>",
        geo.left + geo.plot_w,
        base,
        input.records.len()
    );
    let _ = writeln!(
        out,
        "<text class=\"axname\" x=\"{:.1}\" y=\"{:.1}\" text-anchor=\"middle\">frames (sequence)</text>",
        geo.left + geo.plot_w / 2.0,
        base
    );
    let requested = if shape.is_narrow() {
        "REQUESTED &middot; 0x120"
    } else {
        "REQUESTED &middot; 0x120 SteerTorque, u16@0"
    };
    let delivered = if shape.is_narrow() {
        "DELIVERED"
    } else {
        "DELIVERED &middot; passed requests"
    };
    let _ = writeln!(
        out,
        "<text class=\"lanetag\" x=\"{:.1}\" y=\"{:.1}\">{}</text>",
        geo.left + 7.0,
        geo.top + 17.0,
        requested
    );
    let _ = writeln!(
        out,
        "<text class=\"lanetag\" x=\"{:.1}\" y=\"{:.1}\">{}</text>",
        geo.left + 7.0,
        geo.low_top + 15.0,
        delivered
    );
    let _ = s;
}

/// The states a chart cannot show, said in words.
fn write_state_notes(out: &mut String, input: &Inputs, s: &Series, band: &Band) {
    let mut notes: Vec<String> = Vec::new();
    if input.records.is_empty() {
        notes.push(
            "No telemetry line: there is nothing to plot. The gateway was not started, or it wrote no frame."
                .to_string(),
        );
    } else if s.requests_total == 0 {
        notes.push(
            "No 0x120 request appears in this file, so the gate has nothing to show in the request lane."
                .to_string(),
        );
    }
    if s.sampled {
        notes.push(std::format!(
            "{} request(s) drawn, one in every {} lines, so the picture fits on one page.",
            s.requests.len(),
            s.stride
        ));
    }
    if s.value_missing > 0 {
        notes.push(std::format!(
            "{} steering request(s) have fewer than two recorded payload bytes. Their torque is unknown and is not plotted.",
            s.value_missing
        ));
    }
    if let Band::OtherPolicy(_) = band {
        // Already explained in the lead; nothing to add here.
    }
    if s.lines_with_port == 0 && !input.records.is_empty() {
        notes.push(
            "This file has no port field. The sender is unknown."
                .to_string(),
        );
    }
    if s.latched_lines > 0 {
        notes.push(std::format!(
            "The gate was latched on {} line(s): every frame was blocked, no policy ran.",
            s.latched_lines
        ));
    }
    if s.fault_lines > 0 {
        notes.push(std::format!(
            "{} frame(s) ended in a fault verdict, which the gate blocks.",
            s.fault_lines
        ));
    }
    for note in notes {
        let _ = writeln!(out, "<p class=\"note\">{}</p>", esc(&note));
    }
}

// --- cards -----------------------------------------------------------------

fn write_policy_card(out: &mut String, input: &Inputs, s: &Series, band: &Band) {
    out.push_str("<section class=\"card\" aria-labelledby=\"card-policy\">\n");
    out.push_str("<h3 id=\"card-policy\">Active policy</h3>\n");
    match input.records.last() {
        None => out.push_str(
            "<p class=\"empty\">No telemetry, so no policy identity. Without a verified policy the gate cannot pass a frame.</p>\n",
        ),
        Some(r) => {
            out.push_str("<table>\n<tbody>\n");
            row(out, "policy hash", &hash_text(r.policy));
            row(out, "generation", &r.generation.to_string());
            row(
                out,
                "policy changes",
                &std::format!("{} seam(s) in this file", s.seams.len()),
            );
            match band {
                Band::Known(link, l) => {
                    // `steer_guard.spec` is the policy of the FIRST generation in
                    // this file, and the fixtures show why that distinction
                    // matters: after the next seam another policy decides.
                    row(
                        out,
                        "spec",
                        &std::format!(
                            "{} &middot; hash matches gen {}",
                            esc(input.spec_name.as_deref().unwrap_or("the spec")),
                            s.first_gen
                        ),
                    );
                    row(
                        out,
                        "spec policy",
                        &std::format!(
                            "{} rules &middot; limit {} &middot; {} instructions, budget {}",
                            link.rule_count, l.value, link.insn_count, link.budget
                        ),
                    );
                    if s.last_gen != s.first_gen {
                        row(
                            out,
                            "now active",
                            &std::format!(
                                "gen {} (loaded {} time(s) after it); its rules are not in the spec, so only its identity is known here",
                                s.last_gen, s.seams.len()
                            ),
                        );
                    }
                }
                Band::OtherPolicy(link) => {
                    row(
                        out,
                        "spec",
                        &std::format!(
                            "{} compiles to {}, which is not the policy above",
                            esc(input.spec_name.as_deref().unwrap_or("the spec")),
                            hash_text(link.policy_hash)
                        ),
                    );
                }
                Band::NoLimit => row(out, "spec", "matching policy; no steering torque limit"),
                Band::NoSpec => row(out, "spec", "not supplied (--spec); limit unknown"),
            }
            out.push_str("</tbody>\n</table>\n");
        }
    }
    out.push_str("</section>\n");
}

fn write_decisions_card(out: &mut String, input: &Inputs, s: &Series) {
    out.push_str("<section class=\"card\" aria-labelledby=\"card-ports\">\n");
    out.push_str("<h3 id=\"card-ports\">Decisions by port</h3>\n");
    // Counted from the records, not from the cumulative counters, so each row is
    // attributable to one sender class. A record may have no port, and those
    // frames go under "unbound" with the row labelled as such rather than being
    // silently credited to a sender.
    // Drops are not policy refusals; the wire verdict is BLOCK for both.
    let mut per_port: BTreeMap<u32, [u64; 5]> = BTreeMap::new();
    let mut previous_dropped = 0;
    for r in input.records {
        let port = r.extras.port.unwrap_or(PORT_UNBOUND);
        let slot = per_port.entry(port).or_insert([0; 5]);
        let dropped = r.dropped > previous_dropped;
        previous_dropped = r.dropped;
        if dropped {
            slot[4] += 1;
            continue;
        }
        match r.verdict {
            0 => slot[0] += 1,
            1 => slot[1] += 1,
            2 => slot[2] += 1,
            _ => slot[3] += 1,
        }
    }
    if per_port.is_empty() {
        out.push_str(
            "<p class=\"empty\">Nothing received. Write frames to an ingress path and the counts appear here.</p>\n",
        );
    } else {
        out.push_str(
            "<table>\n<thead><tr><th scope=\"col\">port</th><th scope=\"col\">received</th>\
<th scope=\"col\">passed</th><th scope=\"col\">blocked</th><th scope=\"col\">fault</th><th scope=\"col\">drop records</th>\
</tr></thead>\n<tbody>\n",
        );
        for (port, c) in &per_port {
            let name = match *port {
                PORT_CHASSIS => "1 &middot; chassis".to_string(),
                PORT_INFOTAINMENT => "2 &middot; infotainment".to_string(),
                PORT_UNBOUND => "0 &middot; unbound".to_string(),
                other => std::format!("{} &middot; not an ABI port", other),
            };
            let _ = writeln!(
                out,
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                name, c.iter().sum::<u64>(), c[0], c[1], c[2], c[4]
            );
        }
        out.push_str("</tbody>\n</table>\n");
        let _ = writeln!(
            out,
            "<p class=\"note\">Gateway counters at the last line: {} accepted, {} blocked, {} dropped, {} fault(s), {} tamper event(s).</p>",
            input.summary.accepted,
            input.summary.blocked,
            input.summary.dropped,
            input.summary.faults,
            input.summary.tamper
        );
        if s.lines_with_port == 0 {
            out.push_str(
                "<p class=\"note\">Every frame is listed as unbound because this file has no port field.</p>\n",
            );
        }
    }
    out.push_str("</section>\n");
}

fn write_loads_card(out: &mut String, input: &Inputs, s: &Series) {
    out.push_str("<section class=\"card\" aria-labelledby=\"card-loads\">\n");
    out.push_str("<h3 id=\"card-loads\">Loads</h3>\n");
    match input.records.last() {
        None => out.push_str(
            "<p class=\"empty\">No load observed. A gateway that has verified no policy blocks every frame.</p>\n",
        ),
        Some(r) => {
            out.push_str("<table>\n<tbody>\n");
            row(out, "accepted loads", &r.runs.to_string());
            row(out, "tamper events", &r.tamper.to_string());
            row(out, "latch events", &r.panics.to_string());
            row(out, "latched now", if r.latched != 0 { "yes" } else { "no" });
            row(
                out,
                "generation",
                &std::format!("{} &rarr; {}", s.first_gen, s.last_gen),
            );
            out.push_str("</tbody>\n</table>\n");
            if r.tamper > 0 {
                out.push_str(
                    "<p class=\"warn\">A load was rejected. The previous verified policy kept deciding traffic, so the rejection is visible only as this count.</p>\n",
                );
            }
            if r.latched != 0 {
                out.push_str(
                    "<p class=\"warn\">The gate is latched: every frame is blocked until an operator clears it.</p>\n",
                );
            }
        }
    }
    out.push_str("</section>\n");
}

fn write_evidence_card(out: &mut String, input: &Inputs) {
    out.push_str("<section class=\"card\" aria-labelledby=\"card-evidence\">\n");
    out.push_str("<h3 id=\"card-evidence\">Evidence</h3>\n");
    match input.evidence {
        Some(text) => {
            let _ = writeln!(out, "<p class=\"mono small\">{}</p>", esc(text));
        }
        None => out.push_str(
            "<p class=\"empty\">No evidence line supplied. Pass one with --evidence to show the test-suite result this render belongs to.</p>\n",
        ),
    }
    out.push_str(
        "<p class=\"note\">Counts from this project's own test suite and its own fault-injection cases, run on the host. They describe our gateway, not the operating system it runs on.</p>\n",
    );
    out.push_str("</section>\n");
}

fn row(out: &mut String, key: &str, value: &str) {
    let _ = writeln!(
        out,
        "<tr><th scope=\"row\">{}</th><td>{}</td></tr>",
        esc(key),
        value
    );
}

// ---------------------------------------------------------------------------
// The machine-readable twin
// ---------------------------------------------------------------------------

/// A compact machine-readable summary of the same reduction, for `--json`.
pub fn to_json(input: &Inputs) -> String {
    let band = band(input);
    let scale_from_spec = match band {
        Band::Known(_, l) => Some(l.value),
        _ => None,
    };
    let s = series(input.records, scale_from_spec, live_policy(&band));
    let mut o = Object::new();
    o.uint("frames", input.records.len() as u64)
        .uint("steer_requests", s.requests_total)
        .uint("delivered", s.delivered.len() as u64)
        .uint(
            "stopped",
            s.requests.iter().filter(|m| m.verdict != 0).count() as u64,
        )
        .uint("dropped", s.dropped_total)
        .uint("drop_marks", s.drop_events as u64)
        .uint("seams", s.seams.len() as u64)
        .uint("peak", s.peak as u64)
        .uint("scale_max", s.scale_max as u64)
        .uint("lines_with_port", s.lines_with_port)
        .uint("value_missing", s.value_missing)
        .uint("first_gen", s.first_gen as u64)
        .uint("last_gen", s.last_gen as u64)
        .raw("axis", "\"frames (sequence)\"");
    o.finish()
}

/// One line for the terminal: the counts the page was built from.
///
/// Read from [`to_json`], so the figure printed and the figure drawn cannot
/// disagree. Deliberately flat `key=value` pairs, like the rest of the CLI.
pub fn summary_line(input: &Inputs) -> String {
    let json = to_json(input);
    // The JSON is one flat object of integers plus the axis string, so stripping
    // the braces and re-punctuating it is exact and needs no second formatter.
    let body = json.trim_start_matches('{').trim_end_matches('}');
    body.split(',')
        .filter(|pair| !pair.contains("axis"))
        .map(|pair| pair.replace('"', "").replace(':', "="))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Write the page, creating parent directories as `write_file` does.
pub fn write(path: &Path, html: &str) -> crate::CliResult<()> {
    crate::write_file(path, html.as_bytes())
}

// ---------------------------------------------------------------------------
// Style
// ---------------------------------------------------------------------------

/// The stylesheet: the palette block is generated from [`LIGHT`] and [`DARK`] so
/// the two schemes cannot drift, and the rest is fixed.
///
/// No `transition`, no animation, no web font: the page is a report, a report
/// that moves is a report whose numbers you wait for, and a font request would
/// break the single-file promise.
fn style_sheet() -> String {
    let block = |p: Palette| {
        std::format!(
            "--bg:{};--panel:{};--ink:{};--muted:{};--rule:{};--slate:{};\
--amber:{};--signal:{};--lane:{};",
            p.bg,
            p.panel,
            p.ink,
            p.muted,
            p.rule,
            p.slate,
            p.amber,
            p.signal,
            p.band
        )
    };
    std::format!(
        ":root{{{}}}\n@media (prefers-color-scheme:dark){{:root{{{}}}}}\n{}",
        block(LIGHT),
        block(DARK),
        STATIC_CSS
    )
}

/// Everything in the stylesheet that does not depend on the palette.
const STATIC_CSS: &str = r#"
:root{color-scheme:light dark}
*{box-sizing:border-box}
html,body{margin:0;padding:0;background:var(--bg);color:var(--ink)}
body{
  font-family:ui-sans-serif,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;
  font-size:16px;line-height:1.5;-webkit-text-size-adjust:100%;
}
main{max-width:1488px;margin:0 auto;padding:26px 22px 40px}
h1{font-size:26px;line-height:1.2;margin:0 0 6px;font-weight:650;letter-spacing:-0.01em}
h2{font-size:19px;line-height:1.25;margin:0 0 10px;font-weight:650}
h3{font-size:15px;line-height:1.3;margin:0 0 10px;font-weight:650}
p{margin:0 0 10px;max-width:84ch}
header{margin-bottom:20px}
.sub{color:var(--muted);font-size:14px}
.note{color:var(--muted);font-size:13.5px}
.lead{font-size:14.5px}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:0.95em}
.small{font-size:13px}
section.gate{background:var(--panel);border:1px solid var(--rule);border-radius:6px;
  padding:16px 18px 14px;margin-bottom:18px}
.cards{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:16px}
.card{background:var(--panel);border:1px solid var(--rule);border-radius:6px;
  padding:14px 16px;min-width:0}
.card table{width:100%;border-collapse:collapse;font-size:14px}
.card th[scope=row]{text-align:left;font-weight:500;color:var(--muted);
  padding:5px 10px 6px 0;vertical-align:top;white-space:nowrap;width:1%}
.card td{padding:5px 0;font-variant-numeric:tabular-nums}
.card thead th{text-align:right;font-weight:550;font-size:12.5px;color:var(--muted);
  padding:0 0 5px 8px;border-bottom:1px solid var(--rule);white-space:nowrap}
.card thead th:first-child{text-align:left;padding-left:0}
.card tbody td{text-align:right;padding-left:8px;border-bottom:1px solid var(--rule)}
.card tbody td:first-child{text-align:left;padding-left:0}
.card tbody tr:last-child td,.card tbody tr:last-child th{border-bottom:0}
.warn{color:var(--signal);font-size:13.5px}
.empty{color:var(--muted);font-size:13.5px}
.legend{display:flex;flex-wrap:wrap;gap:8px 18px;font-size:13px;color:var(--muted);
  margin:0 0 12px}
.legend .k{display:inline-flex;align-items:center;gap:6px;white-space:nowrap}
.legend svg{overflow:visible;flex:none}
.chart{display:block;width:100%;height:auto;max-width:100%;overflow:visible}
/* One picture per size class, chosen by CSS so the page needs no script. A
   1440-unit SVG shown at 390px is a 0.27 scale, which makes 13px type 3.5px:
   the narrow chart uses a 430-unit viewBox so its type survives the same
   shrink. */
.chart.narrow{display:none}
@media (max-width:720px){
  .chart.wide{display:none}
  .chart.narrow{display:block}
}
/* No paint outside the viewBox: at 390px an overflowing label is clipped by the
   card, and clipped text is worse than short text. */
.chart.narrow{overflow:hidden}
/* In the narrow chart's own units the type is ~3.3x smaller than the wide
   chart's, so the label sizes are raised to land at the same rendered size. */
.chart.narrow .axtick{font-size:14px}
.chart.narrow .axname{font-size:14px}
.chart.narrow .axlim{font-size:13px}
.chart.narrow .lanetag{font-size:12.5px}
.chart.narrow .seamlabel{font-size:13px}
.chart.narrow .ruleid{font-size:12.5px}
.chart.narrow .railtag{font-size:14px}
.chart.narrow .dropnote{font-size:12.5px}
.chart.narrow .rail{stroke-width:3.4}
.chart.narrow .seam{stroke-width:2.4}
.chart.narrow .mkstop{stroke-width:3.2}
.chart.narrow .delivered{stroke-width:3.2}
.chart.narrow .limit{stroke-width:2.2;stroke-dasharray:9 6}
.chart.narrow .p1,.chart.narrow .p2,.chart.narrow .p0{transform-box:fill-box}
.p0{fill:var(--muted)}
.p1{fill:var(--slate)}
.p2{fill:var(--amber)}
.sig{stroke:var(--signal);stroke-width:2;fill:none}
.lane{fill:var(--lane)}
.grid{stroke:var(--rule);stroke-width:1}
.axis{stroke:var(--rule);stroke-width:1.5}
.limit{stroke:var(--amber);stroke-width:1.5;stroke-dasharray:7 5}
.limitband{fill:var(--amber);opacity:.10}
.rail{stroke:var(--ink);stroke-width:2.5}
.railtag{fill:var(--ink);font-size:13px;font-weight:650;text-anchor:end;letter-spacing:.06em}
.seam{stroke:var(--ink);stroke-width:2}
.seamlabel{fill:var(--ink);font-size:13px;font-weight:600}
.stem{stroke:var(--signal);stroke-width:1;opacity:.45}
.mkstop{stroke:var(--signal);stroke-width:2.2;fill:none}
.ruleid{fill:var(--signal);font-size:12.5px;font-weight:600}
.mkdrop{fill:var(--muted)}
.dropnote{fill:var(--muted);font-size:12.5px}
.delivered{stroke:var(--slate);stroke-width:2.2;fill:none}
.axtick{fill:var(--muted);font-size:13px;text-anchor:end;font-variant-numeric:tabular-nums}
.axtick.start{text-anchor:start}
.axtick.end{text-anchor:end}
.axname{fill:var(--muted);font-size:13px}
.axlim{fill:var(--amber);font-size:13px}
.lanetag{fill:var(--muted);font-size:12.5px;letter-spacing:.05em}
footer{margin-top:22px;color:var(--muted);font-size:13px}
:focus-visible{outline:2px solid var(--signal);outline-offset:2px}
@media (max-width:900px){
  .cards{grid-template-columns:minmax(0,1fr)}
}
@media (max-width:640px){
  main{padding:18px 12px 30px}
  h1{font-size:21px}
  h2{font-size:17px}
  section.gate{padding:12px 10px 10px}
  .card{padding:12px}
  .card table{font-size:13px}
  .legend{gap:6px 14px;font-size:12px}
}
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn palette_values_are_complete_hex() {
        for p in [LIGHT, DARK] {
            for c in [
                p.bg, p.panel, p.ink, p.muted, p.rule, p.slate, p.amber, p.signal, p.band,
            ] {
                assert!(c.starts_with('#') && c.len() == 7, "bad colour {:?}", c);
            }
        }
        assert_ne!(LIGHT.bg, DARK.bg);
        assert_ne!(LIGHT.ink, DARK.ink);
    }

    #[test]
    fn escapes_markup() {
        assert_eq!(esc("<b>&\"'"), "&lt;b&gt;&amp;&quot;&#39;");
        assert_eq!(esc("plain"), "plain");
    }

    #[test]
    fn hash_text_is_eight_lowercase_digits() {
        assert_eq!(hash_text(0x3f2a91c0), "0x3f2a91c0");
        assert_eq!(hash_text(0), "0x00000000");
        assert_eq!(hash_text(0xdeadbeef), "0xdeadbeef");
    }

    #[test]
    fn round_up_to_100_never_returns_zero() {
        assert_eq!(round_up_to_100(0), 100);
        assert_eq!(round_up_to_100(1), 100);
        assert_eq!(round_up_to_100(101), 200);
        assert_eq!(round_up_to_100(2500), 2500);
    }
}
