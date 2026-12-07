//! Gateway telemetry reader: hand-rolled strict parser, table and JSON report.
//!
//! SPDX-License-Identifier: Apache-2.0
//!
//! Input is the wire format of CONTRACTS §6 / `sg_abi.h`: one JSON object per
//! line, keys in a fixed order, integers only, no floats, no nesting:
//!
//! ```text
//! {"v":1,"cid":291,"dlc":8,"verdict":1,"rule":2,"insn":37,"policy":3735928559,
//!  "gen":4,"accepted":12,"blocked":3,"dropped":0,"faults":0,"tamper":0,
//!  "latched":0,"runs":4,"panics":0}
//! ```
//!
//! No serde here on purpose: the format is 14 fixed keys, so a strict
//! positional parser is smaller than the error path of a general one, and it
//! rejects anything the gateway could not have written. A line that fails to
//! parse is counted separately and reported — never silently dropped, and never
//! counted as `pass`.

use crate::report::{counters, Object};
use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom, Write};

/// The 14 keys of CONTRACTS §6, in their fixed order.
pub const KEYS: [&str; 16] = [
    "v",
    "cid",
    "dlc",
    "verdict",
    "rule",
    "insn",
    "policy",
    "gen",
    "accepted",
    "blocked",
    "dropped",
    "faults",
    "tamper",
    "latched",
    "runs",
    "panics",
];

/// One telemetry record.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Record {
    pub v: u32,
    pub cid: u32,
    pub dlc: u32,
    pub verdict: u32,
    pub rule: u32,
    pub insn: u32,
    pub policy: u32,
    pub generation: u32,
    pub accepted: u64,
    pub blocked: u64,
    pub dropped: u64,
    pub faults: u64,
    pub tamper: u64,
    pub latched: u64,
    pub runs: u64,
    pub panics: u64,
}

/// Why a line was rejected, with the line number for the operator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParseError {
    pub line: usize,
    pub message: String,
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "line {}: {}", self.line, self.message)
    }
}

/// Parse one telemetry line strictly.
///
/// Accepted shape: `{` then exactly the §6 keys in order, `:` between key and
/// value, `,` between fields, `}` last. Non-negative decimal integers only.
/// Whitespace between tokens is tolerated; anything else is an error.
pub fn parse_line(line: &str, lineno: usize) -> Result<Record, ParseError> {
    let err = |msg: String| ParseError {
        line: lineno,
        message: msg,
    };

    let bytes = line.trim().as_bytes();
    let mut i = 0usize;
    let expect = |i: &mut usize, ch: u8| -> Result<(), ParseError> {
        while *i < bytes.len() && bytes[*i].is_ascii_whitespace() {
            *i += 1;
        }
        if *i >= bytes.len() {
            return Err(err(format!("unexpected end of line, expected {:?}", ch as char)));
        }
        if bytes[*i] != ch {
            return Err(err(format!(
                "expected {:?} at column {}, found {:?}",
                ch as char,
                *i + 1,
                bytes[*i] as char
            )));
        }
        *i += 1;
        Ok(())
    };

    expect(&mut i, b'{')?;

    let mut values: [u64; 16] = [0u64; 16];
    let mut count = 0usize;

    loop {
        // Key.
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        expect(&mut i, b'"')?;
        let key_start = i;
        while i < bytes.len() && bytes[i] != b'"' {
            i += 1;
        }
        if i >= bytes.len() {
            return Err(err("unterminated key".to_string()));
        }
        let key = std::str::from_utf8(&bytes[key_start..i])
            .map_err(|_| err("key is not UTF-8".to_string()))?;
        i += 1; // closing quote
        expect(&mut i, b':')?;
        // Value: non-negative integer.
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let val_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == val_start {
            return Err(err(format!("value for {:?} is not an unsigned integer", key)));
        }
        let text = std::str::from_utf8(&bytes[val_start..i])
            .map_err(|_| err("value is not UTF-8".to_string()))?;
        let value: u64 = text
            .parse()
            .map_err(|_| err(format!("value {:?} for {:?} does not fit u64", text, key)))?;

        let index = KEYS
            .iter()
            .position(|k| *k == key)
            .ok_or_else(|| err(format!("unknown key {:?}", key)))?;
        if index != count {
            return Err(err(format!(
                "key {:?} at position {} but CONTRACTS §6 requires {:?}",
                key, count, KEYS[count]
            )));
        }
        values[index] = value;
        count += 1;

        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            return Err(err("unterminated object".to_string()));
        }
        match bytes[i] {
            b',' => {
                i += 1;
                if count == KEYS.len() {
                    return Err(err("trailing comma after the last key".to_string()));
                }
            }
            b'}' => {
                i += 1;
                break;
            }
            other => {
                return Err(err(format!(
                    "expected ',' or '}}' at column {}, found {:?}",
                    i + 1,
                    other as char
                )))
            }
        }
    }

    // Trailing content is a protocol error, not something to ignore.
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    if i != bytes.len() {
        return Err(err(format!(
            "trailing content after the object at column {}",
            i + 1
        )));
    }
    if count != KEYS.len() {
        return Err(err(format!(
            "record has {} key(s), CONTRACTS §6 defines {}",
            count,
            KEYS.len()
        )));
    }

    let clamp32 = |v: u64| -> u32 {
        if v > u32::MAX as u64 {
            u32::MAX
        } else {
            v as u32
        }
    };

    Ok(Record {
        v: clamp32(values[0]),
        cid: clamp32(values[1]),
        dlc: clamp32(values[2]),
        verdict: clamp32(values[3]),
        rule: clamp32(values[4]),
        insn: clamp32(values[5]),
        policy: clamp32(values[6]),
        generation: clamp32(values[7]),
        accepted: values[8],
        blocked: values[9],
        dropped: values[10],
        faults: values[11],
        tamper: values[12],
        latched: values[13],
        runs: values[14],
        panics: values[15],
    })
}

/// Aggregate counters over a whole telemetry run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Summary {
    pub frames: u64,
    pub accepted: u64,
    pub blocked: u64,
    pub dropped: u64,
    pub faults: u64,
    pub tamper: u64,
    pub runs: u64,
    pub panics: u64,
    pub latched: u64,
    /// Frames attributed to each 1-based rule id (0 = no rule).
    pub per_rule: BTreeMap<u32, u64>,
    /// Frames per verdict value (`0` pass, `1` block, `2` fault).
    pub verdicts: BTreeMap<u32, u64>,
    /// Lines that did not parse.
    pub bad_lines: u64,
    /// The last error, for the operator.
    pub last_error: Option<ParseError>,
    /// Highest generation observed.
    pub generation: u32,
    /// Last raw record, for the tail mode's incremental display.
    pub last: Option<Record>,
}

impl Summary {
    pub fn new() -> Summary {
        Summary::default()
    }

    /// Fold one record in.
    pub fn push(&mut self, r: &Record) {
        self.frames += 1;
        self.accepted = r.accepted;
        self.blocked = r.blocked;
        self.dropped = r.dropped;
        self.faults = r.faults;
        self.tamper = r.tamper;
        self.latched = r.latched;
        self.runs = r.runs;
        self.panics = r.panics;
        self.generation = self.generation.max(r.generation);
        *self.per_rule.entry(r.rule).or_insert(0) += 1;
        *self.verdicts.entry(r.verdict).or_insert(0) += 1;
        self.last = Some(*r);
    }

    /// Count a line that failed to parse.
    pub fn push_error(&mut self, e: ParseError) {
        self.bad_lines += 1;
        self.last_error = Some(e);
    }

    /// One formatted table row: fixed-width columns, colourless.
    pub fn row(&self, index: u64, r: &Record) -> String {
        std::format!(
            "{:>6}  {:>8}  {:>3}  {:>7}  {:>4}  {:>6}  {:>8} {:>7} {:>7} {:>6}",
            index,
            std::format!("0x{:03x}", r.cid),
            r.dlc,
            verdict_label(r.verdict),
            r.rule,
            r.insn,
            r.accepted,
            r.blocked,
            r.dropped,
            r.faults
        )
    }

    /// Column header for `row`.
    pub fn header() -> String {
        std::format!(
            "{:>6}  {:>8}  {:>3}  {:>7}  {:>4}  {:>6}  {:>8} {:>7} {:>7} {:>6}",
            "frame#", "id", "dlc", "verdict", "rule", "insn", "accepted", "blocked", "dropped",
            "faults"
        )
    }

    /// Final summary block.
    pub fn footer(&self) -> String {
        let mut out = String::new();
        out.push_str(&std::format!(
            "frames={} accepted={} blocked={} dropped={} faults={}\n",
            self.frames,
            self.accepted,
            self.blocked,
            self.dropped,
            self.faults
        ));
        out.push_str(&std::format!(
            "tamper={} runs={} panics={} latched={} generation={} bad_lines={}\n",
            self.tamper,
            self.runs,
            self.panics,
            self.latched,
            self.generation,
            self.bad_lines
        ));
        out
    }

    /// Stable machine-readable report (CONTRACTS §6 shape, plus the aggregate).
    pub fn to_json(&self) -> String {
        let per_rule: Vec<(String, u64)> = self
            .per_rule
            .iter()
            .map(|(k, v)| (k.to_string(), *v))
            .collect();
        let verdicts: Vec<(String, u64)> = self
            .verdicts
            .iter()
            .map(|(k, v)| (verdict_name(*k).to_string(), *v))
            .collect();

        let mut o = Object::new();
        o.uint("frames", self.frames)
            .uint("accepted", self.accepted)
            .uint("blocked", self.blocked)
            .uint("dropped", self.dropped)
            .uint("faults", self.faults)
            .uint("tamper", self.tamper)
            .uint("runs", self.runs)
            .uint("panics", self.panics)
            .uint("latched", self.latched)
            .raw("per_rule", &counters(&per_rule))
            .raw("verdicts", &counters(&verdicts))
            .uint("bad_lines", self.bad_lines)
            .uint("generation", self.generation as u64);
        o.finish()
    }
}

/// `sg_verdict_name`.
pub fn verdict_name(verdict: u32) -> &'static str {
    match verdict {
        0 => "PASS",
        1 => "BLOCK",
        2 => "FAULT",
        _ => "UNKNOWN",
    }
}

/// Short label for the table's `verdict` column.
pub fn verdict_label(verdict: u32) -> &'static str {
    match verdict {
        0 => "pass",
        1 => "block",
        2 => "fault",
        _ => "?",
    }
}

/// Result of a `--once` read: the summary plus how many lines were consumed.
#[derive(Clone, Debug)]
pub struct Run {
    pub summary: Summary,
    pub lines: u64,
}

/// Read a whole telemetry file and aggregate it. `--once` mode.
pub fn read_once(path: &std::path::Path) -> crate::CliResult<Run> {
    let text = crate::read_text(path)?;
    let mut summary = Summary::new();
    let mut lines = 0u64;
    for (idx, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        lines += 1;
        match parse_line(line, idx + 1) {
            Ok(record) => summary.push(&record),
            Err(e) => summary.push_error(e),
        }
    }
    Ok(Run { summary, lines })
}

/// Tail a growing telemetry file until stdin is closed.
///
/// CONTRACTS §11 forbids clocks in decision paths; this loop sleeps a fixed
/// 200 ms between polls and makes no decision from the wall clock, so the
/// sequence of records it emits is purely a function of the file's content.
pub fn tail<W: Write + ?Sized>(
    path: &std::path::Path,
    out: &mut W,
    poll: std::time::Duration,
    max_polls: Option<u64>,
) -> crate::CliResult<Run> {
    let mut summary = Summary::new();
    let mut lines = 0u64;
    let mut offset = 0u64;
    let mut index = 0u64;
    let mut polls = 0u64;

    writeln!(out, "{}", Summary::header()).map_err(|e| crate::CliError::io("write", path, e))?;

    loop {
        let mut file = match std::fs::File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // The gateway may not have created the file yet; keep polling.
                std::thread::sleep(poll);
                polls += 1;
                if let Some(limit) = max_polls {
                    if polls >= limit {
                        break;
                    }
                }
                continue;
            }
            Err(e) => return Err(crate::CliError::io("open", path, e)),
        };
        let len = file
            .metadata()
            .map_err(|e| crate::CliError::io("stat", path, e))?
            .len();
        if len > offset {
            file.seek(SeekFrom::Start(offset))
                .map_err(|e| crate::CliError::io("seek", path, e))?;
            let mut buf = Vec::new();
            file.read_to_end(&mut buf)
                .map_err(|e| crate::CliError::io("read", path, e))?;
            // Only consume complete lines; a partially written last line is
            // re-read on the next poll.
            let consumed = match buf.iter().rposition(|&b| b == b'\n') {
                Some(pos) => pos + 1,
                None => 0,
            };
            if consumed == 0 {
                // Nothing complete yet.
            } else {
                offset += consumed as u64;
                let text = String::from_utf8_lossy(&buf[..consumed]).to_string();
                for line in text.lines() {
                    if line.trim().is_empty() {
                        continue;
                    }
                    lines += 1;
                    index += 1;
                    match parse_line(line, index as usize) {
                        Ok(record) => {
                            summary.push(&record);
                            writeln!(out, "{}", summary.row(index, &record))
                                .map_err(|e| crate::CliError::io("write", path, e))?;
                        }
                        Err(e) => {
                            summary.push_error(e);
                        }
                    }
                }
            }
        }

        polls += 1;
        if let Some(limit) = max_polls {
            if polls >= limit {
                break;
            }
        }
        std::thread::sleep(poll);
    }

    writeln!(out, "{}", summary.footer()).map_err(|e| crate::CliError::io("write", path, e))?;
    Ok(Run { summary, lines })
}

/// Render the full table for a completed run (used by `--once`).
pub fn render_table(run: &Run, path: &std::path::Path) -> crate::CliResult<String> {
    let text = crate::read_text(path)?;
    let mut out = String::new();
    out.push_str(&Summary::header());
    out.push('\n');
    let mut index = 0u64;
    for (idx, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        index += 1;
        match parse_line(line, idx + 1) {
            Ok(record) => {
                out.push_str(&run.summary.row(index, &record));
                out.push('\n');
            }
            Err(e) => {
                out.push_str(&std::format!(
                    "{:>6}  malformed line {}: {}\n",
                    index, idx + 1, e.message
                ));
            }
        }
    }
    out.push_str(&run.summary.footer());
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The exact example line from CONTRACTS §6.
    const SAMPLE: &str = "{\"v\":1,\"cid\":291,\"dlc\":8,\"verdict\":1,\"rule\":2,\"insn\":37,\
\"policy\":3735928559,\"gen\":4,\"accepted\":12,\"blocked\":3,\"dropped\":0,\"faults\":0,\
\"tamper\":0,\"latched\":0,\"runs\":4,\"panics\":0}";

    #[test]
    fn parses_the_contract_sample() {
        let r = parse_line(SAMPLE, 1).expect("parses");
        assert_eq!(r.v, 1);
        assert_eq!(r.cid, 291);
        assert_eq!(r.dlc, 8);
        assert_eq!(r.verdict, 1);
        assert_eq!(r.rule, 2);
        assert_eq!(r.insn, 37);
        assert_eq!(r.policy, 3_735_928_559);
        assert_eq!(r.generation, 4);
        assert_eq!(r.accepted, 12);
        assert_eq!(r.blocked, 3);
        assert_eq!(r.dropped, 0);
        assert_eq!(r.faults, 0);
        assert_eq!(r.tamper, 0);
        assert_eq!(r.latched, 0);
        assert_eq!(r.runs, 4);
        assert_eq!(r.panics, 0);
    }

    #[test]
    fn tolerates_whitespace_but_not_reordering() {
        assert!(parse_line(&SAMPLE.replace(',', ", "), 1).is_ok());
        assert!(parse_line(&std::format!("  {}  ", SAMPLE), 1).is_ok());
        // Swap two keys: a reordered line is a protocol error.
        let swapped = SAMPLE.replace("\"dlc\":8,\"verdict\":1", "\"verdict\":1,\"dlc\":8");
        assert!(parse_line(&swapped, 1).is_err());
    }

    #[test]
    fn rejects_every_kind_of_garbage() {
        let cases = [
            String::new(),
            "{}".to_string(),
            SAMPLE.replace('}', ",}"),
            SAMPLE.replace("\"v\":1,", ""),
            std::format!("{}{{}}", SAMPLE),
            SAMPLE.replace("\"dlc\":8", "\"dlc\":8.5"),
            SAMPLE.replace("\"dlc\":8", "\"dlc\":-8"),
            SAMPLE.replace("\"dlc\":8", "\"dlc\":\"8\""),
            SAMPLE.replace("\"dlc\"", "\"unknown\""),
            SAMPLE.replace("{\"v\"", "[\"v\""),
            SAMPLE.replace("\"v\":1", "\"v\":abc"),
            SAMPLE.replace("\"runs\":4,\"panics\":0", "\"runs\":4"),
            std::format!("{},", SAMPLE),
        ];
        for case in cases {
            assert!(
                parse_line(&case, 1).is_err(),
                "accepted malformed line {:?}",
                case
            );
        }
    }

    #[test]
    fn rejects_trailing_text_and_nesting() {
        assert!(parse_line(&std::format!("{} trailing", SAMPLE), 1).is_err());
        assert!(parse_line(&SAMPLE.replace("\"runs\":4", "\"runs\":{\"a\":4}"), 1).is_err());
    }

    #[test]
    fn summary_aggregates_correctly() {
        let mut s = Summary::new();
        for (i, verdict) in [0u32, 1, 1, 2].iter().enumerate() {
            let mut r = parse_line(SAMPLE, 1).unwrap();
            r.verdict = *verdict;
            r.rule = i as u32;
            r.accepted = i as u64;
            r.blocked = i as u64;
            s.push(&r);
        }
        assert_eq!(s.frames, 4);
        assert_eq!(s.accepted, 3);
        assert_eq!(s.blocked, 3);
        assert_eq!(s.generation, 4);
        assert_eq!(s.verdicts.get(&1), Some(&2));
        assert_eq!(s.verdicts.get(&0), Some(&1));
        assert_eq!(s.per_rule.get(&2), Some(&1));
    }

    #[test]
    fn json_report_is_stable_and_complete() {
        let mut s = Summary::new();
        for verdict in [0u32, 1, 1, 2] {
            let mut r = parse_line(SAMPLE, 1).unwrap();
            r.verdict = verdict;
            s.push(&r);
        }
        let json = s.to_json();
        assert_eq!(json, s.to_json(), "report must be deterministic");
        for key in [
            "frames",
            "accepted",
            "blocked",
            "dropped",
            "faults",
            "tamper",
            "runs",
            "panics",
            "latched",
            "per_rule",
            "verdicts",
        ] {
            assert!(
                json.contains(&std::format!("\"{}\":", key)),
                "missing {} in {}",
                key,
                json
            );
        }
        assert!(json.starts_with('{') && json.ends_with('}'));
    }

    #[test]
    fn table_columns_are_fixed_width() {
        let r = parse_line(SAMPLE, 1).unwrap();
        let mut s = Summary::new();
        s.push(&r);
        let row = s.row(1, &r);
        let header = Summary::header();
        assert_eq!(row.len(), header.len(), "header/row width mismatch");
        // Digits, hex, letters, spaces and dashes only: colourless.
        assert!(row
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == ' ' || c == 'x'));
    }

    #[test]
    fn bad_lines_are_counted_not_swallowed() {
        let mut s = Summary::new();
        s.push(&parse_line(SAMPLE, 1).unwrap());
        s.push_error(ParseError {
            line: 2,
            message: "boom".to_string(),
        });
        assert_eq!(s.bad_lines, 1);
        assert_eq!(s.frames, 1);
        assert!(s.last_error.is_some());
    }

    #[test]
    fn verdict_names_match_the_abi() {
        assert_eq!(verdict_name(0), "PASS");
        assert_eq!(verdict_name(1), "BLOCK");
        assert_eq!(verdict_name(2), "FAULT");
        assert_eq!(verdict_label(0), "pass");
        assert_eq!(verdict_label(9), "?");
    }
}
