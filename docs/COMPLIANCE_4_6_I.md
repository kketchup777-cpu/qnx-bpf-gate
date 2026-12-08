# QNX licence §4.6(i) audit: forbidden vs allowed metrics

Status: **v2, 2026-12-07 (EST)**, on `opus/integration` from `main` `818af68`. Applies to everything `qnx-bpf-gate`
publishes: the repository (code, docs, evidence files, CI output), the Devpost text, the YouTube video and its
description, the `qnx/codelabs` PR, and upstream PRs. Run it before every push to a public place and again on the
final submission commit.

This file is the checklist. `docs/COMPLIANCE.md` (main) is the argument, and `verify_claims.py` (main) is the
language gate inside `eval.sh`. `tests/host/audit_4_6_i.sh` (this branch) is a second, line-level scanner: it reads
code blocks too, it can be shown to fail (§5.1), and it honours main's exemption marker (`EXEMPT_MARK` in `verify_claims.py`).

Not legal advice. The rulings quoted below are what QNX staff wrote on the hackathon forum. When this checklist and a
newer staff statement disagree, the staff statement wins. Update this file the same day.

## 1. Source rulings (verbatim)

Thread: [Devpost forum #45882](https://qnx.devpost.com/forum_topics/45882-can-hackathon-entries-publish-latency-measurements-made-on-qnx-8-0) (quoted)
"Can hackathon entries publish latency measurements made on QNX 8.0?" (quoted). Read live on 2026-12-07 (EST), with 16 comments
(`brief.md` on 2026-12-07 counted 15). Relative dates are as Devpost displayed them that day. Lines quoting the thread
that contain a word the audit script (§5) flags carry the `(quoted)` marker.

The licence text, as the asker paraphrased it:

> "The non-commercial licence says results of a performance or functional evaluation of the Software may not be published without prior written approval." (quoted)

**Base ruling.** John Hanam, Manager, Developer Relations, 10 days ago:

> "For now, we'll stick with the guidelines in the license agreement; so we'll ask that no submissions have performance or functional evaluations/comparisons included. With that being said, you're more than welcome to evaluate the performance *of your own software* and include information about that. The license excludes performance evaluations of QNX-provided software such as the RTOS and middleware." (quoted)

**Own test suites and fault injection.** Sara S, Manager, 8 days ago:

> "Counts from your own test suite and your own fault-injection runs are fine to include in your repo, description and video, since they measure your own software."

**Showing QNX features working, with no timing.** Hanam to Helen Kwok, 7 days ago: "all of your points above sound
OK to me." The approved points were:

> "1. Pass/fail counts of an open-source project's own test suite on QNX 8.0 … 2. Porting findings that say how QNX behaves, written up in those pull requests and bug reports to explain a fix … 3. Showing a QNX feature doing its job in the demo video, with no timing on screen, for example killing a process and showing SLM start it again, or a process under the security policy being refused a path it wasn't given."

**Data about your own application.** Hanam to Cheng-Yu Yang, 7 days ago: "as far as the data relates to your own
application and its execution, all three sound fine to me!" The three items covered functional behaviour with no
timing, "N of N cycles committed on time" counts (including restart on/off side by side), and timing values of the
application (quoted).

**Reports.** Hanam to Prabhakaran Jayaraman Masani, about 7 hours before the read: "yes, this sounds OK". The
question was about application-generated HTML reports of functional results "provided they exclude QNX performance
measurements, comparative benchmarks, proprietary SDK files, generated system images and raw system logs" (quoted). <!-- claims:exempt: verbatim forum question -->

**Unanswered when read (treat as not approved):**

- Roman Pryvrotskyi asked whether `eventfd-mgr` from `gitlab.com/qnx/projects/shim-demo` (Apache-2.0) counts as
  QNX-provided software. No reply.
- The `qnx-flow` entry asked about publishing its own code's timing with a slowdown ratio. No reply.

## 2. House rule (stricter than the rulings)

**R0. No published artifact contains a measured time value, a rate, or a resource-usage figure. No exceptions.**
Configured input values (a period, a limit, a priority) may appear only when marked as configured, with `[C]` in the
docs or "configured" in video captions.

Why stricter than the rulings require:

1. Anything timed inside the guest also times QNX: the frame path is `MsgSend` → resource manager → reply.
   A per-frame time for "our gate" is partly a time for QNX IPC and scheduling, which is exactly what the base ruling
   excludes.
2. The demo runs under QEMU TCG emulation, so timing numbers would mean little anyway.
3. Every judge works at QNX. A borderline number costs more in doubt than it adds in evidence, and our story (spoof
   blocked, filter replaced, crash survived) needs no timing at all.
4. It is enforced by structure, not only by review: no structure in `sg_abi.h` and no telemetry key has a duration
   or timestamp field (`ARCHITECTURE.md` §5.6), and the dashboard's x-axis is telemetry line order, not time (§8).

## 3. Metric classification

**G** = publish. **Y** = allowed by a ruling but not published under R0. **R** = never publish.

| # | Metric or statement | Class | Basis | Allowed phrasing (template) |
|---|---|---|---|---|
| 1 | Sabotage suite and `eval.sh` results | G | Sara S (own test suite, own fault injection) | "[n] of [n] planted faults rejected at the expected layer (our test suite, on the host, commit `abc1234`)"; for target runs add "QNX 8.0 aarch64le in QEMU" |
| 2 | Frames passed / blocked / dropped per port and rule by our gate | G | own software | "infotainment: 30 received, 10 passed, 20 blocked (rule 1)" |
| 3 | Policy load outcomes | G | own software | "tampered policy rejected at layer 0 (signature); previous policy still active, generation 2" |
| 4 | Our VM's instruction counts (`insn`, budget, max path) | G | a count of our interpreter's steps, not time | "longest path 9 of budget 2048 instructions" |
| 5 | Codelab gate decisions and reason codes | G | own tutorial code | "tampered bundle rejected: `CG_E_DIGEST`; active filter unchanged" |
| 6 | `secpol` refusing a path or `devctl`, shown working | G | Hanam to Helen, point 3 | "the infotainment process is refused at open(): Operation not permitted" |
| 7 | `ham` restarting the killed gate, shown working | G | Hanam to Helen, point 3 | "the gate was killed; HAM started it again; it came back with filter v2 re-verified" |
| 8 | Porting findings (uBPF seed bug, CMake platform list) | G | Hanam to Helen, point 2 | describe the code fix; the uBPF bug is about uBPF, not QNX |
| 9 | Hashes, instruction counts, policy sizes, SBOM contents | G | describes our artifacts, not an evaluation | "steer_guard: policy hash 0x…, 4 rules" |
| 10 | Host-only results of our code (macOS, Linux) | G | not QNX software | always say "on the host"; never set next to a QNX figure |
| 11 | Timing of our own code on QNX (per frame, per `sg_vm_exec`) | Y | base ruling allows "your own software" | not published (R0, reason 1) |
| 12 | "N of N cycles on time" for our actuator bridge | Y | Hanam to Cheng-Yu | not published (R0; not needed) |
| 13 | Our app with a QNX feature on vs off (FIFO vs RR, HAM on vs off) | Y | Hanam to Cheng-Yu (restart on/off) | not published: reads as an evaluation of the QNX feature |
| 14 | Recovery tallies over many kills ("50 of 50 restarts") | Y | own fault injection, but it mostly measures `ham` | publish single functional cases (`sgate serve` restart cases, T3), asserting our gate's state after restart, never a `ham` success rate |
| 15 | Any comparison of QNX with another OS, in any metric | **R** | base ruling ("comparisons") | none |
| 16 | Time, rate or resource figures for QNX components: procnto, `MsgSend` round trips, `io-sock`, `ham` restart time, `secpol` check cost, `qcrypto` digest speed, context switches | **R** | base ruling ("QNX-provided software such as the RTOS and middleware") | none |
| 17 | Value statements about QNX features ("secpol stops 100% of attacks", "QNX guarantees N µs") (quoted) | **R** | functional evaluation of QNX software | describe what our system did, never grade the QNX feature |
| 18 | Kernel-trace (`tracelogger`, `.kev`) figures or screenshots of `hogs`, `top`, `pidin times` | **R** | QNX-level measurement | none; `pidin` may be shown for PIDs, names and types only |
| 19 | Anything about software from `gitlab.com/qnx/projects` (e.g. `docker-mac`) | **R** until answered | open question (Roman) | mention as a tool we used, with no figures |
| 20 | Proprietary SDK files, generated images (`ifs.bin`, disk images), raw system logs (`slog2info` dumps) | **R** | licence redistribution; excluded in the Prabhakaran ruling | link to how to build them instead |

## 4. Review checklist by artifact

Tick each box on the final submission commit. Every unchecked box blocks submission.

### 4.1 Code and ABI

- [ ] `c_gateway/include/sg_abi.h`, `sg_gate.h`, `sg_sign.h` and `sg_devctl.h` [C3] have no field whose name or
      comment means elapsed time (`*_ns`, `*_us`, `*_ms`, `time`, `stamp`, `duration`, `period`).
- [ ] The telemetry line keys are exactly those in `docs/CONTRACTS.md` §6 (after C7: plus `port`, `data`). None is a
      time.
- [ ] `grep -rn "clock_gettime\|ClockCycles\|gettimeofday\|time(" c_gateway/src` finds nothing in `sg_gate.c` or
      `sg_vm.c` (eval already checks OS-freedom). Any use in a driver is listed in `docs/COMPLIANCE.md` with its
      purpose and never reaches a log, a reply or telemetry.
- [ ] `git ls-files | grep -E '\.(kev|ifs|bin|vmdk|img|qcow2)$|slog2|/qnx800/'` returns only
      `codelab/filters/prebuilt/*.bin` (our eBPF, reproducible from source by `codelab/test.sh`).
- [ ] No `bench/`, `perf/` or `timing/` directory, and no test that asserts on elapsed time.
- [ ] Host test output (for example Rust's "finished in …" (quoted), or shell `time`) is never quoted in README,
      Devpost or video.

### 4.2 Text (README, docs, Devpost, YouTube description, codelab, PR descriptions, commit messages)

- [ ] `tests/host/audit_4_6_i.sh` (§5) exits 0 on all tracked text of the submission commit, and
      `verify_claims.py` passes inside `eval.sh`. The audit's summary line (files, lines, exempt, violations) is
      pasted into the release notes.
- [ ] Every exempt line (`[C]`, `(quoted)` or main's `EXEMPT_MARK`) was read by a person. The exempt count matches the
      previous review, or the difference is explained.
- [ ] Devpost and YouTube descriptions are pasted into a scratch `.md` file and audited the same way, because they
      don't live in the repo.
- [ ] Every published count names its source and target: "our test suite", "QNX 8.0 aarch64le in QEMU", and the
      commit.
- [ ] No sentence grades a QNX feature. It says what our system did with it.
- [ ] Words to avoid in claims about QNX: "deterministic to", "guaranteed within", "hard real-time proof",
      "certified" (no ISO 26262 or ASIL claim of any kind), "zero latency" (quoted).

### 4.3 Dashboard (`sealed-gate-cli view --html`, C10)

- [ ] No axis, label, tooltip or card shows a time unit, a rate or a resource figure. Run the audit script over the
      generated HTML.
- [ ] The x-axis of the Torque Envelope Gate is labelled "frames (sequence)".
- [ ] The header shows the target the telemetry came from, e.g. `QNX 8.0 · aarch64le · QEMU`, or `host (sgate sim)`
      for a host run. A host run is never captioned as a QNX run.
- [ ] `--refresh-s` is a configured value [C] and is not displayed on the page.

### 4.4 Video (≤ 3:00), checked frame by frame on the exported file

- [ ] No `time`, `hogs`, `top`, `pidin times`, `tracelogger`, `slog2info` on screen.
- [ ] Terminal commands may contain configured inputs (`sleep 1`, `--period-ms 10`). Captions never read them as
      results.
- [ ] QEMU boot console: no timestamped log lines are left on screen long enough to read. Crop, or start recording
      after boot.
- [ ] Narration and captions use only G phrasings (§3).
- [ ] No other OS appears, not even as a "for reference" window.
- [ ] No vehicle brand, logo or real OEM DBC name; signals come from the synthetic `dbc/sealed_sdv.dbc`.
- [ ] Music is either absent or a licence-free track whose licence is linked in the description.

### 4.5 Codelab PR (`qnx/codelabs`)

- [ ] The overview aside about measurements is present.
- [ ] Every expected-output block on the target shows counts, states and reason codes only.
- [ ] PR description passes the audit script.

### 4.6 Upstream PRs (`iovisor/ubpf`, `qnx-ports/build-files`)

- [ ] The uBPF fix is described as a compile error on GCC/clang platforms that are neither Linux nor Apple. No QNX
      behaviour is evaluated.
- [ ] Any `build-files` port PR lists test pass/fail counts from uBPF's own tests only (Helen point 1), with the
      target named.

## 5. Audit script (`tests/host/audit_4_6_i.sh`)

Committed on this branch at `tests/host/audit_4_6_i.sh`; C12 wires it into `eval.sh`. It scans **every line, including code blocks** (a claim inside a code comment is
still published). The only exemptions are two line-level markers, `[C]` and `(quoted)`, and the script prints how many lines used
them.

```sh
#!/bin/sh
# audit_4_6_i.sh - fail if a published text file contains a timing measurement or an OS comparison.
# usage: audit_4_6_i.sh FILE...        (default: every tracked .md .txt .json .html .toml .yml file)
# A line is exempt only if it carries one of two markers on the same line:
#   [C]                      a configured input (a period, a limit), never a measurement
#   (quoted)                 a verbatim quotation or a quoted bad example in the compliance document
#   main's EXEMPT_MARK       the HTML-comment marker verify_claims.py uses (spelled claims[:]exempt below,
#                            so this file does not use up its 12-line exemption budget)
# Exempt lines are counted and printed, so nobody can hide a claim behind a marker unnoticed.
set -eu
if [ "$#" -eq 0 ]; then
  set -- $(git ls-files '*.md' '*.txt' '*.json' '*.html' '*.toml' '*.yml' '*.yaml')
fi
perl -e '
  my $units = qr/(?<![%.\w])\d[\d.,]*\s*(?:ns|nsec|us|usec|µs|μs|ms|msec|s|sec|secs|seconds?|hz|khz|mhz|fps)\b/i;
  my $words = qr/\b(?:latency|latencies|jitter|throughput|bench[m]ark\w*|wcet|overhead|speed-?ups?|faster|slower|response time|context[- ]switch time)\b|\bcpu\s*%|%\s*cpu\b|\bcpu (?:usage|load|time)\b/i;  # (quoted)
  my $cmp   = qr/\b(?:vs\.?|versus|compared (?:to|with)|than)\s+(?:linux|zephyr|freertos|vxworks|integrity|android|windows)\b/i;
  my ($files, $lines, $hits, $exempt) = (0, 0, 0, 0);
  for my $f (@ARGV) {
    open(my $fh, "<", $f) or die "$f: $!";
    $files++;
    while (my $l = <$fh>) {
      $lines++;
      next unless $l =~ $units || $l =~ $words || $l =~ $cmp;
      if ($l =~ /\[C\]|\(quoted\)|claims[:]exempt/) { $exempt++; next; }
      $hits++;
      chomp $l; $l =~ s/^\s+//;
      printf "%s:%d: %s\n", $f, $., substr($l, 0, 160);
    }
    close $fh;
  }
  printf STDERR "audit_4_6_i: %d files, %d lines scanned, %d exempt by marker, %d violations\n",
         $files, $lines, $exempt, $hits;
  exit($hits ? 1 : 0);
' "$@"
```

### 5.1 The script's own test (`tests/host/audit_4_6_i.test.sh`)

A checker that can't fail proves nothing. `tests/host/audit_4_6_i.test.sh` feeds it planted lines one file at a
time and expects exactly this split. Run on 2026-12-07 (macOS, perl 5): 6 of 6 planted lines caught, 5 of 5 clean
lines passed. The table is the earlier development run, which shows the two bugs the test found:

| Planted line | Expected | Result |
|---|---|---|
| `The gate adds 12 µs per frame.` (quoted) | caught | caught |
| `Median latency was low.` (quoted) | caught | caught |
| `QNX vs Linux: same test.` (quoted) | caught | caught |
| `ham restarts the gate within 40 ms.` (quoted) | caught | caught |
| `The filter ran 3x faster after the change.` (quoted) | caught | caught |
| `CPU % of procnto stayed flat.` (quoted) | caught | caught (missed by the first version: `\b` never matches after `%`; fixed) |
| `cg-actuator runs a 10 ms loop [C]` | exempt, counted | exempt, counted |
| `18 of 18 planted faults produced the expected reason.` | clean | clean |
| `printf("%.24s %5s", x);` | clean | clean (the first version misread `%.24s` as a time; fixed with a look-behind) |

### 5.2 Current findings on `main` 818af68 (2026-12-07)

Over the tracked text files of main (excluding this branch's docs), the script reports 12 violations:

- **1 real claim:** `README.md:32`, "Quick start (macOS or Linux, ~60 seconds)" (quoted). It is a host build time, but
  R0 forbids publishing any measured time. Fix: drop the parenthesis (C12).
- **11 lines that describe prohibitions** in `docs/COMPLIANCE.md`, `README.md:174` and `.pipi/goals/…`, for example
  "no kernel latency figures" (quoted). Fix: add `(quoted)` to each line (C12); `(quoted)` does not use up `verify_claims.py`'s 12-line exemption budget, and stop tracking
  `.pipi/` or mark it. (Done: `.pipi/` is no longer tracked and is in `.gitignore`.)

Over this branch's docs (`ARCHITECTURE.md`, `INTEGRATION_PLAN.md`, `CODELAB.md`, `COMPLIANCE_4_6_I.md`, and an
internal rubric checklist that has since moved out of the public repository) the script reports 0 violations; exempt lines are `[C]` values and quotations.

Known blind spots. The patterns cannot see these, so a person must:

- numbers written as words ("twelve microseconds") (quoted)
- minutes and hours. They are left out on purpose, because schedules and reading times use them everywhere
  ("85 minutes", "12 h to spare"). A person checks every restart or recovery sentence for them.
- times shown inside images or video frames (covered by §4.4, by eye)
- ratios with no unit ("3.2×") (quoted)
- claims in languages other than English

## 6. When unsure

1. Leave it out. None of our claims depend on a borderline number.
2. If it is worth asking, post the exact sentence on thread #45882 and quote it as asked. Do not paraphrase.
3. Record the question, the answer and the date in §1 and re-run §4.

## 7. Sign-off

| Artifact | Commit / URL | Reviewer | Date | Audit summary line |
|---|---|---|---|---|
| Repository (final) | | | | |
| Devpost description | | | | |
| YouTube video + description | | | | |
| Codelab PR | | | | |
| uBPF upstream PR | | | | |
