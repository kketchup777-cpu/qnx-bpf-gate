# Demo video script (target length 2:45, hard stop before 3:00)

Judges watch the first 3:00 of a public YouTube video. This script is built to
finish by 2:45 so a slow narration voice or an extra pause cannot push the end
card past the cut-off.

The video is assembled from the storyboard at the bottom of this file:

- **Host scenes** run their commands for real at recording time; the screen shows
  the captured output.
- **Target scenes** replay selected output from a prior revision on QEMU QNX 8.0 `aarch64le`, before the gateway required an installed security policy. They do not demonstrate the current hardened binary. The platform scene extracts only the OS, version, machine and architecture; no raw boot line is shown.
- The target logs are not in git (see `README.md` → "Evidence of QNX Use"). The
  storyboard reads them from `../target-logs/` next to the checkout. Anyone with
  an SDP licence can cross-build the current binary, but a new live run requires a secure image and typed launches as described in `SUBMISSION.md`.

## Rules for every frame

1. **No timing on screen or in the voice-over.** No durations, rates, boot or
   restart figures, and no comparison with another operating system (QNX licence
   §4.6(i)). The only numbers are functional counts of our own gateway and test
   suite, plus identifiers (priority 63, policy hash, generation, rule index).
2. **Say what is not shown.** The restart on target was started by hand. The
   HAM-driven restart (T3) and the `secpol` DENY path (T4) are not shown and
   are documented separately in the [target evidence](../tests/target/EVIDENCE.md), not implied by this footage.
3. **Real output only.** Check each command's exit status and distinguish recorded guest output from commands running on the host.
4. Captions are burned in (at least 40 px, two lines at most), so the video
   works with the sound off.

## Shot list

Times below are editing targets, not the duration of a finished cut. Check the exported video against the submission limit. If the total passes 2:45, shorten narration
and keep the end card.

| # | Time | Scene | Picture | What the judge learns |
|---|---|---|---|---|
| 1 | 0:00–0:09 | `hook` | Title card | Domain, platform, promise |
| 2 | 0:09–0:18 | `target-boot` | Platform identification (selected fields): `QNX 8.0.0 QEMU_virt aarch64le` | It really is QNX 8.0 on `aarch64le` |
| 3 | 0:18–0:32 | `target-attach` | `can-gate` starts fail-safe, attaches, `SCHED_FIFO prio 63`, `POLICY_LOAD 562 bytes rc=0` | Resource manager, realtime dispatch, `devctl` load |
| 4 | 0:32–0:38 | `spec` | `steer_guard.spec`: five readable rules, `steer_from_chassis` highlighted | The rule is data, not code |
| 5 | 0:38–0:47 | `compile` | `sealed-gate-cli compile` → `policy_hash32=0x9feab53c` | Signed eBPF; same hash the target loaded |
| 6 | 0:47–1:02 | `target-same-bytes` | Two target telemetry records: port 1 verdict 0, port 2 verdict 1 rule 2 | The policy sees the opened port, not a sender-supplied ID |
| 7 | 1:02–1:12 | `host-same-bytes` | The same two frames through `sgate sim` on the host | Same verdicts on the host, so the logic is testable |
| 8 | 1:12–1:23 | `tamper` | Host `verify` of a one-bit-flipped policy → `FAIL … SG_SEAL_ERR_POLICY_HASH`; target `POLICY_LOAD 522 bytes rc=-1`, `generation=1` | A bad update is refused and the running rule keeps working |
| 9 | 1:23–1:36 | `target-restart` | Target: restart on last known good, three nodes listed, `latched=1 panic_reason=7` | Restart comes back closed |
| 10 | 1:36–1:50 | `secpol` | `class can_gate { send_chassis send_infotainment observe load latch clear }`, `secpolcompile` accepts it, rejects the old grammar | Who may send or load is a QNX security policy |
| 11 | 1:50–2:02 | `eval` | The host suite's actual pass/fail/skip summary and sabotage results | Which application checks ran and which were skipped |
| 12 | 2:02–2:10 | `view`, `dashboard` | `sealed-gate-cli view --once` totals, then the HTML dashboard rendered from the same gateway telemetry | Operator view |
| 13 | 2:10–2:17 | end card | Shown / not yet shown, repo URL, licence, AI disclosure | Scope, honestly |

## Selected target evidence

These come from the captured logs and are what scenes 2, 3, 6, 8 and 9 print.
If a log is re-captured, the video changes with it; this table must be updated
to match.

| Scene | Log file | Lines |
|---|---|---|
| 2 | `t2-serial.log` | OS, version, machine and architecture only (reformatted) |
| 3 | `t2-merged-final.log` | `can-gate: initial sealed policy missing (gate stays fail-safe)` · `can-gate: attached /dev/can-gate, SCHED_FIFO prio 63, single-threaded dispatch` · `can-gate: POLICY_LOAD 562 bytes rc=0 (generation=1 program_valid=1)` |
| 6 | `t2-merged-final.log` | `…"verdict":0,"rule":0,"insn":16,"policy":2682959164,…,"port":1,"len":8}` · `…"verdict":1,"rule":2,"insn":10,"policy":2682959164,…,"port":2,"len":8}` |
| 8 | `*-verify-previous-policy.log` | `abi=1 generation=1 insn=23 budget=2048 rules=4 policy=0x9edf2abb latched=0 panic_reason=0` · `can-gate: POLICY_LOAD 522 bytes rc=0 (generation=1 program_valid=1)` · `can-gate: POLICY_LOAD 522 bytes rc=-1 (generation=1 program_valid=1)` |
| 9 | `*-secpol-binding.log` | `can-gate: restarted on the last known good policy (generation=1 program_valid=1); latched SG_PANIC_RESTART until an operator clears it` · `abi=1 generation=1 insn=28 budget=2048 rules=5 policy=0x9feab53c latched=1 panic_reason=7` |

`2682959164` is `0x9feab53c`, the hash `sealed-gate-cli compile` prints in scene 5.
Scene 8's target log comes from an earlier run with the four-rule `v1` policy
(`0x9edf2abb`); the narration does not claim it is the same policy as scene 5.

## Build

The optional production commands below require a separate `demo-video` executable and the local target captures. Neither is included in the repository; the shot list can also be used to record the demo manually.

```bash
# from the repository root; target logs in ../target-logs
awk '/^```yaml$/{f=1;next} /^```$/{f=0} f' docs/DEMO.md > docs/demo.storyboard.yaml
demo-video build docs/demo.storyboard.yaml --out /tmp/sealed-sdv-video/demo.mp4 --dry-run
demo-video build docs/demo.storyboard.yaml --out /tmp/sealed-sdv-video/demo.mp4
demo-video check /tmp/sealed-sdv-video/demo.mp4 --max-seconds 175
demo-video contact-sheet /tmp/sealed-sdv-video/demo.mp4 --every 5 --out /tmp/sealed-sdv-video/sheet.png
bash tests/host/audit_4_6_i.sh docs/DEMO.md      # the script itself stays clean
```

`docs/demo.storyboard.yaml` is generated and ignored by git. Before uploading,
look through the contact sheet for any frame that shows a time, a home
directory, or a caption covering a command. Upload as **Public** on YouTube and
put the URL into `SUBMISSION.md`.

## Storyboard

```yaml
version: 1
root: ".."
title: "Sealed-SDV"
subtitle: "Signed, hot-swappable CAN safety policy in a QNX 8.0 resource manager"
repo_url: "github.com/kketchup777-cpu/qnx-bpf-gate"

max_seconds: 175
voice: Samantha
rate: 180
pad: 0.35

defaults:
  color_scheme: dark
  path: "/tmp/sealed-sdv-demo/bin"

prerun:
  - "rm -rf /tmp/sealed-sdv-demo && mkdir -p /tmp/sealed-sdv-demo/bin"
  - "./eval.sh > /tmp/sealed-sdv-demo/eval.log 2>&1"
  - "ln -s \"$PWD/rust_cli/target/release/sealed-gate-cli\" /tmp/sealed-sdv-demo/bin/sealed-gate-cli"
  - "ln -s \"$PWD/build/sgate\" /tmp/sealed-sdv-demo/bin/sgate"
  - "sealed-gate-cli keygen --private /tmp/sealed-sdv-demo/dev.priv --public /tmp/sealed-sdv-demo/dev.pub"
  - "sealed-gate-cli compile --spec dbc/policies/steer_guard.spec --key /tmp/sealed-sdv-demo/dev.priv --out /tmp/sealed-sdv-demo/steer_guard.sealed"
  - "python3 -c \"p='/tmp/sealed-sdv-demo/'; b=bytearray(open(p+'steer_guard.sealed','rb').read()); b[len(b)//2]^=1; open(p+'tampered.sealed','wb').write(b)\""
  - "printf '%s\\n' '{\"cid\":288,\"dlc\":8,\"flags\":0,\"seq\":1,\"data\":\"1000060000000000\",\"port\":1}' '{\"cid\":288,\"dlc\":8,\"flags\":0,\"seq\":1,\"data\":\"1000060000000000\",\"port\":2}' > /tmp/sealed-sdv-demo/same.jsonl"

server:
  port: 8765
  dir: "build/e2e/dash"

caption:
  size: 44
  max_lines: 2

theme:
  bg: "#0b0d10"
  accent: "#ffd166"

end_card:
  title: "Sealed-SDV: a signed, hot-swappable CAN safety policy for QNX 8.0"
  lines:
    - "Previous revision on QEMU QNX 8.0: three paths, devctl load, port-based verdicts, verify-then-swap, manual restart"
    - "Not in this recording: HAM restart and six EPERM opens, verified on separate images"
    - "Counts describe our gateway and tests. No OS performance figures."
    - "Apache-2.0 · ./eval.sh runs host checks; SDP checks are skipped without the toolchain"
  repo_url: "github.com/kketchup777-cpu/qnx-bpf-gate"
  narration: >-
    Sealed-SDV. The code, the tests and the codelab are on GitHub under Apache 2.0.
  seconds: 12
  disclosure: "Narration: synthetic voice (macOS say). Video assembled by AI agents (Claude Opus 5.5, GPT-6.2 Astra, DeepSeek v4.1 Flash, Gemini 4) under the entrant's direction, from real command output and recorded QNX target logs."

scenes:
  - id: hook
    type: title
    title: "Change a steering safety rule on QNX 8.0 without restarting the gateway"
    subtitle: "A signed eBPF policy inside a QNX resource manager"
    bullets:
      - "QNX 8.0 · QEMU aarch64le · resmgr · devctl · SCHED_FIFO · secpol · HAM"
    narration: >-
      This CAN gateway runs on QNX 8.0. We will change its steering safety rule
      while it runs, and show that a bad update leaves the last good rule in place.

  - id: target-boot
    type: terminal
    cwd: "../target-logs"
    window_title: "Recorded target: platform identification"
    callout: "Historical target run · previous revision, non-enforcing image"
    highlight: ["QNX 8.0.0", "aarch64le"]
    narration: >-
      The recorded QNX run used an earlier gateway without an enforcing policy. The current gate requires an installed policy and its own gate process type.
    commands:
      - run: >-
          awk '$1 == "QNX" && $3 == "8.0.0" && $(NF-1) == "QEMU_virt" && $NF ~ /^aarch64le\r?$/ { print $1, $3, $(NF-1), "aarch64le"; seen=1 } END { exit !seen }' t2-serial.log
        expect_exit: 0

  - id: target-attach
    type: terminal
    cwd: "../target-logs"
    window_title: "Historical target log: can-gate"
    callout: "Previous gateway revision · non-enforcing guest"
    font_size: 24
    highlight: ["fail-safe", "SCHED_FIFO prio 63", "POLICY_LOAD 562 bytes rc=0"]
    narration: >-
      With no signed frame filter loaded, the gateway blocks all traffic. It attaches its
      resource manager paths, runs one dispatch thread at SCHED_FIFO priority 63,
      and accepts a signed policy over devctl.
    commands:
      - run: "head -n 5 t2-merged-final.log"
        expect_exit: 0

  - id: spec
    type: terminal
    cwd: "."
    window_title: "host: the policy, as readable rules"
    highlight: ["steer_from_chassis", "field=ingress"]
    narration: >-
      The policy is written as readable rules. This one says steering frames must
      come in on the chassis port.
    commands:
      - run: "grep -E '^(name|budget|default|rule)' dbc/policies/steer_guard.spec"
        expect_exit: 0

  - id: compile
    type: terminal
    cwd: "."
    window_title: "host: compile and sign"
    font_size: 24
    highlight: ["policy_hash32=0x9feab53c"]
    narration: >-
      Our Rust tool compiles the rules to eBPF and signs them with Ed25519. The
      policy hash is the same one the target loaded.
    commands:
      - run: "sealed-gate-cli compile --spec dbc/policies/steer_guard.spec --key /tmp/sealed-sdv-demo/dev.priv --out /tmp/sealed-sdv-demo/steer_guard.sealed 2>&1 | grep -E '^(COMPILED|PROGRAM)'"
        expect_exit: 0

  - id: target-same-bytes
    type: terminal
    cwd: "../target-logs"
    window_title: "Historical target log: telemetry, identical bytes on two ports"
    callout: "Previous gateway revision · non-enforcing guest"
    font_size: 24
    highlight: ["\"verdict\":0,\"rule\":0", "\"verdict\":1,\"rule\":2", "\"port\":1", "\"port\":2"]
    narration: >-
      Now two frames with identical bytes, one written to the chassis port and one
      to the infotainment port. On the target, chassis passes, and infotainment is
      blocked by rule two. The bytes are the same. The path the sender opened is not.
    commands:
      - run: "sed -n '6,8p' t2-merged-final.log"
        expect_exit: 0

  - id: host-same-bytes
    type: terminal
    cwd: "."
    window_title: "host: the same two frames through the same C gate"
    font_size: 24
    highlight: ["\"verdict\":0,\"rule\":0", "\"verdict\":1,\"rule\":2"]
    narration: >-
      The same C code on the host gives the same verdicts, so the safety logic is
      tested before it ships.
    commands:
      - run: "sgate sim --sealed /tmp/sealed-sdv-demo/steer_guard.sealed --pub /tmp/sealed-sdv-demo/dev.pub --frames /tmp/sealed-sdv-demo/same.jsonl --telemetry /tmp/sealed-sdv-demo/same.tel.jsonl > /dev/null && cat /tmp/sealed-sdv-demo/same.tel.jsonl"
        expect_exit: 0

  - id: tamper
    type: terminal
    cwd: "../target-logs"
    window_title: "host verify, then recorded target log: a rejected load"
    callout: "Second command: recorded target log, earlier run with the v1 policy"
    font_size: 24
    highlight: ["SG_SEAL_ERR_POLICY_HASH", "rc=-1", "generation=1"]
    narration: >-
      Flip one bit in a signed policy and it is refused. On the target, a rejected
      load leaves the running policy in charge. Generation one keeps deciding
      traffic.
    commands:
      - run: "sealed-gate-cli verify --sealed /tmp/sealed-sdv-demo/tampered.sealed --pub /tmp/sealed-sdv-demo/dev.pub"
        expect_exit: 1
      - run: "grep -E 'POLICY_LOAD|^abi=' *-verify-previous-policy.log"
        expect_exit: 0

  - id: target-restart
    type: terminal
    cwd: "../target-logs"
    window_title: "recorded target log: restart on the last known good policy"
    callout: "Previous revision · manual restart, not HAM"
    font_size: 24
    highlight: ["last known good policy", "latched=1 panic_reason=7", "chassis", "infotainment"]
    narration: >-
      If the gateway is started again, it re-verifies its last known good policy
      and comes back latched, reason seven, until an operator clears it. Here we
      restarted it by hand. The separate HAM experiment is documented in the repository.
    commands:
      - run: "cat *-secpol-binding.log"
        expect_exit: 0

  - id: secpol
    type: terminal
    cwd: "."
    window_title: "host: QNX security policy, compiled by SDP 8.0 secpolcompile"
    font_size: 24
    highlight: ["class can_gate", "ok secpol:compiles"]
    narration: >-
      Who may send and who may load is a QNX security policy. The SDP's own
      secpolcompile accepts it and rejects our earlier, invented grammar.
      Compilation alone does not show an access denial. The separate secure-image experiment checks the actual opens.
    commands:
      - run: "grep -E '^(class|allow sg_(chassis|infotain|admin)_t)' secpol/gate.pol"
        expect_exit: 0
      - run: "set -o pipefail; tests/host/secpol_compile.sh 2>&1 | tail -n 3"
        expect_exit: 0

  - id: eval
    type: terminal
    cwd: "."
    window_title: "host: ./eval.sh, run before this recording"
    highlight: ["EVAL STATUS: PASS", "fail=0"]
    narration: >-
      This run checks which layer rejects each attack. The summary separates passed checks from anything skipped, including builds that need the licensed SDP.
    commands:
      - run: "grep -E '^(RESULT|EVAL STATUS)' /tmp/sealed-sdv-demo/eval.log; grep '^RESULT' .eval-logs/sabotage_all-cases.log"
        expect_exit: 0

  - id: view
    type: terminal
    cwd: "."
    window_title: "host: sealed-gate-cli view, on the gateway's own telemetry"
    highlight: ["frames=400", "faults=0"]
    narration: >-
      The operator view reads the gateway's own telemetry, frame by frame.
    commands:
      - run: "sealed-gate-cli view --telemetry build/e2e/telemetry.jsonl --once | tail -n 6"
        expect_exit: 0

  - id: dashboard
    type: browser
    url: "http://localhost:8765/live.html"
    narration: >-
      The same telemetry, as one self-contained page.
    actions:
      - do: wait
        seconds: 1.0
      - do: highlight
        selector: "#gate-title"
        at_chunk: 0
        hold: 2.0
      - do: scroll
        selector: "#card-ports"
        hold: 1.5
```
