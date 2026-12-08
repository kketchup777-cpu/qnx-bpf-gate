# What can appear in a public result?

The [QNX Developer Relations clarification (forum #45882)](https://qnx.devpost.com/forum_topics/45882-can-hackathon-entries-publish-latency-measurements-made-on-qnx-8-0) distinguishes evaluating the entrant's own application from evaluating QNX-provided software. (quoted)

> For now, we'll stick with the guidelines in the license agreement; so we'll ask that no submissions have performance or functional evaluations/comparisons included. With that being said, you're more than welcome to evaluate the performance *of your own software* and include information about that. The license excludes performance evaluations of QNX-provided software such as the RTOS and middleware. (quoted)

Our published evidence uses functional outcomes of **our gateway and our tests**. See [COMPLIANCE.md](COMPLIANCE.md) for which paths actually ran.

| Publish | Leave out |
|---|---|
| Frames the gate accepted, blocked or dropped; which ingress and rule produced a decision | Elapsed times, rates, resource use and comparisons between operating systems |
| Policy digest, generation, configured instruction budget and number of our VM's instructions executed | Kernel traces, raw system logs, console timestamps and boot output |
| Our tests' outcomes and which layer rejected a modified input | QNX binaries, SDK files, licences, keys and generated system images |
| The configured scheduling class and priority | Predictions about scheduler behaviour under load |

## Check a report before sharing it

1. Label the source: host simulator, synthetic fixture, or recorded target run. Do not present a predicted result as a target capture. A policy compiling is not a client being denied; a manually restarted gateway is not a HAM restart.
2. In a dashboard, use telemetry line order on the horizontal axis. In a recording, show selected application output rather than the boot console. The platform name and architecture can be given separately.
3. Run the text checks below. The audit also accepts explicit file paths for generated HTML or text that is not in git. It reads fenced code in Markdown; it cannot inspect images, narration or captions embedded in a video. Review those separately.

```sh
python3 verify_claims.py --repo .
tests/host/audit_4_6_i.sh
tests/host/audit_4_6_i.test.sh
```

The last command checks the scanner against synthetic inputs, including disallowed terms and legitimate configured inputs. The audit prints its line exemptions; review them in context. A passing scan is not a legal ruling or proof of target behaviour.
