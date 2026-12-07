# Contract addendum A — `sgate probe` (frozen)

Appends to `docs/CONTRACTS.md` §10. `sabotage.py` needs to prove that a hostile
blob is rejected by the *exact* layer that is supposed to reject it, without
needing a signing key (which only the operator holds). A signature failure would
mask every downstream check, so probe takes an **unsealed** bytecode image
straight to stage 1 and stage 2.

```
sgate probe --blob <file> [--frame <json-line>] [--budget <n>]
```

* Loads `--blob` with `sg_program_load()`, then `sg_program_verify()` when load
  succeeded, then (only if both succeeded) `sg_vm_exec()` against `--frame`
  (default: the golden steer frame, id `0x120`, dlc 8, data
  `d007000000000000`).
* Prints exactly one line to stdout:

  ```
  PROBE load=<int> verify=<int> verdict=<int> rule=<int> insn=<int> fault=<int> detail=<token>
  ```

  where `load`/`verify` are the enum values from `sg_abi.h`, `verdict` is
  `-1` when execution did not run, `fault` is the `SG_VM_FAULT_*` code, and
  `detail` is a single lowercase token with no spaces (the status name, e.g.
  `ok` / `err_crc` / `err_backward`, or `short`).
* Exits `0` whenever it produced a PROBE line — a rejection is a successful
  probe. Exits `2` on usage error, `1` on I/O error.
* Never crashes, never hangs, never writes outside stdout. A 2-second wall
  clock is the harness's timeout, not the probe's concern; the VM has no
  backward jumps after verification, so a verified program always terminates.
* `--budget <n>` overrides `hdr.budget` in a *copy* of the blob in memory so
  budget-exhaustion can be probed without re-CRC-ing; when present the probe
  recomputes the sigblock CRC after patching so the load still succeeds.

This subcommand exists only for verification. It is not part of the operator
surface and is documented as such in `README.md`.
