# Verify the signed gateway on disposable QNX guests

These scripts check the application on a provisioned guest. They are **not** part of the host-only evaluation or an installer for a production target. Start from a private copy/snapshot with no existing gate or LKG state. Invoke from trusted guest startup/console, not from a producer. Discard the VM after each run, including on error: T3 intentionally kills its own gate once and leaves HAM armed. Do not stop the replacement by killing it again. See the [observed runs and limitations](EVIDENCE.md).

## Prepare inputs (licensed SDP 8.0, aarch64le)

Build the four project tools with `make -f Makefile.qnx all` in an initialized SDP shell at the checkout root. Build the matrix client there too:

```sh
qcc -Vgcc_ntoaarch64le -std=c99 -D_QNX_SOURCE=1 -Wall -Wextra -Werror \
  -I c_gateway/include tests/target/t4-probe.c -lsecpol -o build-qnx/t4-probe
```

On the authoring host, use `sealed-gate-cli keygen` and `compile --spec dbc/policies/steer_guard.spec` as in the [main README](../../README.md). The checks expect that fixture (generation 1, CAN policy `0x9feab53c`); copy only the signed envelope and matching public key. Only project source, not SDP files, disks, logs or keys, belongs in a commit.

## T3: copied development guest (not the T4 IFS)

Use the stock development disk/IFS without a boot security policy. In the SDK environment, `secpolcompile -o t3.bin secpol/gate.pol`. Provision a root-owned guest directory with `t3-guest.sh`, `target-common.sh`, `can-gate`, `sgctl`, `sgsend`, `sg-ham-arm`, `t3.bin`, `dev.pub` and `steer_guard.sealed`. Stage licensed `ham`, `secpol`, `secpolpush` and `libham.so.2` there from the matching target sysroot. The guest must provide `/proc/boot/on`, `pidin`, `ln -sP`, `awk`, `grep`, `id` and `sh`. No other HAM should be running. Use a trusted directory on an executable, writable guest filesystem (not a shared host mount).

```sh
# Guest console: set STAGE to the absolute staged directory and RUN to a new path.
sh "$STAGE/t3-guest.sh" --disposable "$STAGE" "$RUN"
```

The script starts HAM, pushes the development fragment, registers the typed gate, sends SIGKILL to that exact PID, and waits for a different `sg_gate_t` process. It checks policy identity, restart latch, counters, and both post-clear frame decisions. The live policy push may prevent **new** logins; do not try to reconnect mid-test or push this fragment on a secure or shared system.

## T4: enforcing image, no HAM prerequisite

Place `can-gate`, `sgctl`, `t4-probe`, `t4-matrix.sh`, `target-common.sh` and the pinned key (named `t4-pub`) in an IFS directory, e.g. `/proc/boot`. Install the signed envelope at the gate's boot path `/etc/sealed-sdv/active.sealed`, readable by the gate. Keep the role transitions confined to trusted startup; do not grant them to the client types or to a login just to run the test. The gate runs as `sg_gate_t`; all client commands use `on -u 777:0 -T ROLE`. This reproduces equal DAC on the `0660`, `0:0` nodes. The output prefix must be new and writable by the trusted startup and the gate.

1. Build a fresh QEMU `aarch64le` learning image: `mkqnximage --type=qemu --arch=aarch64le --secpol=open --policy="$SEED"` (`SEED` is the absolute path to `secpol/gate.pol`). Include the above files via `local/snippets/ifs_files.custom` and `data_files.custom`. From trusted post-startup, invoke `sh /proc/boot/t4-matrix.sh open /proc/boot /dev/shmem/check`. This exercises **only** the positive operations. Collect `/dev/secpolgenerate/policy` as the learned delta, not a replacement for the seed. Learning mode is not confinement.
2. Review the **entire** boot-policy delta. For the exact archived inputs, `python3 tests/target/t4-merge.py "$SEED" "$LEARNED" "$OUTPUT"` reproduces the reviewed merge and refuses different input hashes or an existing output file. The only new gate-specific permission was a connection from `sg_gate_t` to `devb_t` to read the sealed file. A development-only link grant for `libsecpol.so.1` was removed. Other SDKs / boot workloads may produce different policies: review those independently, not by changing the expected digests.
3. In a separate image workspace build `mkqnximage --type=qemu --arch=aarch64le --secpol=secure --policy="$OUTPUT"`. In its post-startup hook run `sh /proc/boot/t4-matrix.sh secure /proc/boot /dev/shmem/check`. Boot **that** IFS and its disk; retain the build options and SHA-256 of the complete image and compiled policy for provenance. An immutable ID alone does not identify how an image was built. The test validates the installed policy, checks the real caller type/credentials, verifies each permitted operation and each forbidden open, and compares counters/identity before and after the negative cases. Record only functional test output. Stop the owned QEMU process on exit.

## T34: HAM restart and the T4 matrix on one enforcing image

[`t34-unified.guest`](t34-unified.guest) runs every step in one boot from trusted post-startup. It expects fixed IFS names: `/proc/boot/can-gate`, `sgctl`, `t4-probe`, `t4-pub`, `active.sealed` (the signed envelope, `0444`, `0:0`), `ham`, `libham.so.2`, `sg-ham-arm` and `secpollaunch-sg_ham_t.cfg`. Do **not** install `/etc/sealed-sdv/active.sealed`: the gate must start in its fail-safe so that the admin load sets generation 1 and stores the last-known-good copy.

1. Policy: the reviewed T4 merge (step 2 above) followed by [`t34-ham.pol`](t34-ham.pol). That file defines `sg_ham_t` and `sg_ham_arm_t` only; it adds no rule for any application type. Its second half is the reviewed subset of a separate `--secpol=open` learning run that exercised only the legitimate HAM path; learning mode is not confinement.
2. The `secpollaunch` configuration has exactly one section:

   ```ini
   [t34-gate]
   cmd = /proc/boot/can-gate -k /proc/boot/t4-pub -l /dev/shmem/t4-telemetry
   type = sg_gate_t
   creds = 0:0
   ```

3. Build with `mkqnximage --type=qemu --arch=aarch64le --secpol=secure --policy="$MERGED"`, add the files above through `local/snippets/ifs_files.custom`, and call `/proc/boot/ksh /proc/boot/t34-unified.guest` from `post_start.custom`, printing its output between your own begin/end markers so that the boot console is not part of the record.
4. Boot the image once. The script exits non-zero at the first unexpected result and prints `T34 UNIFIED PASS` only after: immutable policy, typed gate, admin load and LKG check, the full matrix, HAM registration, `kill -9`, a distinct `sg_gate_t` PID with `generation=1 … policy=0x9feab53c latched=1 panic_reason=7`, admin clear, one accept and one block, and the six forbidden opens again.

The signed gateway and the codelab's `cg-*` binaries are different services; never run both on the same `/dev/can-gate` paths.
