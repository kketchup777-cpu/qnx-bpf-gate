id: hot-reloadable-safety-filters-ubpf
title: Hot-Reloadable Safety Filters on QNX 8.0 with uBPF and Resource Managers
summary: Build a resource manager that decides every CAN frame with a small eBPF program, then replace that program while the system runs. You stage it over devctl, the gate proves it against its own test vectors, and a commit swaps it in between two messages.
categories: Real-Time & Safety, Porting & Open Source
tags: advanced
platforms: QEMU
published: 2026-12-09
featured: false
status: published
authors: kketchup777-cpu
feedback_link: https://github.com/qnx/codelabs/issues


# Hot-Reloadable Safety Filters on QNX 8.0 with uBPF and Resource Managers

## Overview
Duration: 3:00

> **How this codelab was checked.** `codelab/test.sh` runs the host walkthrough. The QNX programs (`can-gate`, `cg-ctl`, `cg-send`, `cg-ham-arm`) were compiled from these sources with this tutorial's Makefile and `qcc` from QNX SDP 8.0, for `x86_64` and `aarch64le`, with no compiler warnings. The `aarch64le` build then ran on a QNX 8.0 QEMU `virt` image made with `mkqnximage --type=qemu --arch=aarch64le --secpol=no`. The outputs shown in "Run the gate and reload it live" and "Survive a crash with HAM" are what that run printed, with process IDs replaced by names such as `PID`. In that run the programs and bundles were placed in the image and copied to `/tmp` from there, so the SSH copy commands were not used. The security-policy step was **not** run with the `cg-*` tools.

A vehicle gateway decides which CAN frames get through. Its rules change more often than its code does: a new
steering limit, a new ID to block, or an attack seen last week. On most systems a rule change means a rebuild, a
redeploy and a restart.

In this codelab you build **`can-gate`**, a QNX resource manager that decides every frame with a small **eBPF**
program run by the **uBPF** interpreter (Apache-2.0). You replace that program while the gate runs:

```text
 cg-send (chassis)      ──write()──►  /dev/can-gate/in/chassis       ┐
 cg-send (infotainment) ──write()──►  /dev/can-gate/in/infotainment  ├─►  can-gate ──► uBPF filter ──► PASS / DROP
 cg-ctl stage / commit  ──devctl()─►  /dev/can-gate/ctl              ┘     (one dispatch thread)
```

The steps you'll go through:

1. Write a steering-torque filter in C and compile it to eBPF.
2. Test it on your host with the same interpreter the target will run.
3. Port uBPF to QNX 8.0: one header shim, one generated header and a two-line upstream fix.
4. Write the gate. Each frame arrives as a `write()`, and the path the client opened tells the gate where the frame
   came from.
5. Reload over `devctl()`. **STAGE** checks the bundle and runs its golden test vectors; **COMMIT** swaps the filter between two messages.
6. Set up a **HAM** restart test and check whether the new process restores its filter.
7. Define a **security policy** and test which client types may send, stage or commit.

> aside positive
>
> **Signed gateway evidence, not a `cg-ctl` result.** Here `cg-ctl` stages and commits unsigned `.cgb` bundles using upstream uBPF. The main project's `sgctl` loads signed `SGSEALv1` policies into its own interpreter. In T3, HAM restarted that signed gateway on a copied development guest; it restored the same CAN policy and stayed latched until admin clear. In T4, on a separate enforcing IFS, both producers wrote their own ingress, admin read the control node, and all six forbidden opens returned `EPERM`. A later unified secure-IFS run (T34) put both on one image. The [target evidence](../tests/target/EVIDENCE.md) describes those runs. None of them used this tutorial's `cg-*` tools. The tools and bundles are not interchangeable; run only one gateway at a time because both attach `/dev/can-gate`.

### What you'll learn

- How a resource manager learns a client's identity from the connection rather than from the data
- How to move a variable-size payload through `devctl()` with `__DIOTF` and `resmgr_msgget()`
- Why one dispatch thread makes a hot swap safe without locks
- How to make a plug-in fail closed: instruction limits, bounds checks, malformed results
- How to restart a service with `ham` and how to gate operations with `secpol_check_permission()`

### What you'll need

- QNX SDP 8.0 with a QNX Everywhere licence ([get one here](https://qnx.github.io/codelabs/get-non-commercial-qnx-license/)),
  `qcc` and `mkqnximage`, plus the **Security - Security Policy - Support** package for the last step
- A QNX 8.0 QEMU image from `mkqnximage` (`x86_64` with KVM on Linux, or `aarch64le` on an Arm host); you can log in
  over SSH
- On the host: `git`, `python3`, a C compiler, and **clang with the BPF target**. Ubuntu's `clang` and Homebrew's
  `llvm` include it; Apple's Xcode clang does not. On Debian/Ubuntu install `libssl-dev` for the OpenSSL headers and `libcrypto` used by the host walkthrough.
- About 85 minutes

> aside negative
>
> **About measurements.** Everything this codelab prints is a decision or a count produced by code you wrote: frames
> passed, frames dropped, bundles rejected. It doesn't time anything. If you extend it, keep it that way when you
> publish: the QNX Everywhere licence (section 4.6(i)) doesn't allow publishing performance or functional evaluations
> of QNX software.

## Set up the lab
Duration: 8:00

Create a working folder and get uBPF at a fixed commit, so your build matches this codelab:

```bash
mkdir -p ~/can-gate-lab && cd ~/can-gate-lab
mkdir -p include gate tools host filters compat patches build
git clone https://github.com/iovisor/ubpf
git -C ubpf checkout 59f74ef200ccb346a9d6e0b67bfc361f8afea12e
```

You don't need uBPF's submodules or its CMake build. You'll compile eight of its source files directly.

Check that your clang can produce eBPF:

```bash
clang -print-targets | grep -i bpf
```

```text
    bpf        - BPF (host endian)
    bpfeb      - BPF (big endian)
    bpfel      - BPF (little endian)
```

If nothing is printed on macOS, use `$(brew --prefix llvm)/bin/clang` and `llvm-objcopy` from the same folder, or
run the filter build inside an Ubuntu container (`apt install clang llvm`).

Finally, make sure the SDP environment works in the shell you'll use for target builds:

```bash
source ~/qnx800/qnxsdp-env.sh
qcc -V 2>&1 | head -3
```

## Design the contract
Duration: 5:00

Three small structures are the whole interface. Put them in `include/cangate.h`; the gate, the tools **and the
filters** include the same file.

- **`struct cg_frame`** (16 bytes) is what a client writes: CAN ID, length, flags, a sequence number and 8 data
  bytes.
- **`struct cg_ctx`** (32 bytes) is the only memory a filter can read. The gate builds it for each frame. Its
  `ingress` field comes from **the path the client opened**, never from the frame, so a sender can't claim to be the
  chassis by writing a chassis-looking frame.
- **The verdict** is the filter's 64-bit return value: bits 0–7 are `CG_DROP` (0) or `CG_PASS` (1), bits 8–15 are a
  rule number. Any other value is treated as DROP.

A filter reaches the gate inside a **bundle**: a 224-byte header (name, version, SHA-256 of the code and of the
tests, instruction limit), the eBPF code, and **golden vectors**. Each vector is a `cg_ctx` together with the
verdict the author promises for it. The gate runs every vector before the filter sees a real frame.

```c
{{file:include/cangate.h}}
```

> aside positive
>
> **Why no padding, pointers or floats?** The same bytes cross three compilers (`qcc`, host `cc`, `clang -target bpf`)
> and a Python script. Fixed-size little-endian integers lay out the same everywhere, and the `_Static_assert`
> lines make a mistake a compile error instead of a corrupted frame.

## Write a filter and test it on your host
Duration: 10:00

The filter is plain C with one function. `steer_guard` lets only the chassis port command steering torque, and only
within ±3.00 Nm:

```c
{{file:filters/steer_guard.c}}
```

There's also an older, more lenient filter, the one you'll replace. It only checks that a steering frame is long
enough:

```c
{{file:filters/shape_only.c}}
```

Compile both to raw eBPF. `-target bpf` produces an ELF object, and `llvm-objcopy` extracts the instructions:

```bash
for f in shape_only steer_guard; do
  clang -O2 -target bpf -ffreestanding -Iinclude -c filters/$f.c -o build/$f.o
  llvm-objcopy -O binary --only-section=.text build/$f.o build/$f.bin
done
ls -l build/*.bin
```

`steer_guard.bin` is 168 bytes (21 instructions). The bundle carries raw instructions, so the filter must not need
relocations: no global variables, no maps, no helper calls.

The sizes and digests in this codelab are those of the reference bytecode listed in the project's
[`codelab/filters/prebuilt/SHA256SUMS`](../codelab/filters/prebuilt/SHA256SUMS). Another clang release can emit
different instructions. Homebrew's LLVM 21, for example, emits 19 instructions for `steer_guard` and 7 for
`shape_only`. Your digests then differ from the ones shown here, but the host walkthrough prints the same decisions.

### Golden vectors

Each filter ships with its own tests. Put these in `filters/steer_guard.json`; note that the envelope is tested from
both sides of both edges:

```json
{{file:filters/steer_guard.json}}
```

And `filters/shape_only.json`:

```json
{{file:filters/shape_only.json}}
```

The gate refuses a vector set that only expects PASS or only expects DROP. A filter that returns the same answer
every time could never fail its own tests.

### Build the bundles

`host/mkbundle.py` packs code and vectors into a development bundle (unsigned):

```python
{{file:host/mkbundle.py}}
```

```bash
python3 host/mkbundle.py build/shape_only.bin  filters/shape_only.json  shape_only  1 build/shape_only.cgb
python3 host/mkbundle.py build/steer_guard.bin filters/steer_guard.json steer_guard 2 build/steer_guard.cgb
```

```text
build/shape_only.cgb: shape_only v1, 8 insns, 2 vectors, code sha256 d358635170f29620
build/steer_guard.cgb: steer_guard v2, 21 insns, 7 vectors, code sha256 e269ac5b8b6a62d2
```

### The gate's core

The decision logic and the stage/commit protocol live in `gate/gate_core.c`. It uses no QNX headers, so you can run
it on your host first. Read the numbered comments in `cg_core_stage()` from top to bottom: the checks run in that
order, cheapest first, and **no filter code runs until both digests match**. (Number 3, a trusted-key check, arrives
with signatures in "Going further".)

```c
{{file:gate/gate_core.h}}
```

```c
{{file:gate/gate_core.c}}
```

### Run it on the host

You need a host SHA-256 and a small driver. `host/sha256_host.c`:

```c
{{file:host/sha256_host.c}}
```

`host/try.c` stages and commits each bundle in turn and shows what happens to a spoofed frame from the
infotainment port (+9.00 Nm on ID `0x120`):

```c
{{file:host/try.c}}
```

uBPF needs two small headers, which you'll reuse on QNX. `compat/endian.h`:

```c
{{file:compat/endian.h}}
```

and `compat/ubpf_config.h` (uBPF's CMake normally generates it; leaving out `UBPF_HAS_ELF_H` turns off ELF loading,
which the gate doesn't use):

```c
{{file:compat/ubpf_config.h}}
```

Build and run. The second command links OpenSSL on Linux; macOS uses CommonCrypto.

```bash
mkdir -p build/host
host_libs=
if [ "$(uname -s)" = Linux ]; then host_libs=-lcrypto; fi
cc -std=gnu11 -O2 -Icompat -Iubpf/vm/inc -Iubpf/vm -c \
   ubpf/vm/ubpf_vm.c ubpf/vm/ubpf_instruction_valid.c ubpf/vm/ubpf_safe.c ubpf/vm/ubpf_loader.c \
   ubpf/vm/ubpf_jit.c ubpf/vm/ubpf_jit_support.c ubpf/vm/ubpf_jit_x86_64.c ubpf/vm/ubpf_jit_arm64.c
mv *.o build/host/
cc -std=gnu11 -Wall -O2 -Iinclude -Igate -Icompat -Iubpf/vm/inc \
   host/try.c gate/gate_core.c host/sha256_host.c build/host/*.o -o build/try $host_libs
cp build/steer_guard.cgb build/tampered.cgb
printf '\001' | dd of=build/tampered.cgb bs=1 seek=232 conv=notrunc 2>/dev/null   # overwrite one code byte
cmp -s build/steer_guard.cgb build/tampered.cgb || echo "tampered copy differs"
./build/try build/shape_only.cgb build/steer_guard.cgb build/tampered.cgb
```

The `cmp` line must print `tampered copy differs`. Byte 232 is the first byte of the second instruction, an opcode
that is never `0x01`. If you change the filter, check that your tampering actually changed something.

```text
no filter:
    spoofed 0x120 from infotainment -> DROP (rule 0)
build/shape_only.cgb: stage CG_OK, commit CG_OK
    spoofed 0x120 from infotainment -> PASS (rule 0)
build/steer_guard.cgb: stage CG_OK, commit CG_OK
    spoofed 0x120 from infotainment -> DROP (rule 1)
build/tampered.cgb: stage CG_E_DIGEST
    spoofed 0x120 from infotainment -> DROP (rule 1)
```

Read it line by line. With no filter the gate fails closed. The lenient v1 lets the spoof through. v2 drops it with
rule 1. The tampered bundle is refused before any of its code runs, and v2 stays active.

> aside positive
>
> **Try to break it.** Change one expectation in `steer_guard.json` from `"DROP:1"` to `"PASS"`, rebuild the bundle
> with version 3 and stage it: you get `CG_E_VECTOR_MISMATCH`. Then build `filters/spin.c` (below) into a version 3
> bundle with the same vectors: you get `CG_E_VECTOR_FAULT`. The interpreter stops at the bundle's instruction limit,
> and the gate treats that as a failure, not a verdict. The `volatile` counter matters: C11 lets a compiler delete a
> side-effect-free loop like `while (c->dlc != 0xff);`, and then there would be no loop left to stop.

```c
{{file:filters/spin.c}}
```

## Build uBPF for QNX 8.0
Duration: 8:00

Two things stand between uBPF and `qcc`:

1. **`<endian.h>`.** uBPF uses `htole16()` and friends. `compat/endian.h` from the previous step provides them for
   little-endian targets (`aarch64le` and `x86_64`). It refuses to compile anywhere else.
2. **A seeding call in the generic POSIX branch.** At commit `59f74ef`, `ubpf_jit_support.c` calls
   `ensure_seed_initialized()` on platforms that are neither Linux, Apple nor Windows. With GCC or clang that
   function doesn't exist: those compilers get a constructor named `init_seed()` instead. `qcc` is GCC-based, so the
   build stops with an implicit-declaration error. The fix guards the call:

```diff
{{file:patches/0001-ubpf-generic-posix-seed.patch}}
```

Save it as `patches/0001-ubpf-generic-posix-seed.patch` and apply it:

```bash
git -C ubpf apply ../patches/0001-ubpf-generic-posix-seed.patch
git -C ubpf diff --stat
```

```text
 vm/ubpf_jit_support.c | 2 ++
 1 file changed, 2 insertions(+)
```

> aside positive
>
> This is a real upstream bug for every GCC/clang platform that is neither Linux nor Apple. Consider sending the two
> lines to `iovisor/ubpf`. That's a better home for the fix than your local tree.

uBPF's CMake files only recognise Windows, Darwin and Linux, so you compile the sources directly. The JIT files are
compiled because the library refers to them, but the gate never calls the JIT. Nothing asks for executable memory,
and every filter runs in the interpreter, where instruction limits and bounds checks apply.

Create the `Makefile` (recipe lines start with a tab):

```make
# Makefile - cross-compile for QNX 8.0 from a shell where qnxsdp-env.sh is sourced.
# make ARCH=x86_64   or   make ARCH=aarch64le
ARCH ?= x86_64
CC = qcc -Vgcc_nto$(ARCH)
CFLAGS = -std=gnu11 -O2 -Wall -Iinclude -Igate -Icompat -Iubpf/vm/inc -Iubpf/vm
OUT = build/$(ARCH)
UBPF_SRC = ubpf_vm.c ubpf_instruction_valid.c ubpf_safe.c ubpf_loader.c \
           ubpf_jit.c ubpf_jit_support.c ubpf_jit_x86_64.c ubpf_jit_arm64.c
UBPF_OBJ = $(addprefix $(OUT)/ubpf/,$(UBPF_SRC:.c=.o))

all: $(OUT)/can-gate $(OUT)/cg-ctl $(OUT)/cg-send

ham: $(OUT)/cg-ham-arm

$(OUT)/ubpf/%.o: ubpf/vm/%.c
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) -c $< -o $@

$(OUT)/can-gate: gate/can-gate.c gate/gate_core.c gate/sha256_qcrypto.c $(UBPF_OBJ)
	$(CC) $(CFLAGS) $^ -o $@ -lsecpol -lqcrypto

$(OUT)/cg-ctl: tools/cg-ctl.c
	$(CC) $(CFLAGS) $< -o $@

$(OUT)/cg-send: tools/cg-send.c
	$(CC) $(CFLAGS) $< -o $@

$(OUT)/cg-ham-arm: tools/cg-ham-arm.c
	$(CC) $(CFLAGS) $< -o $@ -lham

clean:
	rm -rf build/x86_64 build/aarch64le
```

You'll build it once the gate's sources are in place.

## Write the resource manager
Duration: 12:00

`gate/can-gate.c` is a resource manager with three paths. Each path has its own attribute structure, and the
structure carries the ingress port. When `io_write()` runs, `ocb->attr` says which path the client opened, and so
which port the frames came from.

```c
{{file:gate/can-gate.c}}
```

What to notice:

- **`io_open()`** only accepts the expected direction: ingress paths are write-only, `ctl` is read-only. It then
  asks the security policy whether this client may use this path. You'll write the policy in the last step. Without
  one, `secpol_check_permission()` falls back to environment variables and then to "the client is root" (see
  [Checking custom permissions when no policy is used](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/check_custom_permissions.html)),
  so run the tools as root until then.
- **`io_write()`** accepts whole frames only, up to 64 per message. It fetches them with `resmgr_msgget()` and
  reports every byte as consumed. A dropped frame is a decision the gate made, not a write error.
- **`io_devctl()`** puts the gate's answer in `msg->o.ret_val`, so the client gets it as `dev_info`. `errno` is left
  for transport problems and refusals (`EPERM`, `EINVAL`, `E2BIG`). A rejected bundle is a successful call with a
  non-zero reason, so scripts never parse text.
- **STAGE** is defined with `__DIOTF` (to *and from* the device). With `__DIOT` the stage result could never come
  back to the client.
- **One thread.** `dispatch_block()` + `dispatch_handler()` with no thread pool means `io_write()` and
  `io_devctl()` never run at the same time. The commit in `gate_core.c` is a single assignment between two
  messages, so no frame can see half a filter. If you add a thread pool, you must add a lock around `active`.

The SHA-256 comes from the QNX cryptography library, `gate/sha256_qcrypto.c`:

```c
{{file:gate/sha256_qcrypto.c}}
```

## Write the two tools
Duration: 6:00

`tools/cg-send.c` writes steering-torque frames to a path:

```c
{{file:tools/cg-send.c}}
```

`tools/cg-ctl.c` reads the gate's state and stages and commits bundles. Note how `commit` reads the current commit
epoch and the staged version first, and sends both back. If another administrator staged or committed in between,
the gate answers `CG_E_STALE_EPOCH` instead of committing something you didn't check.

```c
{{file:tools/cg-ctl.c}}
```

Build the gate and the two tools for your target:

```bash
make ARCH=x86_64          # or ARCH=aarch64le
ls build/x86_64
```

You should see `can-gate`, `cg-ctl` and `cg-send`. (`cg-ham-arm` gets its own target in the HAM step.)

## Run the gate and reload it live
Duration: 10:00

From the host project directory, copy the programs and bundles to `/tmp` on a disposable tutorial guest. This example assumes a verified SSH host key, an authorized key for the guest login, and loopback forwarding on port 2222. Keep `tutorial_guest` in the same host Bash session for the HAM step:

```bash
tutorial_guest() {
  perl -e 'alarm 20; exec @ARGV' -- ssh -o ConnectTimeout=5 -o ServerAliveInterval=5 -o ServerAliveCountMax=2 \
    -o StrictHostKeyChecking=yes -o BatchMode=yes -p 2222 root@127.0.0.1 "$@"
}
set -o pipefail
COPYFILE_DISABLE=1 tar -cf - -C "$PWD/build/x86_64" can-gate cg-ctl cg-send \
    -C "$PWD/build" shape_only.cgb steer_guard.cgb tampered.cgb | tutorial_guest 'cd /tmp && tar -xf -'
```

At the target console, as root, start the gate. The text blocks in this step are the output of the verification run
on QEMU `aarch64le`. `PID` stands for the gate's process ID, which is different on every run.

```bash
cd /tmp && export PATH=/tmp:$PATH
can-gate &
waitfor /dev/can-gate/ctl
ls /dev/can-gate/in
cg-ctl info
```

```text
chassis
infotainment
gate pid PID  commit epoch 0  state EMPTY (drops all)
```

Send a spoof before any filter is loaded. The gate fails closed:

```bash
cg-send /dev/can-gate/in/infotainment 900 10
cg-ctl counters
```

```text
sent 10 frame(s), torque 900 cNm, to /dev/can-gate/in/infotainment
chassis       rx 0  pass 0  drop 0
infotainment  rx 10  pass 0  drop 10
stage ok 0  rejected 0  commits 0  refused (secpol) 0
```

Load the lenient v1 filter and send the spoof again:

```bash
cg-ctl stage shape_only.cgb && cg-ctl commit
cg-send /dev/can-gate/in/infotainment 900 10
cg-ctl counters
```

```text
staged shape_only.cgb
committed: commit epoch 1, gate pid PID unchanged
sent 10 frame(s), torque 900 cNm, to /dev/can-gate/in/infotainment
chassis       rx 0  pass 0  drop 0
infotainment  rx 20  pass 10  drop 10
stage ok 1  rejected 0  commits 1  refused (secpol) 0
```

Those 10 spoofed frames got through. Now replace the filter **without stopping anything**:

```bash
cg-ctl stage steer_guard.cgb && cg-ctl commit
cg-send /dev/can-gate/in/infotainment 900 10
cg-send /dev/can-gate/in/chassis 250 10
cg-ctl counters
cg-ctl info
```

```text
staged steer_guard.cgb
committed: commit epoch 2, gate pid PID unchanged
sent 10 frame(s), torque 900 cNm, to /dev/can-gate/in/infotainment
sent 10 frame(s), torque 250 cNm, to /dev/can-gate/in/chassis
chassis       rx 10  pass 10  drop 0
infotainment  rx 30  pass 10  drop 20
stage ok 2  rejected 0  commits 2  refused (secpol) 0
gate pid PID  commit epoch 2  state ACTIVE
active: steer_guard v2  sha256 e269ac5b  21 insns (limit 1024)
```

Check that the PID stays the same while the decision changes. Now try to load the tampered bundle and the older v1 again.
Each refusal also makes `cg-ctl` exit with status 3:

```bash
cg-ctl stage tampered.cgb
cg-ctl stage shape_only.cgb
cg-ctl info
```

```text
REJECTED CG_E_DIGEST
REJECTED CG_E_ROLLBACK
gate pid PID  commit epoch 2  state ACTIVE
active: steer_guard v2  sha256 e269ac5b  21 insns (limit 1024)
```

The tutorial checks the incoming version against the currently active filter. This does not protect against replacing the stored bundle between process starts and is not a feature of the main signed-policy format.

## Survive a crash with HAM
Duration: 8:00

Every commit also writes the bundle to `/dev/shmem/can-gate.lkg`. The file is written in place. A gate killed halfway
through leaves a torn file, and the next start rejects it, as explained next. Objects in `/dev/shmem` outlive a
process but not a reboot. That covers the case HAM handles:
the gate dies, HAM starts it again, and `cg_core_init()` puts the saved bundle through **the same checks as a new
one** before using it. A file in shared memory is not trusted just because the gate wrote it.

`tools/cg-ham-arm.c` tells HAM to restart the gate when it dies, using the pattern from the
[HAM simple-restart example](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.ham/topic/examples_SIMPLE.html):

```c
{{file:tools/cg-ham-arm.c}}
```

Make sure HAM runs on your image. The file lists built into `mkqnximage` don't include it, so add the program and
its library to the image. In your image folder, put these lines in `local/snippets/ifs_files.custom`, then rebuild
the image with the `mkqnximage` command you used before (add `--build`):

```text
[uid=0 gid=0 perms=0555] usr/sbin/ham
[uid=0 gid=0 perms=0555] usr/lib/libham.so.2
```

On the target, start HAM if `pidin -f an | grep -w ham` prints nothing. `-t none` and `-d` keep HAM's own log free of
timestamps and routine messages:

```bash
ham -t none -d >/dev/null 2>&1 &
waitfor /proc/ham
```

Save the program as `tools/cg-ham-arm.c`, build it and copy it over:

```bash
make ARCH=x86_64 ham
COPYFILE_DISABLE=1 tar -cf - -C build/x86_64 cg-ham-arm | tutorial_guest 'cd /tmp && tar -xf -'
```

On the target, hand HAM the running gate's PID and the exact command to restart it with:

```bash
cg-ham-arm $(cg-ctl info | awk '/gate pid/ {print $3}') /tmp/can-gate
slay -s KILL can-gate
# When the control node is available again:
cg-ctl info
cg-send /dev/can-gate/in/infotainment 900 10
cg-ctl counters
```

```text
HAM will restart can-gate (pid PID) with: /tmp/can-gate
gate pid NEW_PID  commit epoch 1  state ACTIVE
active: steer_guard v2  sha256 e269ac5b  21 insns (limit 1024)
sent 10 frame(s), torque 900 cNm, to /dev/can-gate/in/infotainment
chassis       rx 0  pass 0  drop 0
infotainment  rx 10  pass 0  drop 10
stage ok 1  rejected 0  commits 1  refused (secpol) 0
```

Nobody started the replacement gate by hand: HAM did, under a new PID. The new process put the saved bundle through
stage and commit before it opened its paths, so it reports commit epoch 1 and `stage ok 1  commits 1`, with the
same filter digest as before. Its frame counters start from zero, and the spoofed frames are dropped.

> aside negative
>
> Now corrupt the saved file (the same code byte as before) and kill the gate again. HAM re-arms after each restart,
> so it starts another gate:
>
> ```bash
> printf '\001' | dd of=/dev/shmem/can-gate.lkg bs=1 seek=232 conv=notrunc 2>/dev/null
> slay -s KILL can-gate
> cg-ctl info
> cg-send /dev/can-gate/in/infotainment 900 10
> cg-ctl counters
> ```
>
> ```text
> gate pid NEWER_PID  commit epoch 0  state EMPTY (drops all)
> sent 10 frame(s), torque 900 cNm, to /dev/can-gate/in/infotainment
> chassis       rx 0  pass 0  drop 0
> infotainment  rx 10  pass 0  drop 10
> stage ok 0  rejected 1  commits 0  refused (secpol) 0
> ```
>
> The new gate rejected the saved bundle at start-up and stays EMPTY, so every frame is dropped. The host test covers
> the torn-file case. A production gate would fall back to a default bundle stored in the read-only image.

## Decide who may send and reload
Duration: 12:00

So far any root process can stage a filter, and any process that can open the infotainment path could also open the
chassis path. The following exercise is meant to restrict those operations. `can-gate.c` checks the relevant permission in its handlers; this tutorial policy still needs an enforcing target test.

The policy gives the gate its own **permission class** and one type per role. Save it as `~/can-gate-lab/can-gate.pol`:

```text
# can-gate.pol - append to your image's policy
type can_gate_t;
type cg_admin_t;
type cg_chassis_t;
type cg_infotain_t;

class can_gate { send_chassis send_infotain observe stage commit };

allow_attach can_gate_t /dev/can-gate/ctl;
allow_attach can_gate_t /dev/can-gate/in/chassis;
allow_attach can_gate_t /dev/can-gate/in/infotainment;

allow { cg_admin_t cg_chassis_t cg_infotain_t } can_gate_t:channel connect;

allow cg_chassis_t  can_gate_t:can_gate { send_chassis };
allow cg_infotain_t can_gate_t:can_gate { send_infotain };
allow cg_admin_t    can_gate_t:can_gate { observe stage commit };
```

The object type in each `allow` rule is the gate's own type. That is the "check by operation" pattern from
[Customizing permissions using a security policy](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/restrict_permissions_by_object.html),
and it's why `can-gate.c` passes `secpol_type_id()` as `otype`.

A whole system needs more rules than these: SSH, networking, HAM and your login shell all need their own. Don't write
those by hand. Let `mkqnximage` build an image in policy-generation mode, run this codelab's commands once, and read
the policy the system wrote down (see
[Secpol and policy options](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/mkqnximage_secpol.html)):

```bash
mkdir -p ~/can-gate-lab/image && cd ~/can-gate-lab/image
cp ../can-gate.pol .            # the policy above
mkdir -p local/snippets
cat > local/snippets/system_files.custom <<'EOF'
[uid=0 gid=0 perms=0555] bin/can-gate=../build/x86_64/can-gate
[uid=0 gid=0 perms=0555] bin/cg-ctl=../build/x86_64/cg-ctl
[uid=0 gid=0 perms=0555] bin/cg-send=../build/x86_64/cg-send
EOF
cat > local/snippets/post_start.custom <<'EOF'
START_P(can_gate_t) can-gate &
waitfor /dev/can-gate/ctl
EOF
mkqnximage --help | grep -A3 -- --secpol        # check the mode names your version accepts
mkqnximage --type=qemu --arch=x86_64 --secpol=open --policy=can-gate.pol --build
```

Boot it and copy the bundles to `/tmp` again (a new image starts empty). In this learning image, run **only what each
role is supposed to do**. The learning run writes down everything that happens, so an attack you try now would be
recorded as allowed:

```bash
on -T cg_admin_t    cg-ctl stage /tmp/steer_guard.cgb
on -T cg_admin_t    cg-ctl commit
on -T cg_chassis_t  cg-send /dev/can-gate/in/chassis 250
on -T cg_infotain_t cg-send /dev/can-gate/in/infotainment 10
on -T cg_admin_t    cg-ctl counters
```

The infotainment line is there on purpose. Sending on its own path is legitimate. It also makes the learning run
record that your login may start processes as `cg_infotain_t`, which the refusal tests below depend on.

Copy `/dev/secpolgenerate/policy` back to the host and review it. Keep what these commands needed, and delete any
rule you can't explain. Rebuild with `--secpol=secure --policy=<reviewed file>`, boot the secure image and copy the bundles to `/tmp`
once more.

Now run the same roles again, plus two things the infotainment process must not be able to do:

```bash
on -T cg_admin_t    cg-ctl stage /tmp/steer_guard.cgb
on -T cg_admin_t    cg-ctl commit
on -T cg_chassis_t  cg-send /dev/can-gate/in/chassis 250
on -T cg_infotain_t cg-send /dev/can-gate/in/chassis 250
on -T cg_infotain_t cg-ctl stage /tmp/steer_guard.cgb
on -T cg_admin_t    cg-ctl counters
```

**Not run with the `cg-*` tools.** This codelab's verification did not build or boot a policy image for
`can-gate`, so this step has no recorded output. For a policy enforced on a target with the main project's signed
gateway instead, see its [target evidence](../tests/target/EVIDENCE.md). When you run the step: first verify that
the admin operations and the chassis sender succeed. The infotainment client should be refused at `open()` on the chassis path and on `ctl` (it lacks `observe`). Confirm that the refused operations did not change the frame or commit counters. Failure to start *any* typed process is a setup error, not evidence that the gate denied a request.

> aside negative
>
> `on -T` needs the `settypeid` ability for the target type. In a secure image, the type your root SSH login runs
> as must be granted it for these three types. Find that type with `pidin -f a_n` and add a rule like
> `allow <login type> self:ability { settypeid:cg_admin_t,cg_chassis_t,cg_infotain_t };`. When HAM restarts the gate,
> it must also start it as `can_gate_t`, or a restarted gate would run without its type. Give HAM the full command,
> `cg-ham-arm <pid> "on -T can_gate_t /system/bin/can-gate"`. For the learning run to record the `settypeid` rule
> HAM needs, add `cg-ham-arm` to `system_files.custom`, arm HAM during the learning run and kill the gate once.

## Clean up and going further
Duration: 3:00

If you armed HAM, reboot the image to end the restart experiment. Otherwise stop the gate
and remove the files you copied:

```bash
slay can-gate
rm -f /dev/shmem/can-gate.lkg /tmp/*.cgb
```

What you built:

- a resource manager whose decisions come from a filter you can replace while it runs
- a stage/commit protocol that checks integrity, versions and the author's own tests before a filter goes live,
  and refuses a commit that races another administrator
- a filter host that fails closed: no filter, a VM fault or a malformed verdict all mean DROP
- a crash path that brings back the last good filter only after checking it again
- per-operation permissions that come from the connection, not from the data

Where to take it next:

- **Signatures.** The bundle header already reserves room for one. Sign the first 128 bytes on the host and verify
  them in `cg_core_stage()` with the `qcrypto` signature functions, after the digests and before anything runs.
- **A latched state.** Instead of EMPTY after a failed restart, fall back to a small native rule (chassis only,
  tighter limit) and wait for an administrator to unlatch.
- **Priorities.** Run the control chain above priority 63, where an unprivileged process can't follow it, and let
  QNX's message-driven priority inheritance carry each client's priority into the gate.
- **Upstream.** Send the uBPF fix to `iovisor/ubpf`, and package uBPF in
  [qnx-ports/build-files](https://github.com/qnx-ports/build-files).

The full project, Sealed-SDV, is at <https://github.com/kketchup777-cpu/qnx-bpf-gate>. It adds Ed25519-signed policies with SBOM attestations, a
static verifier that refuses loops before a policy ever runs, a latched safe state, and a tool that generates
steering and throttle attack traffic to test a policy against.
