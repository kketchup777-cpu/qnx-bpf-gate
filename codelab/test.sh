#!/bin/sh
# codelab/test.sh - check the "Hot-Reloadable Safety Filters" codelab on a host (macOS or Linux).
#
# What it checks, in order. Any failure exits non-zero.
#   1. docs/CODELAB.md is exactly what the sources in this folder render to (render.py --check)
#   2. uBPF at the pinned commit takes the 2-line patch, and the 8 sources compile on the generic
#      POSIX path (the branch QNX qcc takes: neither Linux nor Apple)
#   3. the eBPF filters: rebuilt from source if a BPF-capable clang exists and compared with
#      filters/prebuilt/SHA256SUMS; otherwise the prebuilt bytecode is used
#   4. the codelab's own host walkthrough (host/try.c) prints the expected decisions
#   5. the gate-core scenario (test/test_gate.c): 14 expected outcomes, incl. a restart from the LKG
#   6. a torn last-good file brings the gate back EMPTY
#   7. meta-sabotage: removing each of three guards must turn its declared cases red
#
# Needs: cc, python3, git (network on first run, to fetch uBPF). Optional: clang with the BPF target.
# Nothing here runs on, or measures, QNX. Outputs are decisions and counts only.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
B="$HERE/.build"
UBPF_COMMIT=59f74ef200ccb346a9d6e0b67bfc361f8afea12e
mkdir -p "$B"

step() { printf '\n== %s ==\n' "$1"; }

step "1. rendered codelab matches sources"
python3 "$HERE/render.py" --check

step "2. uBPF $UBPF_COMMIT, patched, generic POSIX build"
if [ ! -d "$B/ubpf/.git" ]; then
  git clone -q https://github.com/iovisor/ubpf "$B/ubpf"
fi
git -C "$B/ubpf" checkout -q -f "$UBPF_COMMIT"
git -C "$B/ubpf" apply "$HERE/patches/0001-ubpf-generic-posix-seed.patch"
UNDEF=""
case "$(uname -s)" in
  Darwin) UNDEF="-U__APPLE__" ;;   # force the generic branch that QNX takes
  Linux)  UNDEF="-U__linux__" ;;
esac
mkdir -p "$B/ubpf-obj"
( cd "$B/ubpf-obj" && rm -f ./*.o && \
  cc -std=gnu11 -O2 $UNDEF -D_DEFAULT_SOURCE -I"$HERE/compat" -I"$B/ubpf/vm/inc" -I"$B/ubpf/vm" -c \
     "$B/ubpf/vm/ubpf_vm.c" "$B/ubpf/vm/ubpf_instruction_valid.c" "$B/ubpf/vm/ubpf_safe.c" \
     "$B/ubpf/vm/ubpf_loader.c" "$B/ubpf/vm/ubpf_jit.c" "$B/ubpf/vm/ubpf_jit_support.c" \
     "$B/ubpf/vm/ubpf_jit_x86_64.c" "$B/ubpf/vm/ubpf_jit_arm64.c" && \
  rm -f ../libubpf.a && ar rcs ../libubpf.a ./*.o )
git -C "$B/ubpf" checkout -q -f "$UBPF_COMMIT"   # leave the clone clean for the next run
echo "uBPF generic POSIX build: ok"

step "3. filters"
BPF_CC=${BPF_CLANG:-}
if [ -z "$BPF_CC" ]; then
  for c in clang "$(brew --prefix llvm 2>/dev/null)/bin/clang"; do
    if [ -x "$(command -v "$c" 2>/dev/null)" ] && "$c" -print-targets 2>/dev/null | grep -q ' bpf '; then BPF_CC=$c; break; fi
  done
fi
for f in shape_only steer_guard spin; do
  if [ -n "$BPF_CC" ]; then
    OBJCOPY="$(dirname "$(command -v "$BPF_CC")")/llvm-objcopy"
    [ -x "$OBJCOPY" ] || OBJCOPY=llvm-objcopy
    "$BPF_CC" -O2 -target bpf -ffreestanding -I"$HERE/include" -c "$HERE/filters/$f.c" -o "$B/$f.o"
    "$OBJCOPY" -O binary --only-section=.text "$B/$f.o" "$B/$f.bin"
  else
    cp "$HERE/filters/prebuilt/$f.bin" "$B/$f.bin"
  fi
done
if [ -n "$BPF_CC" ]; then
  ( cd "$B" && sed 's/  / /' "$HERE/filters/prebuilt/SHA256SUMS" | while read -r sum name; do
      got=$(python3 -c "import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],'rb').read()).hexdigest())" "$name")
      [ "$got" = "$sum" ] || { echo "rebuilt $name differs from prebuilt (clang version?)"; exit 1; }
    done )
  echo "filters rebuilt with $BPF_CC and identical to filters/prebuilt"
else
  echo "no BPF-capable clang found: using filters/prebuilt (set BPF_CLANG to rebuild)"
fi

M="python3 $HERE/host/mkbundle.py"
cd "$B"
$M shape_only.bin  "$HERE/filters/shape_only.json"          shape_only  1 shape_only.cgb
$M steer_guard.bin "$HERE/filters/steer_guard.json"         steer_guard 2 steer_guard.cgb
$M steer_guard.bin "$HERE/filters/steer_guard.json"         steer_guard 3 steer_guard_v3.cgb
$M steer_guard.bin "$HERE/test/steer_guard_lie.json"        steer_guard 4 steer_guard_lie.cgb
$M steer_guard.bin "$HERE/test/steer_guard_onesided.json"   steer_guard 4 steer_guard_onesided.cgb
$M spin.bin        "$HERE/test/spin.json"                   spin        4 spin.cgb

CFLAGS="-std=gnu11 -Wall -Wextra -O2 -I$HERE/include -I$HERE/gate -I$HERE/compat -I$B/ubpf/vm/inc"
LIBS=""
[ "$(uname -s)" = Darwin ] || LIBS="-lcrypto"
build() {  # build NAME SOURCE [gate_core source]; mutated cores build without warnings
  core=${3:-$HERE/gate/gate_core.c}
  extra=""
  [ "$core" = "$HERE/gate/gate_core.c" ] || extra="-w"
  cc $CFLAGS $extra "$2" "$core" "$HERE/host/sha256_host.c" "$B/libubpf.a" -o "$B/$1" $LIBS
}

step "4. codelab host walkthrough (host/try.c)"
build try "$HERE/host/try.c"
cp steer_guard.cgb tampered.cgb
printf '\001' | dd of=tampered.cgb bs=1 seek=232 conv=notrunc 2>/dev/null
cmp -s steer_guard.cgb tampered.cgb && { echo "tampering changed nothing"; exit 1; }
./try shape_only.cgb steer_guard.cgb tampered.cgb > try.out
cat try.out
cat > try.expected <<'EOF'
no filter:
    spoofed 0x120 from infotainment -> DROP (rule 0)
shape_only.cgb: stage CG_OK, commit CG_OK
    spoofed 0x120 from infotainment -> PASS (rule 0)
steer_guard.cgb: stage CG_OK, commit CG_OK
    spoofed 0x120 from infotainment -> DROP (rule 1)
tampered.cgb: stage CG_E_DIGEST
    spoofed 0x120 from infotainment -> DROP (rule 1)
EOF
diff try.expected try.out
echo "walkthrough output matches the codelab"

step "5. gate-core scenario"
build restart_probe "$HERE/test/restart_probe.c"
build test_gate "$HERE/test/test_gate.c"
./test_gate

step "6. torn last-good file"
build torn_lkg "$HERE/test/torn_lkg.c"
./torn_lkg

step "7. meta-sabotage: each guard can fail"
meta() {  # meta LABEL SED-EXPR MIN-FAILS
  sed "$2" "$HERE/gate/gate_core.c" > meta_core.c
  if cmp -s meta_core.c "$HERE/gate/gate_core.c"; then echo "  [FAIL] $1: mutation did not apply"; exit 1; fi
  build test_meta "$HERE/test/test_gate.c" "$B/meta_core.c"
  build restart_probe "$HERE/test/restart_probe.c" "$B/meta_core.c"
  n=$(./test_meta | grep -c '\[FAIL\]' || true)
  if [ "$n" -ge "$3" ]; then echo "  [ok] $1 removed -> $n case(s) red"; else echo "  [FAIL] $1 removed -> only $n red"; exit 1; fi
}
meta "digest check" 's/if (cg_sha256(code, h->code_len, d) != 0 || memcmp(d, h->code_sha256, 32) != 0) return reject(res, CG_E_DIGEST);//' 1
meta "one-sided rule" 's/if (!pass || !drop)  /if (0)  /' 1
meta "commit epoch check" 's/if (c->expect_commit_epoch != commit_epoch || c->expect_staged_version != staged.id.version)/if (0)/' 2
build restart_probe "$HERE/test/restart_probe.c"

printf '\nCODELAB HOST CHECK: PASS\n'
