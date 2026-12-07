#!/usr/bin/env python3
"""mkbundle.py - build an unsigned development bundle (CGB1): header + eBPF code + golden vectors.

usage: mkbundle.py CODE.bin VECTORS.json NAME VERSION OUT.cgb [--insn-limit N]
"""
import argparse, hashlib, json, re, struct, sys

CTX = struct.Struct("<IBBBB8sIIQ")                       # struct cg_ctx, 32 bytes
HDR = struct.Struct("<4sHHIHHIIQ32s32s8s24s")             # signed part of struct cg_bundle_hdr, 128 bytes
SIG = struct.Struct("<BBH92s")                            # signature trailer, 96 bytes

def ctx(v):
    if "torque_cnm" in v:                                 # DemoEV.SteerTorqueReq: int16, little-endian, centi-Nm
        data = struct.pack("<h", v["torque_cnm"])
    else:
        data = bytes(v.get("data", []))
    return CTX.pack(int(str(v["can_id"]), 0), v["dlc"], 0, v["ingress"], 0, data.ljust(8, b"\0"), 0, 0, 0)

def verdict(s):                                           # "PASS" or "DROP:<rule>"
    kind, _, rule = s.partition(":")
    return {"DROP": 0, "PASS": 1}[kind] | (int(rule or 0) << 8)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("code"); ap.add_argument("vectors"); ap.add_argument("name")
    ap.add_argument("version", type=int); ap.add_argument("out")
    ap.add_argument("--insn-limit", type=int, default=1024)
    a = ap.parse_args()
    code = open(a.code, "rb").read()
    vecs = json.load(open(a.vectors))
    if not re.fullmatch(r"[a-z0-9_]{1,23}", a.name):
        sys.exit("name must match [a-z0-9_]{1,23}")
    if len(code) == 0 or len(code) % 8:
        sys.exit("code must be whole eBPF instructions; did llvm-objcopy pick the right section?")
    body = b"".join(ctx(v) + struct.pack("<Q", verdict(v["expect"])) for v in vecs)
    hdr = HDR.pack(b"CGB1", 1, 128, len(code), len(vecs), 40, a.insn_limit, 0, a.version,
                   hashlib.sha256(code).digest(), hashlib.sha256(body).digest(), bytes(8), a.name.encode())
    trailer = SIG.pack(0, 0, 0, bytes(92))                # sig_alg 0: unsigned development bundle
    open(a.out, "wb").write(hdr + trailer + code + body)
    print(f"{a.out}: {a.name} v{a.version}, {len(code)//8} insns, {len(vecs)} vectors, "
          f"code sha256 {hashlib.sha256(code).hexdigest()[:16]}")

if __name__ == "__main__":
    main()
