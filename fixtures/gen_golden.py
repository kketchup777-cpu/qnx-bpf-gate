#!/usr/bin/env python3
"""Generate fixtures/golden_crypto.json — the frozen cross-implementation truth table.

SPDX-License-Identifier: Apache-2.0

This file is orchestrator-owned and deliberately independent of both
implementations:

  * SHA-256 / SHA-512 / CRC-32 vectors come from FIPS 180-4 and IEEE 802.3 and
    are computed here with CPython's hashlib/zlib, then pinned in the JSON.
  * Ed25519 vectors are the published RFC 8032 §7.1 test vector 1/2/3 families,
    recomputed here so we can assert the published bytes still match before
    writing them out. Any mismatch aborts generation instead of silently
    pinning a wrong value.
  * signing_digest / policy_hash32 vectors are recomputed from the normative
    preimage described in docs/CONTRACTS.md §3, i.e. from the spec, not from
    the C or Rust code.

Run only to regenerate the frozen table:

    python3 fixtures/gen_golden.py > fixtures/golden_crypto.json

`eval.sh` never regenerates it; both test suites only read it.
"""
import hashlib
import json
import struct
import sys
import zlib

# ---------------------------------------------------------------- checksums ---


def sha256_hex(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sha512_hex(b: bytes) -> str:
    return hashlib.sha512(b).hexdigest()


def crc32_hex(b: bytes) -> str:
    return format(zlib.crc32(b) & 0xFFFFFFFF, "08x")


SHA256_CASES = [
    ("empty", b""),
    ("abc", b"abc"),
    ("quick", b"The quick brown fox jumps over the lazy dog"),
    ("55-byte", b"a" * 55),
    ("56-byte", b"a" * 56),
    ("63-byte", b"a" * 63),
    ("64-byte", b"a" * 64),
    ("65-byte", b"a" * 65),
    ("million-a", b"a" * 1000000),
]

SHA512_CASES = [
    ("empty", b""),
    ("abc", b"abc"),
    ("111-byte", b"a" * 111),
    ("112-byte", b"a" * 112),
    ("113-byte", b"a" * 113),
    ("128-byte", b"a" * 128),
]

CRC32_CASES = [
    ("empty", b""),
    ("check-string", b"123456789"),
    ("abc", b"abc"),
    ("frame", bytes.fromhex("2001000801 0001020304050607".replace(" ", ""))),
]

# ----------------------------------------------------------------- ed25519 ---
# RFC 8032 §7.1.  Each entry: (name, secret_seed, public, message, signature).
# The vectors are re-derived with CPython's `cryptography` when available and
# compared against these published/expected values; failure aborts.

RFC8032 = [
    (
        "test1-empty",
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555"
        "fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
    (
        "test2-one-byte",
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    ),
    (
        "test3-two-bytes",
        "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        "af82",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
        "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    ),
]

# Small-order compressed Edwards points: every verifier must reject these as a
# public key (they admit signatures forged without the secret).
SMALL_ORDER_POINTS = [
    "0100000000000000000000000000000000000000000000000000000000000000",  # identity
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",  # (0,-1)
    "0000000000000000000000000000000000000000000000000000000000000000",  # (0,0)
    "0000000000000000000000000000000000000000000000000000000000000080",  # (0,0) alt
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",  # (0,-1) alt
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",  # non-canonical
]

ED25519_L = 2**252 + 27742317777372353535851937790883648493


def flip_bit(hexstr: str, bit: int) -> str:
    b = bytearray(bytes.fromhex(hexstr))
    b[bit // 8] ^= 1 << (bit % 8)
    return b.hex()


def force_s_ge_l(sig_hex: str) -> str:
    """Replace S with L itself (a canonical encoding of the zero scalar mod L)."""
    head = bytes.fromhex(sig_hex)[:32]
    return (head + struct.pack("<32s", ED25519_L.to_bytes(32, "little")) - b"") if False else (
        head + ED25519_L.to_bytes(32, "little")
    ).hex()


def noncanonical_r(sig_hex: str) -> str:
    """Make R a genuinely non-canonical encoding.

    Setting the sign bit only produces a *different valid point* when the bit
    was clear; when it was already set it is a no-op and the "tampered" vector
    would be byte-identical to its parent. Ed25519's R field carries the x-sign
    in bit 255, so `r[31] |= 0x80` is the only bit that may be flipped without
    changing y. If it is already set, mutate y instead by writing the
    non-canonical value y = p, which no decompressor may accept: p = 2^255-19
    encodes as 0x7fff...ffed in little endian.
    """
    raw = bytes.fromhex(sig_hex)
    r = bytearray(raw[:32])
    if r[31] & 0x80:
        # y = p itself: non-canonical, must be rejected outright.
        r = bytearray((2**255 - 19).to_bytes(32, "little"))
    else:
        r[31] |= 0x80
    return (bytes(r) + raw[32:]).hex()


def ed25519_cases():
    cases = []
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
        )
    except Exception:  # pragma: no cover
        print("gen_golden: `cryptography` unavailable, "
              "writing RFC 8032 published bytes unverified", file=sys.stderr)
        Ed25519PrivateKey = None

    for name, seed_hex, pub_hex, msg_hex, sig_hex in RFC8032:
        if Ed25519PrivateKey is not None:
            seed = bytes.fromhex(seed_hex)
            msg = bytes.fromhex(msg_hex)
            sk = Ed25519PrivateKey.from_private_bytes(seed)
            got_pub = sk.public_key().public_bytes_raw().hex()
            got_sig = sk.sign(msg).hex()
            if got_pub != pub_hex:
                raise SystemExit(
                    f"gen_golden: RFC8032 {name} public key mismatch: "
                    f"published={pub_hex} derived={got_pub}"
                )
            if got_sig != sig_hex:
                raise SystemExit(
                    f"gen_golden: RFC8032 {name} signature mismatch: "
                    f"published={sig_hex} derived={got_sig}"
                )

        cases.append({"name": name, "pub": pub_hex, "msg_hex": msg_hex,
                      "sig": sig_hex, "valid": True})
        # Tampered variants: a correct verifier must reject every one.
        for i, bit in enumerate((0, 7, 15, 255, 256, 263, 511)):
            cases.append({"name": f"{name}/sigflip{bit}", "pub": pub_hex,
                          "msg_hex": msg_hex, "sig": flip_bit(sig_hex, bit),
                          "valid": False})
        if msg_hex:
            cases.append({"name": f"{name}/msgflip0", "pub": pub_hex,
                          "msg_hex": flip_bit(msg_hex, 0), "sig": sig_hex,
                          "valid": False})
        cases.append({"name": f"{name}/s-ge-l", "pub": pub_hex,
                      "msg_hex": msg_hex, "sig": force_s_ge_l(sig_hex),
                      "valid": False})
        noncanon = noncanonical_r(sig_hex)
        if noncanon != sig_hex:
            cases.append({"name": f"{name}/noncanonical-r", "pub": pub_hex,
                          "msg_hex": msg_hex, "sig": noncanon,
                          "valid": False})
        cases.append({"name": f"{name}/zero-sig", "pub": pub_hex,
                      "msg_hex": msg_hex, "sig": "00" * 64, "valid": False})
        cases.append({"name": f"{name}/wrong-key", "pub": SMALL_ORDER_POINTS[0],
                      "msg_hex": msg_hex, "sig": sig_hex, "valid": False})

    for i, p in enumerate(SMALL_ORDER_POINTS):
        cases.append({"name": f"small-order-{i}", "pub": p, "msg_hex": "",
                      "sig": "00" * 64, "valid": False})
    return cases


# ------------------------------------------------------------ seal preimage ---
DOMAIN = b"sealed-sdv/policy/v1"


def signing_digest(signer_pub: bytes, policy_hash: bytes, payload_len: int,
                   blobs) -> str:
    pre = (DOMAIN + b"\x00" + signer_pub + policy_hash
           + struct.pack("<I", payload_len) + b"".join(blobs))
    return sha256_hex(pre)


def signing_cases():
    cases = []
    samples = [
        ("zero", bytes(32), bytes(32), 0,
         [bytes(32), bytes(32), bytes(32)]),
        ("counting", bytes(range(32)), bytes(range(32, 64)), 1234,
         [bytes([1]) * 32, bytes([2]) * 32, bytes([3]) * 32]),
        ("realistic", bytes.fromhex(
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"),
         bytes.fromhex(sha256_hex(b"insn-block")), 6 * 8,
         [bytes.fromhex(sha256_hex(b"sbom")),
          bytes.fromhex(sha256_hex(b"dbc")),
          bytes.fromhex(sha256_hex(b"toolchain"))]),
    ]
    for name, pub, ph, plen, blobs in samples:
        cases.append({
            "name": name,
            "signer_pub": pub.hex(),
            "policy_hash": ph.hex(),
            "payload_len": plen,
            "blobs": [b.hex() for b in blobs],
            "digest": signing_digest(pub, ph, plen, blobs),
        })
    return cases


def policy_hash_cases():
    cases = []
    for name, insn in [
        ("block-only", bytes(8)),
        ("steer-guard",
         bytes.fromhex("71010000080200007104000002010000")),
        ("counting", bytes(range(64))),
    ]:
        d = hashlib.sha256(insn).digest()
        cases.append({"name": name, "insn_hex": insn.hex(),
                      "hash32": format(int.from_bytes(d[:4], "little"), "08x"),
                      "sha256": d.hex()})
    return cases


# Messages above this size are described as a repeat descriptor instead of
# inlining megabytes of hex into the truth table.
INLINE_LIMIT = 4096


def describe_message(m: bytes) -> dict:
    if len(m) <= INLINE_LIMIT:
        return {"msg_hex": m.hex()}
    if m and len(set(m)) == 1:
        return {"msg_repeat": format(m[0], "02x"), "msg_len": len(m)}
    raise SystemExit("gen_golden: large non-uniform message needs a descriptor")


def assert_mutations_distinct(cases) -> None:
    """A tampered vector that is byte-identical to a valid one is a broken test.

    Both implementations would be required to accept and reject the same bytes,
    which is impossible, so fail generation instead of pinning the ambiguity.
    """
    valid_sigs = {(c["pub"], c["msg_hex"], c["sig"])
                  for c in cases if c["valid"]}
    for c in cases:
        if c["valid"]:
            continue
        key = (c["pub"], c["msg_hex"], c["sig"])
        if key in valid_sigs:
            raise SystemExit(
                f"gen_golden: {c['name']} is byte-identical to a valid vector; "
                "the mutation is a no-op and the truth table would be "
                "self-contradictory")


def main() -> int:
    doc = {
        "schema": 1,
        "generated_by": "fixtures/gen_golden.py",
        "note": ("Frozen cross-implementation truth table. Consumed read-only by "
                 "c_gateway/tests/* and rust_cli/tests/*. Regenerating it "
                 "invalidates both suites, so only do it deliberately."),
        "sha256": [dict({"name": n, "digest": sha256_hex(m)}, **describe_message(m))
                   for n, m in SHA256_CASES],
        "sha512": [dict({"name": n, "digest": sha512_hex(m)}, **describe_message(m))
                   for n, m in SHA512_CASES],
        "crc32": [dict({"name": n, "crc": crc32_hex(m)}, **describe_message(m))
                  for n, m in CRC32_CASES],
        "ed25519": ed25519_cases(),  # checked by assert_mutations_distinct()
        "signing_digest": signing_cases(),
        "policy_hash32": policy_hash_cases(),
    }
    assert_mutations_distinct(doc["ed25519"])
    json.dump(doc, sys.stdout, indent=1, sort_keys=False)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
