#!/usr/bin/env python3
"""Independent reference implementation of C2SP SequenceHash v1.0.0.

https://c2sp.org/sequencehash

This script exists to produce known-answer test vectors for underlying
hash functions that have no official CCTV vectors (SHA-512/256,
SHA3-256, BLAKE2b-512).  It is written directly from the specification
pseudocode, in a different language and structure from the Rust
implementation, so agreement between the two is meaningful
cross-validation.

Before generating anything it reproduces the two official worked
examples from the specification (SequenceHash and SequenceMAC over
SHA-256); if either assertion fails, the script aborts.

Usage:
    python3 tests/reference/sequencehash_ref.py

Writes the following files next to the official CCTV vectors:
    tests/vectors/ref_hash_sha512_256.json
    tests/vectors/ref_mac_sha512_256.json
    tests/vectors/ref_hash_sha3_256.json
    tests/vectors/ref_mac_sha3_256.json
    tests/vectors/ref_hash_blake2b512.json
    tests/vectors/ref_mac_blake2b512.json
"""

import hashlib
import json
import os

# (block size b, output length L) per the specification's table.
# SHA-512/256 is not in the table; it inherits SHA-512's block size.
SIZES = {
    "sha256": (64, 32),
    "sha512": (128, 64),
    "sha512_256": (128, 32),
    "sha3_256": (136, 32),
    "blake2b": (128, 64),
}

F_SEQMAC = 1
F_SEQHSH = 2
MIN_KEY_LEN = 32


def sizes(name):
    b, out = SIZES[name]
    probe = hashlib.new(name)
    assert probe.block_size == b, (name, probe.block_size, b)
    assert probe.digest_size == out, (name, probe.digest_size, out)
    return b, out


def h(name, data):
    return hashlib.new(name, data).digest()


def msbf(x):
    """EncodeMSBF: 16-byte big-endian encoding of a 128-bit integer."""
    assert 0 <= x < 2**128
    return x.to_bytes(16, "big")


def lsbf(x):
    """EncodeLSBF: 16-byte little-endian encoding of a 128-bit integer."""
    assert 0 <= x < 2**128
    return x.to_bytes(16, "little")


def pad(data, b):
    """Pad: zero-pad to a positive multiple of b."""
    if len(data) == 0:
        return b"\x00" * b
    if len(data) % b == 0:
        return data
    return data + b"\x00" * (b - len(data) % b)


def derive(name, value, tweak):
    """Derive(I, H, t): pad (or hash-then-pad) and XOR the tweak in."""
    b, _ = sizes(name)
    if len(value) <= b:
        block = pad(value, b)
    else:
        block = pad(h(name, value), b)
    return bytes([block[0] ^ tweak]) + block[1:]


def sequence_function(name, func_id, key, customizer, items):
    """SequenceFunction(H, K, S, F; M_1, ..., M_n).

    Returns (final_output, inner_hash, inner_header, outer_header).
    """
    b, out_len = sizes(name)

    k_i = derive(name, key, 0x55)
    k_o = derive(name, key, 0xAA)
    s_prime = derive(name, customizer, 0x00)

    header_i = pad(b"SEQHSH_I" + msbf(func_id) + msbf(len(key)), b)
    header_o = pad(
        b"SEQHSH_O" + msbf(func_id) + msbf(len(customizer)) + msbf(len(key)), b
    )

    encoded = b"".join(item + lsbf(len(item)) for item in items)
    inner_hash = h(name, k_i + header_i + encoded)

    final = h(
        name,
        k_o + header_o + s_prime + msbf(len(items)) + msbf(out_len) + inner_hash,
    )
    return final, inner_hash, header_i, header_o


def vector(func_id, hash_name, key, customizer, inputs, must_fail=False):
    final, inner, hdr_i, hdr_o = sequence_function(
        hash_name, func_id, key, customizer, inputs
    )
    return {
        "hash_name": hash_name,
        "function_id": func_id,
        "key": key.hex(),
        "customizer": customizer.hex(),
        "inputs": [i.hex() for i in inputs],
        "must_fail": must_fail,
        "final_output": final.hex(),
        "inner_hash": inner.hex(),
        "inner_header": hdr_i.hex(),
        "outer_header": hdr_o.hex(),
    }


def validate_against_worked_examples():
    """Reproduce the two official worked examples from the specification."""

    # SequenceHash(SHA-256; '', 01, 0202, 030303) with empty customizer.
    items = [b"", b"\x01", b"\x02\x02", b"\x03\x03\x03"]
    final, inner, _, _ = sequence_function("sha256", F_SEQHSH, b"", b"", items)
    assert final.hex() == (
        "fe550c163f7ce3e8f636ca8770333c4ce33a1d8424b4f383036d424929111144"
    ), final.hex()
    assert inner.hex() == (
        "5af952c4c997d8339b92dd870ce384a75f07fdf3fa65af70f5755fab12b634c6"
    ), inner.hex()

    # SequenceMAC(SHA-256, K, S; 74aee8..., f1ed6e..., bd1216...)
    key = bytes.fromhex(
        "27ece6764c77eb17e28a4031878198f37ce95207205fba8671390c8d7449dc91"
    )
    customizer = b"\x00\x00\x00\x00"
    mac_inputs = [
        bytes.fromhex("74aee83f30db3fd88d6e31ad41710cb8d9a5dd01aad1d1"),
        bytes.fromhex(
            "f1ed6e58d442903e34571544a8af4f49e86790417916f538746911edbbd34fb9"
        ),
        bytes.fromhex("bd121635c5c732"),
    ]
    final, inner, _, _ = sequence_function(
        "sha256", F_SEQMAC, key, customizer, mac_inputs
    )
    assert final.hex() == (
        "484ad123ab6f1fea03ac9ae765a38bd34128367f408eada7ff8c21b3cd8515c3"
    ), final.hex()
    assert inner.hex() == (
        "f0ee9b4254b026b8200639073bd393aaf83c093f70fe2949aa0c05b33a9bf46d"
    ), inner.hex()


def build_hash_vectors(hash_name):
    """SequenceHash vectors covering empty inputs, customizers, boundaries."""
    # Inputs long enough to exceed every block size in SIZES (136 bytes),
    # to exercise the long-input path of `Derive` for the customizer.
    long_input = bytes(range(256))[:200]
    long_customizer = b"domain-separation-" + bytes(range(256))[:182]

    return [
        # Empty sequence, empty customizer.
        vector(F_SEQHSH, hash_name, b"", b"", []),
        # The specification's worked-example inputs.
        vector(
            F_SEQHSH,
            hash_name,
            b"",
            b"",
            [b"", b"\x01", b"\x02\x02", b"\x03\x03\x03"],
        ),
        # Same inputs under a non-empty customizer.
        vector(
            F_SEQHSH,
            hash_name,
            b"",
            b"protocol-v1",
            [b"", b"\x01", b"\x02\x02", b"\x03\x03\x03"],
        ),
        # A single empty item (distinct from the empty sequence).
        vector(F_SEQHSH, hash_name, b"", b"", [b""]),
        # Item boundaries: "hello"+"world" vs "helloworld" are different
        # sequences; both appear as separate vectors.
        vector(F_SEQHSH, hash_name, b"", b"", [b"hello", b"world"]),
        vector(F_SEQHSH, hash_name, b"", b"", [b"helloworld"]),
        # Input longer than every block size (exercises Encode only).
        vector(F_SEQHSH, hash_name, b"", b"", [long_input, b"tail"]),
        # Customizer longer than every block size (exercises the long
        # path of Derive for S).
        vector(F_SEQHSH, hash_name, b"", long_customizer, [b"payload"]),
    ]


def build_mac_vectors(hash_name):
    """SequenceMAC vectors: key handling, customizers, short-key failure."""
    key32 = bytes(range(32))
    long_key = bytes(range(200))  # longer than every block size
    mac_inputs = [
        bytes.fromhex("74aee83f30db3fd88d6e31ad41710cb8d9a5dd01aad1d1"),
        bytes.fromhex(
            "f1ed6e58d442903e34571544a8af4f49e86790417916f538746911edbbd34fb9"
        ),
        bytes.fromhex("bd121635c5c732"),
    ]
    return [
        # 32-byte key, empty customizer, worked-example inputs.
        vector(F_SEQMAC, hash_name, key32, b"", mac_inputs),
        # Same, with a non-empty customizer.
        vector(F_SEQMAC, hash_name, key32, b"protocol-v1", mac_inputs),
        # Empty sequence (still a valid MAC input).
        vector(F_SEQMAC, hash_name, key32, b"ctx", []),
        # A single empty item.
        vector(F_SEQMAC, hash_name, key32, b"ctx", [b""]),
        # Key longer than the block size (long path of Derive for K).
        vector(F_SEQMAC, hash_name, long_key, b"", mac_inputs),
        # Keys shorter than 32 bytes must be rejected.
        vector(F_SEQMAC, hash_name, b"\x11" * 31, b"", mac_inputs, must_fail=True),
        vector(F_SEQMAC, hash_name, b"", b"", mac_inputs, must_fail=True),
    ]


def main():
    validate_against_worked_examples()

    out_dir = os.path.join(os.path.dirname(__file__), "..", "vectors")
    targets = [
        ("ref_hash_sha512_256.json", "sha512_256", build_hash_vectors),
        ("ref_mac_sha512_256.json", "sha512_256", build_mac_vectors),
        ("ref_hash_sha3_256.json", "sha3_256", build_hash_vectors),
        ("ref_mac_sha3_256.json", "sha3_256", build_mac_vectors),
        ("ref_hash_blake2b512.json", "blake2b", build_hash_vectors),
        ("ref_mac_blake2b512.json", "blake2b", build_mac_vectors),
    ]

    for filename, hash_name, builder in targets:
        vectors = builder(hash_name)
        path = os.path.join(out_dir, filename)
        with open(path, "w") as f:
            json.dump(vectors, f, indent=2)
            f.write("\n")
        print(f"wrote {path} ({len(vectors)} vectors)")


if __name__ == "__main__":
    main()
