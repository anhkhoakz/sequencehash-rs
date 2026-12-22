# sequencehash

Rust implementation of **SequenceHash** and **SequenceMAC** — unambiguous, length-extension-resistant hashing and message authentication of _sequences_ of byte strings, as defined by the [C2SP SequenceHash specification](https://c2sp.org/sequencehash).

## Status and compatibility

- Implements C2SP SequenceHash **v1.0.0** (`F_SEQHSH = 2`, `F_SEQMAC = 1`).
- Edition 2024; built and tested with Rust 1.100+.
- Tested against all official SHA-256 and SHA-512 [CCTV test vectors](https://github.com/C2SP/CCTV/tree/main/sequencehash) (1,536 vectors, including intermediate values).
- The API is not yet stabilized; no releases or CI status are claimed.

## Overview

Cryptographic hashes process one contiguous byte string. Concatenating several values before hashing produces an _ambiguous_ encoding: `[a, bc]` and `[ab, c]` hash the same input. SequenceHash hashes a sequence of independent items with a length-prefixed encoding inside an HMAC-style double hash, so:

- item boundaries are always part of the digest;
- outputs are not vulnerable to length-extension attacks, regardless of the underlying hash;
- a public _customization string_ binds the digest to a context (protocol, version, round).

SequenceHash is unkeyed. SequenceMAC is its keyed sibling for message authentication, with keys of at least 32 bytes.

Both functions are generic over the underlying hash function — this crate is a _construction_ on top of RustCrypto's `digest` trait, not a hash function itself.

## Features

- Generic underlying digest (`digest` 0.11): tested with `sha2::Sha256`, `sha2::Sha512`, `sha2::Sha512_256`.
- Multiple independent input items with significant boundaries.
- Customization strings for domain separation.
- Keyed SequenceMAC with enforced 32-byte minimum key length.
- `reset()` support for reusing hashers.
- Fallible operations return `Result` — no panics in the public API.
- Zeroization of derived key material (see [Security considerations](#security-considerations)).

## Installation

```toml
[dependencies]
sequencehash = { git = "https://github.com/anhkhoakz/sequencehash-rs" }
sha2 = "0.11"
```

## Quick start

```rust
use sequencehash::SequenceHash;
use sha2::Sha256;

let mut hasher: SequenceHash<Sha256> = SequenceHash::new();
hasher.add(b"hello").unwrap();
hasher.add(b"world").unwrap();

let digest = hasher.result();
assert_eq!(digest.len(), 32);
```

## Choosing an underlying hash

Select the hash function with the type parameter. The digest length always equals the output length of the chosen hash:

| Underlying hash    | Output size | Block size |
| ------------------ | ----------- | ---------- |
| `sha2::Sha256`     | 32 bytes    | 64 bytes   |
| `sha2::Sha512`     | 64 bytes    | 128 bytes  |
| `sha2::Sha512_256` | 32 bytes    | 128 bytes  |

Requirements for `H`: it must be a _secure_ hash from the `digest` 0.11 ecosystem implementing `BlockSizeUser + Clone + Digest`. The security of the construction is that of `H` — do not use broken or legacy hashes (MD5, SHA-1, ...). This crate does not reject them; selection is the caller's responsibility. See the crate documentation for the full algorithm-selection policy.

## SequenceHash usage

```rust
use sequencehash::SequenceHash;
use sha2::Sha512_256;

let mut hasher: SequenceHash<Sha512_256> = SequenceHash::new();
hasher.add(b"first field").unwrap();
hasher.add(b"second field").unwrap();

// result() does not modify the hasher and can be called repeatedly.
let digest = hasher.result();

// Reuse the hasher for a new sequence.
hasher.reset();
hasher.add(b"first field").unwrap();
hasher.add(b"second field").unwrap();
assert_eq!(hasher.result(), digest);
```

**Each `add` call is one independent item.** This is _not_ streaming concatenation — this sequence:

```rust
hasher.add(b"hello")?;
hasher.add(b"world")?;
```

is **not** equivalent to `hasher.add(b"helloworld")?` — the item boundary changes the digest.

## SequenceMAC usage

```rust
use sequencehash::{SequenceMAC, SequenceError, MIN_MAC_KEY_LEN};
use sha2::Sha256;

// Real keys must be generated with a CSPRNG and kept secret.
let key = [0x42u8; MIN_MAC_KEY_LEN];

let mut mac: SequenceMAC<Sha256> = SequenceMAC::new(&key).unwrap();
mac.add(b"header").unwrap();
mac.add(b"body").unwrap();

let tag = mac.result();

// Verification needs a constant-time comparison in production
// (e.g. subtle::ConstantTimeEq); plain == shown for brevity.
assert_eq!(tag, mac.result());
```

Keys shorter than 32 bytes are rejected with `SequenceError::KeyTooShort`:

```rust
let err = SequenceMAC::<Sha256>::new(&[0u8; 31]).unwrap_err();
assert!(matches!(err, SequenceError::KeyTooShort { minimum: 32, actual: 31 }));
```

## Customization

Customization strings are public domain-separation values, available on both functions:

```rust
use sequencehash::SequenceHash;
use sha2::Sha256;

let mut hasher: SequenceHash<Sha256> = SequenceHash::new();
hasher.add(b"payload").unwrap();

let v1 = hasher.result_with_customizer(b"protocol-v1");
let v2 = hasher.result_with_customizer(b"protocol-v2");
assert_ne!(v1, v2);
```

`result()` is `result_with_customizer(b"")`.

## Error handling

The public API never panics on invalid input:

- `SequenceMAC::new` → `Err(SequenceError::KeyTooShort { minimum, actual })` for keys under 32 bytes.
- `add` → `Err(SequenceError::TooManyItems)` after `2^128 - 1` items; the hasher state is left unchanged.

`SequenceError` implements `Display` and `std::error::Error`.

## Security considerations

- **Algorithm selection.** Security is that of the underlying hash. Prefer SHA-256/SHA-512-class hashes with ≥ 32-byte outputs; long output alone does not guarantee security if the hash is broken. For SequenceMAC the effective security is bounded by the output length `L`, regardless of key length.
- **Keys.** Generate SequenceMAC keys with a CSPRNG; never hardcode them; keep them confidential and manage their lifecycle. When `L > 32`, the specification recommends keys of length `L`.
- **Customization strings** are public, not secrets; they do not replace keys.
- **Constant time.** Not guaranteed: underlying digest implementations are not audited here, and this crate performs no tag comparison — use a constant-time compare when verifying tags.
- **Zeroization.** Derived key blocks and a temporary inner-hash copy are wiped with `zeroize::Zeroizing`. Hasher states are wiped on drop only if the underlying digest supports it; with the default dependency configuration (`sha2` with its `zeroize` feature) SHA-2 states wipe on drop. The generic `Digest` trait gives no such guarantee for other hashes, and complete memory erasure is not claimed.
- **Not a swiss army knife.** SequenceMAC is not a password hash, signature scheme, encryption, or key exchange.

Full details are in the crate-level documentation (`cargo doc --open`).

## Specification compliance

- Specification: <https://c2sp.org/sequencehash> (v1.0.0).
- Function indicators, header blocks, `EncodeMSBF`/`EncodeLSBF`/`Pad`/`Derive`, key tweaks (`0x55`/`0xaa`), item counting, and output-length commitment follow the specification exactly.
- Optional features not implemented (documented deviations): aggregated input-length tracking (spec MAY), runtime warnings (spec SHOULDs), and rejection of short hashes (spec MAY). Short hashes are not rejected but are discouraged.
- No official CCTV vectors exist for SHA-512/256; that variant is covered by functional tests only.

## Testing

```bash
cargo test --all-targets   # unit + integration tests, official vectors
cargo test --doc           # documentation tests
```

The official test vectors live in `tests/vectors/` and are checked end-to-end _and_ at the intermediate level (inner hash, inner/outer headers) for every applicable vector.

## License

Licensed under the Apache License 2.0 — see [`LICENSE`](LICENSE).
