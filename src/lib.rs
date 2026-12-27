// SPDX-FileCopyrightText: 2026 Trail of Bits
// SPDX-FileCopyrightText: 2026 anhkhoakz
// SPDX-License-Identifier: Apache-2.0

/*!
# SequenceHash and SequenceMAC

This crate implements **SequenceHash** and **SequenceMAC**, the
constructions defined in the [C2SP SequenceHash specification
v1.0.0](https://c2sp.org/sequencehash).

## Overview

Cryptographic hash functions process a single contiguous byte string.
Hashing several values by simply concatenating them produces an
ambiguous encoding: different sequences can produce the same byte
string. SequenceHash solves this by hashing a *sequence* of independent
byte strings with an unambiguous length-prefixed encoding and a
double-hash (HMAC-like) construction, which also makes the output
immune to length-extension attacks.

- [`SequenceHash`] is the unkeyed function (`F_SEQHSH`).
- [`SequenceMAC`] is the keyed function (`F_SEQMAC`), used for message
  authentication with keys of at least [`MIN_MAC_KEY_LEN`] (32) bytes.

Both are generic over the *underlying* hash function `H` (for example
`sha2::Sha256`). SequenceHash is a construction *on top of* `H`; it is
not itself SHA-256, and its output length equals the output length of
`H`.

## Features

- Generic underlying digest: any `digest` 0.11 / RustCrypto hasher that
  implements `BlockSizeUser + Clone + Digest`. Every maintained
  RustCrypto hash crate is covered by compatibility tests
  (`tests/digest_compat.rs`): SHA-2, SHA-3, BLAKE2, Ascon, BASH,
  BelT, FSB, Groestl, JH, Kupyna, RIPEMD, SHABAL, Skein, SM3, and
  Whirlpool.
- Multiple independent input items with cryptographically significant
  boundaries.
- Optional customization strings for domain separation, on both
  functions.
- Keyed operation ([`SequenceMAC`]) with enforced 32-byte minimum key
  length and constant-time tag verification ([`SequenceMAC::verify`]).
- [`SequenceHash::reset`] for reusing a hasher.
- Fallible operations return [`SequenceError`] instead of panicking.
- Zeroization of derived key material (see *Security considerations*).

## Quick start

Hash a sequence of byte strings with SHA-256:

```
use sequencehash::SequenceHash;
use sha2::Sha256;

let mut hasher: SequenceHash<Sha256> = SequenceHash::new();
hasher.add(b"hello").unwrap();
hasher.add(b"world").unwrap();

let digest = hasher.result();
assert_eq!(digest.len(), 32); // SHA-256 output size
```

Select a different underlying hash by changing the type parameter:

```
use sequencehash::SequenceHash;
use sha2::{Sha512, Sha512_256};

let mut sha512: SequenceHash<Sha512> = SequenceHash::new();
sha512.add(b"hello").unwrap();
assert_eq!(sha512.result().len(), 64);

let mut sha512_256: SequenceHash<Sha512_256> = SequenceHash::new();
sha512_256.add(b"hello").unwrap();
assert_eq!(sha512_256.result().len(), 32);
```

Authenticate a sequence with SequenceMAC:

```
use sequencehash::SequenceMAC;
use sha2::Sha256;

// Demonstration key only. Real keys must come from a CSPRNG.
let key = [0x42u8; 32];

let mut mac: SequenceMAC<Sha256> = SequenceMAC::new(&key).unwrap();
mac.add(b"header").unwrap();
mac.add(b"payload").unwrap();

let tag = mac.result();
assert_eq!(tag.len(), 32);

// Constant-time verification.
mac.verify(&tag).unwrap();
```

Reuse a hasher with [`SequenceHash::reset`]:

```
use sequencehash::SequenceHash;
use sha2::Sha512_256;

let mut hasher: SequenceHash<Sha512_256> = SequenceHash::new();
hasher.add(b"item").unwrap();
let first = hasher.result();

hasher.reset();
assert_ne!(hasher.result(), first);

hasher.add(b"item").unwrap();
assert_eq!(hasher.result(), first);
```

## Item semantics: `add` is not streaming concatenation

Each call to `add` appends **one independent item** to the sequence.
Item boundaries are incorporated into the digest. This is deliberately
different from the Rust `Digest::update` trait, where successive calls
concatenate their inputs:

```
use sequencehash::SequenceHash;
use sha2::Sha256;

let mut two_items: SequenceHash<Sha256> = SequenceHash::new();
two_items.add(b"hello").unwrap();
two_items.add(b"world").unwrap();

let mut one_item: SequenceHash<Sha256> = SequenceHash::new();
one_item.add(b"helloworld").unwrap();

assert_ne!(two_items.result(), one_item.result());
```

The empty sequence (no `add` calls) and a sequence containing a single
empty item are also distinct inputs.

## Choosing an underlying hash

The security of SequenceHash and SequenceMAC is that of the underlying
hash function `H`. The construction adds no security to a broken hash.

- Use hash functions that are currently considered secure, with an
  output length of at least 32 bytes. Examples: SHA-256, SHA-512,
  SHA-512/256, SHA3-256, SHA3-512, BLAKE2b.
- Do **not** use broken or truncated legacy hashes (MD4, MD5, SHA-0,
  SHA-1, RIPEMD-128, and similar). This crate does not reject them:
  the specification allows, but does not require, implementations to
  do so, and generic types cannot be reliably identified by security
  level. Selection is the caller's responsibility.
- A long output length does not by itself guarantee security; a
  cryptanalytically broken 256-bit hash remains broken inside this
  construction.
- For SequenceMAC, the effective security level is bounded by the
  output length `L` of `H`, regardless of key length. The
  specification recommends warning when `L < 32`; this crate
  documents that restriction instead of emitting runtime warnings.

## Security considerations

### SequenceMAC keys

- Keys must be at least [`MIN_MAC_KEY_LEN`] (32) bytes;
  [`SequenceMAC::new`] rejects shorter keys with
  [`SequenceError::KeyTooShort`].
- Generate keys with a cryptographically secure random number
  generator. Never hardcode or derive keys from predictable values
  such as timestamps or defaults.
- Keep keys confidential and manage their lifecycle (generation,
  storage, rotation, destruction) like any other secret key.
- When the underlying output length `L` exceeds 32 bytes, the
  specification recommends keys of length exactly `L`. Longer keys are
  accepted and hashed down by the `Derive` step.

### Customization strings

Customization strings are public domain-separation values (for example
a protocol name or version). They are **not** secrets and do not
replace keys: changing the customization string changes the digest for
the same inputs, but anyone can compute a digest under any
customization string.

### Constant-time behavior

This crate does not claim constant-time operation overall. It
performs no secret-dependent branching itself (key lengths and item
counts are committed to public headers by the specification), and the
underlying digest implementations have not been audited here.

Tag *verification* is constant-time: [`SequenceMAC::verify`] and
[`SequenceMAC::verify_with_customizer`] compare tags with
`subtle::ConstantTimeEq`. If you compare tags yourself, use a
constant-time comparison as well — never ordinary `==`.

### Zeroization

- Derived key blocks (`K_I`, `K_O`) and the derived customizer block
  are held in [`zeroize::Zeroizing`] buffers and wiped when they go out
  of scope; the temporary digest of an over-long key is wiped as well.
- The copy of the inner hash made during finalization is wiped after
  it is absorbed by the outer hash.
- Hasher states (`SequenceHash` / `SequenceMAC` internals) are wiped
  on drop only when the underlying digest implementation explicitly
  supports zeroization and its corresponding feature is enabled.
  For example, when using RustCrypto's `sha2`, enable its `zeroize`
  feature in your application's `Cargo.toml`:

  ```toml
  [dependencies]
  sha2 = { version = "0.11", features = ["zeroize"] }
  ```

  The generic `digest::Digest` trait does not guarantee zeroization.
  Other hash implementations may retain key-derived state until the
  memory is reused. This crate does not claim complete erasure of all
  secret material from memory.

### Usage limitations

SequenceMAC is a message-authentication construction only. It is not a
password hash (use Argon2 or scrypt), not a digital signature, not
encryption, and not a key-exchange protocol. Do not use it as a
replacement for those.

## Specification and references

- Specification: <https://c2sp.org/sequencehash> (version v1.0.0,
  "SequenceHash and SequenceMAC" by Opal Wright and Scott
  Arciszewski).
- Official test vectors: <https://github.com/C2SP/CCTV/tree/main/sequencehash>.
  This crate is tested against all SHA-256 and SHA-512 vectors from
  the `hash/` and `mac/` directories, including intermediate values.
  For hash functions without official vectors (SHA-512/256,
  SHA3-256, BLAKE2b-512), expected values come from an independent
  Python implementation of the specification
  (`tests/reference/sequencehash_ref.py`).

The implementation follows the specification as written. Known
deviations and unsupported optional features:

- Aggregated input-length tracking (a specification MAY) is not
  implemented: this crate does not enforce the total-input limits of
  the underlying hash function. Those limits (for example `2^61 - 1`
  bytes for SHA-256) are far beyond practically hashable data.
- No runtime warnings (specification SHOULDs) are emitted for short
  hashes or for keys whose length differs from `L`; the requirements
  are documented here instead.
- Short hashes (`L < 32`) are not rejected (the specification makes
  rejection optional); see *Choosing an underlying hash*.
- No official CCTV test vectors exist for SHA-512/256, SHA3-256, or
  BLAKE2b-512. Those variants are covered by vectors generated from
  `tests/reference/sequencehash_ref.py`, an independent Python
  implementation of the specification that is itself validated
  against the two official worked examples.

## License

Licensed under the Apache License, Version 2.0 (see `LICENSE` in the
repository).
*/

mod common;
mod sequencefunc;

use std::fmt;

use digest::{Digest, block_api::BlockSizeUser};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub use common::MIN_MAC_KEY_LEN;

/// Errors returned by [`SequenceHash`] and [`SequenceMAC`] operations.
///
/// # Examples
///
/// ```
/// use sequencehash::{SequenceError, SequenceMAC, MIN_MAC_KEY_LEN};
/// use sha2::Sha256;
///
/// let short_key = [0u8; MIN_MAC_KEY_LEN - 1];
/// let err = SequenceMAC::<Sha256>::new(&short_key).unwrap_err();
///
/// assert_eq!(
///     err,
///     SequenceError::KeyTooShort {
///         minimum: MIN_MAC_KEY_LEN,
///         actual: MIN_MAC_KEY_LEN - 1,
///     }
/// );
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SequenceError {
    /// The key passed to [`SequenceMAC::new`] is shorter than
    /// [`MIN_MAC_KEY_LEN`] bytes.
    KeyTooShort {
        /// The minimum key length required by the specification (32).
        minimum: usize,
        /// The actual length of the supplied key.
        actual: usize,
    },
    /// The sequence already holds the maximum number of items.
    ///
    /// The specification permits at most `2^128 - 1` items per sequence.
    TooManyItems,
    /// The tag passed to [`SequenceMAC::verify`] or
    /// [`SequenceMAC::verify_with_customizer`] did not match the
    /// computed tag.
    ///
    /// The comparison is performed in constant time with
    /// `subtle::ConstantTimeEq`; the variant itself reveals nothing
    /// about *where* the tags differ.
    TagMismatch,
    /// The tag passed to [`SequenceMAC::verify`] or
    /// [`SequenceMAC::verify_with_customizer`] has the wrong length.
    ///
    /// Tag lengths are public (they equal the output size of the
    /// underlying hash), so this check happens before the constant-time
    /// comparison and its error carries both lengths.
    TagLengthMismatch {
        /// The expected tag length: the output size of the underlying
        /// hash.
        expected: usize,
        /// The actual length of the supplied tag.
        actual: usize,
    },
}

impl fmt::Display for SequenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KeyTooShort { minimum, actual } => write!(
                f,
                "SequenceMAC key too short: got {actual} bytes, but at least {minimum} bytes are required"
            ),
            Self::TooManyItems => write!(
                f,
                "sequence item limit reached: at most 2^128 - 1 items are allowed"
            ),
            Self::TagMismatch => write!(
                f,
                "sequence tag mismatch: the provided tag does not match the computed tag"
            ),
            Self::TagLengthMismatch { expected, actual } => write!(
                f,
                "invalid sequence tag length: got {actual} bytes, but {expected} bytes are required"
            ),
        }
    }
}

impl std::error::Error for SequenceError {}

/// Unkeyed SequenceHash over a sequence of byte strings.
///
/// `H` is the underlying hash function: any RustCrypto `digest` 0.11
/// hasher implementing `BlockSizeUser + Clone + Digest`, such as
/// `sha2::Sha256`, `sha2::Sha512`, or `sha2::Sha512_256`. The digest
/// produced by [`result`](Self::result) has the same length as `H`'s
/// output; the type parameter selects `H`, it does not change the
/// construction.
///
/// `SequenceHash` is stateful: [`add`](Self::add) absorbs one item at a
/// time, [`result`](Self::result) finalizes a copy without modifying the
/// state, and [`reset`](Self::reset) returns the hasher to its initial
/// state.
///
/// # Examples
///
/// ```
/// use sequencehash::SequenceHash;
/// use sha2::Sha256;
///
/// let mut hasher: SequenceHash<Sha256> = SequenceHash::new();
/// hasher.add(b"first").unwrap();
/// hasher.add(b"second").unwrap();
///
/// let digest = hasher.result();
/// assert_eq!(digest.len(), 32);
/// ```
#[derive(Clone)]
pub struct SequenceHash<H>(sequencefunc::SequenceFunc<H>);

impl<H: BlockSizeUser + Clone + Digest> SequenceHash<H> {
    /// Creates a new hasher for the empty sequence.
    ///
    /// SequenceHash uses an empty key by construction, so `new` cannot
    /// fail.
    #[must_use]
    pub fn new() -> Self {
        Self(sequencefunc::SequenceFunc::new(common::FUNC_ID_SEQHSH, &[]))
    }

    /// Adds one independent byte string to the sequence.
    ///
    /// Each call represents a separate item. Item boundaries are
    /// cryptographically significant and are incorporated into the
    /// digest: `add(b"hello"); add(b"world")` and `add(b"helloworld")`
    /// produce different digests. Empty items are valid.
    ///
    /// # Errors
    ///
    /// Returns [`SequenceError::TooManyItems`] if the sequence already
    /// contains `2^128 - 1` items. The hasher is left unchanged in that
    /// case.
    ///
    /// # Examples
    ///
    /// ```
    /// use sequencehash::SequenceHash;
    /// use sha2::Sha256;
    ///
    /// let mut hasher: SequenceHash<Sha256> = SequenceHash::new();
    /// hasher.add(b"one").unwrap();
    /// hasher.add(b"two").unwrap();
    /// ```
    pub fn add(&mut self, data: &[u8]) -> Result<(), SequenceError> {
        self.0.add(data)
    }

    /// Resets the hasher to the state it had after [`new`](Self::new).
    ///
    /// Drops all previously added items and resets the item count. For
    /// `SequenceHash` no key-related state exists, so a reset hasher is
    /// indistinguishable from a fresh one.
    ///
    /// # Examples
    ///
    /// ```
    /// use sequencehash::SequenceHash;
    /// use sha2::Sha256;
    ///
    /// let mut hasher: SequenceHash<Sha256> = SequenceHash::new();
    /// hasher.add(b"item").unwrap();
    /// let first = hasher.result();
    ///
    /// hasher.reset();
    /// hasher.add(b"item").unwrap();
    /// assert_eq!(hasher.result(), first);
    /// ```
    pub fn reset(&mut self) {
        self.0.reset();
    }

    /// Returns the digest of the current sequence with the empty
    /// customization string.
    ///
    /// The output is `output_size()` bytes long (the output size of `H`).
    /// Item boundaries are part of the input, so splitting the same bytes
    /// differently across `add` calls changes the digest. Calling `result`
    /// does not modify the hasher, so it may be called any number of
    /// times.
    ///
    /// # Examples
    ///
    /// The worked example from the C2SP specification:
    ///
    /// ```
    /// use sequencehash::SequenceHash;
    /// use sha2::Sha256;
    ///
    /// let mut hasher: SequenceHash<Sha256> = SequenceHash::new();
    /// hasher.add(b"").unwrap();
    /// hasher.add(&[0x01]).unwrap();
    /// hasher.add(&[0x02, 0x02]).unwrap();
    /// hasher.add(&[0x03, 0x03, 0x03]).unwrap();
    ///
    /// assert_eq!(
    ///     hasher.result(),
    ///     [
    ///         0xfe, 0x55, 0x0c, 0x16, 0x3f, 0x7c, 0xe3, 0xe8, 0xf6, 0x36, 0xca,
    ///         0x87, 0x70, 0x33, 0x3c, 0x4c, 0xe3, 0x3a, 0x1d, 0x84, 0x24, 0xb4,
    ///         0xf3, 0x83, 0x03, 0x6d, 0x42, 0x49, 0x29, 0x11, 0x11, 0x44,
    ///     ]
    /// );
    /// ```
    #[must_use]
    pub fn result(&self) -> Vec<u8> {
        self.0.result()
    }

    /// Returns the digest of the current sequence under `customizer`.
    ///
    /// The customization string is a public domain-separation value
    /// (protocol name, version, context, ...). The same sequence hashed
    /// under different customization strings yields different digests.
    /// An empty customization string produces the same output as
    /// [`result`](Self::result). Calling this method does not modify the
    /// hasher.
    ///
    /// # Examples
    ///
    /// ```
    /// use sequencehash::SequenceHash;
    /// use sha2::Sha256;
    ///
    /// let mut hasher: SequenceHash<Sha256> = SequenceHash::new();
    /// hasher.add(b"payload").unwrap();
    ///
    /// let v1 = hasher.result_with_customizer(b"protocol-v1");
    /// let v2 = hasher.result_with_customizer(b"protocol-v2");
    /// assert_ne!(v1, v2);
    ///
    /// assert_eq!(hasher.result(), hasher.result_with_customizer(b""));
    /// ```
    #[must_use]
    pub fn result_with_customizer(&self, customizer: &[u8]) -> Vec<u8> {
        self.0.result_with_customizer(customizer)
    }

    /// Returns the output size `L` of the underlying hash `H` in bytes.
    ///
    /// This is also the length of every digest produced by
    /// [`result`](Self::result) and [`result_with_customizer`](Self::result_with_customizer).
    pub fn output_size(&self) -> usize {
        self.0.output_size()
    }

    /// Returns the block size `b` of the underlying hash `H` in bytes.
    ///
    /// The block size is used internally by key/customizer derivation and
    /// header padding. It is unrelated to the digest length returned by
    /// [`output_size`](Self::output_size).
    pub fn block_size(&self) -> usize {
        self.0.block_size()
    }
}

impl<H: BlockSizeUser + Clone + Digest> Default for SequenceHash<H> {
    /// Equivalent to [`SequenceHash::new`].
    fn default() -> Self {
        Self::new()
    }
}

impl<H: BlockSizeUser + Clone + Digest> fmt::Debug for SequenceHash<H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SequenceHash { .. }")
    }
}

/// Keyed SequenceMAC over a sequence of byte strings.
///
/// `H` is the underlying hash function, selected exactly as for
/// [`SequenceHash`]. SequenceMAC commits to a secret key of at least
/// [`MIN_MAC_KEY_LEN`] (32) bytes and to a public customization string,
/// and produces a tag of `output_size()` bytes.
///
/// SequenceMAC provides message-authentication integrity under its key:
/// an attacker without the key cannot forge a tag for a modified
/// sequence (beyond the security bound of `H`). It does **not** provide
/// encryption, non-repudiation, or password hashing. Verify tags with
/// [`verify`](Self::verify) or [`verify_with_customizer`](Self::verify_with_customizer),
/// which compare in constant time — see the crate-level *Security
/// considerations*.
///
/// SequenceMAC deliberately does **not** implement [`Clone`]. A clone
/// would duplicate the running inner hash, which contains key-derived
/// state, doubling the secret material in memory until both copies are
/// dropped (and zeroized, if the underlying digest supports it). Forking
/// a MAC state is not required by any common protocol pattern; create a
/// fresh `SequenceMAC` with the key instead. [`SequenceHash`], which is
/// unkeyed, does implement `Clone`.
///
/// # Examples
///
/// ```
/// use sequencehash::SequenceMAC;
/// use sha2::Sha256;
///
/// // Demonstration key only. Real keys must come from a CSPRNG.
/// let key = [0x42u8; 32];
///
/// let mut mac: SequenceMAC<Sha256> = SequenceMAC::new(&key).unwrap();
/// mac.add(b"message").unwrap();
/// let tag = mac.result();
/// assert_eq!(tag.len(), 32);
/// ```
pub struct SequenceMAC<H>(sequencefunc::SequenceFunc<H>);

impl<H: BlockSizeUser + Clone + Digest> SequenceMAC<H> {
    /// Creates a new keyed hasher for the empty sequence.
    ///
    /// The key is used to derive the inner and outer hash prefixes; the
    /// original key bytes are not stored by the returned value.
    ///
    /// # Errors
    ///
    /// Returns [`SequenceError::KeyTooShort`] if `key` is shorter than
    /// [`MIN_MAC_KEY_LEN`] (32) bytes. Nothing is constructed or modified
    /// on failure.
    ///
    /// # Examples
    ///
    /// ```
    /// use sequencehash::{SequenceMAC, SequenceError, MIN_MAC_KEY_LEN};
    /// use sha2::Sha256;
    ///
    /// // A valid key.
    /// let key = [0x2au8; MIN_MAC_KEY_LEN];
    /// assert!(SequenceMAC::<Sha256>::new(&key).is_ok());
    ///
    /// // A key that is one byte too short.
    /// let short = [0u8; MIN_MAC_KEY_LEN - 1];
    /// assert!(matches!(
    ///     SequenceMAC::<Sha256>::new(&short),
    ///     Err(SequenceError::KeyTooShort { .. })
    /// ));
    /// ```
    pub fn new(key: &[u8]) -> Result<Self, SequenceError> {
        if key.len() < common::MIN_MAC_KEY_LEN {
            return Err(SequenceError::KeyTooShort {
                minimum: common::MIN_MAC_KEY_LEN,
                actual: key.len(),
            });
        }
        Ok(Self(sequencefunc::SequenceFunc::new(
            common::FUNC_ID_SEQMAC,
            key,
        )))
    }

    /// Adds one independent byte string to the sequence.
    ///
    /// Item boundaries are cryptographically significant, exactly as for
    /// [`SequenceHash::add`].
    ///
    /// # Errors
    ///
    /// Returns [`SequenceError::TooManyItems`] if the sequence already
    /// contains `2^128 - 1` items. The hasher is left unchanged in that
    /// case.
    ///
    /// # Examples
    ///
    /// ```
    /// use sequencehash::SequenceMAC;
    /// use sha2::Sha256;
    ///
    /// let key = [0x42u8; 32];
    /// let mut mac: SequenceMAC<Sha256> = SequenceMAC::new(&key).unwrap();
    /// mac.add(b"header").unwrap();
    /// mac.add(b"body").unwrap();
    /// ```
    pub fn add(&mut self, data: &[u8]) -> Result<(), SequenceError> {
        self.0.add(data)
    }

    /// Resets the hasher to the state it had after [`new`](Self::new).
    ///
    /// Drops all previously added items and resets the item count. The
    /// key-derived initialization is preserved: a reset hasher produces
    /// the same tags as a fresh one created with the same key.
    ///
    /// # Examples
    ///
    /// ```
    /// use sequencehash::SequenceMAC;
    /// use sha2::Sha256;
    ///
    /// let key = [0x42u8; 32];
    /// let mut mac: SequenceMAC<Sha256> = SequenceMAC::new(&key).unwrap();
    /// mac.add(b"message").unwrap();
    /// let first = mac.result();
    ///
    /// mac.reset();
    /// mac.add(b"message").unwrap();
    /// assert_eq!(mac.result(), first);
    /// ```
    pub fn reset(&mut self) {
        self.0.reset();
    }

    /// Returns the tag of the current sequence with the empty
    /// customization string.
    ///
    /// The output is `output_size()` bytes long. Calling `result` does
    /// not modify the hasher, so the same tag can be recomputed at any
    /// time.
    ///
    /// # Examples
    ///
    /// ```
    /// use sequencehash::SequenceMAC;
    /// use sha2::Sha256;
    ///
    /// let key = [0x42u8; 32];
    /// let mut mac: SequenceMAC<Sha256> = SequenceMAC::new(&key).unwrap();
    /// mac.add(b"message").unwrap();
    ///
    /// assert_eq!(mac.result(), mac.result());
    /// ```
    #[must_use]
    pub fn result(&self) -> Vec<u8> {
        self.0.result()
    }

    /// Returns the tag of the current sequence under `customizer`.
    ///
    /// The customization string is a public domain-separation value; the
    /// key remains secret. Tags computed under different customization
    /// strings differ, and an empty customization string produces the
    /// same output as [`result`](Self::result). Calling this method does
    /// not modify the hasher, so the same sequence can be tagged under
    /// several customization strings without re-absorbing the items.
    ///
    /// # Examples
    ///
    /// ```
    /// use sequencehash::SequenceMAC;
    /// use sha2::Sha256;
    ///
    /// let key = [0x42u8; 32];
    /// let mut mac: SequenceMAC<Sha256> = SequenceMAC::new(&key).unwrap();
    /// mac.add(b"message").unwrap();
    ///
    /// let session_a = mac.result_with_customizer(b"session-a");
    /// let session_b = mac.result_with_customizer(b"session-b");
    /// assert_ne!(session_a, session_b);
    /// ```
    #[must_use]
    pub fn result_with_customizer(&self, customizer: &[u8]) -> Vec<u8> {
        self.0.result_with_customizer(customizer)
    }

    /// Verifies `expected_tag` against the tag of the current sequence
    /// with the empty customization string.
    ///
    /// Computes the tag and compares it with `expected_tag` using a
    /// constant-time comparison (`subtle::ConstantTimeEq`). Ordinary
    /// equality (`==`) must never be used for authentication: it leaks
    /// where the tags differ through timing.
    ///
    /// # Errors
    ///
    /// - [`SequenceError::TagLengthMismatch`] if `expected_tag` does not
    ///   have the length of the underlying hash's output (tag lengths
    ///   are public, so this check happens before the comparison).
    /// - [`SequenceError::TagMismatch`] if the tags differ.
    ///
    /// The hasher is not modified; verification may be repeated.
    ///
    /// # Examples
    ///
    /// ```
    /// use sequencehash::{SequenceMAC, SequenceError};
    /// use sha2::Sha256;
    ///
    /// // Demonstration key only. Real keys must come from a CSPRNG.
    /// let key = [0x42u8; 32];
    ///
    /// let mut mac: SequenceMAC<Sha256> = SequenceMAC::new(&key).unwrap();
    /// mac.add(b"header").unwrap();
    /// mac.add(b"body").unwrap();
    ///
    /// let tag = mac.result();
    ///
    /// // Correct tag: accepted.
    /// assert!(mac.verify(&tag).is_ok());
    ///
    /// // Modified tag: rejected with TagMismatch.
    /// let mut forged = tag.clone();
    /// forged[0] ^= 0x01;
    /// assert!(matches!(
    ///     mac.verify(&forged),
    ///     Err(SequenceError::TagMismatch)
    /// ));
    ///
    /// // Wrong-length tag: rejected with TagLengthMismatch.
    /// assert!(matches!(
    ///     mac.verify(&tag[..16]),
    ///     Err(SequenceError::TagLengthMismatch { .. })
    /// ));
    /// ```
    pub fn verify(&self, expected_tag: &[u8]) -> Result<(), SequenceError> {
        self.verify_with_customizer(&[], expected_tag)
    }

    /// Verifies `expected_tag` against the tag of the current sequence
    /// under `customizer`.
    ///
    /// Behaves exactly like [`verify`](Self::verify), but computes the
    /// expected tag under `customizer`. The customization string must
    /// match the one used when the tag was produced: a tag created under
    /// a different customizer fails with
    /// [`SequenceError::TagMismatch`].
    ///
    /// # Errors
    ///
    /// Returns [`SequenceError::TagLengthMismatch`] for a wrong-length
    /// tag and [`SequenceError::TagMismatch`] for a differing tag.
    ///
    /// # Examples
    ///
    /// ```
    /// use sequencehash::{SequenceMAC, SequenceError};
    /// use sha2::Sha256;
    ///
    /// let key = [0x42u8; 32];
    /// let mut mac: SequenceMAC<Sha256> = SequenceMAC::new(&key).unwrap();
    /// mac.add(b"message").unwrap();
    ///
    /// let tag = mac.result_with_customizer(b"protocol-v1");
    ///
    /// // Same customizer: accepted.
    /// assert!(mac.verify_with_customizer(b"protocol-v1", &tag).is_ok());
    ///
    /// // Different customizer: rejected.
    /// assert!(matches!(
    ///     mac.verify_with_customizer(b"protocol-v2", &tag),
    ///     Err(SequenceError::TagMismatch)
    /// ));
    /// ```
    pub fn verify_with_customizer(
        &self,
        customizer: &[u8],
        expected_tag: &[u8],
    ) -> Result<(), SequenceError> {
        let expected_len = <H as Digest>::output_size();
        if expected_tag.len() != expected_len {
            return Err(SequenceError::TagLengthMismatch {
                expected: expected_len,
                actual: expected_tag.len(),
            });
        }

        // Keep the correct tag in a zeroizing buffer: it is derived from
        // key material and should not linger in memory after comparison.
        let computed = Zeroizing::new(self.result_with_customizer(customizer));

        if bool::from(computed.as_slice().ct_eq(expected_tag)) {
            Ok(())
        } else {
            Err(SequenceError::TagMismatch)
        }
    }

    /// Returns the output size `L` of the underlying hash `H` in bytes.
    ///
    /// This is also the length of every tag produced by
    /// [`result`](Self::result) and [`result_with_customizer`](Self::result_with_customizer).
    /// SequenceMAC security is bounded by `L`, regardless of key length.
    pub fn output_size(&self) -> usize {
        self.0.output_size()
    }

    /// Returns the block size `b` of the underlying hash `H` in bytes.
    ///
    /// The block size is used internally by key/customizer derivation and
    /// header padding. It is unrelated to the tag length returned by
    /// [`output_size`](Self::output_size).
    pub fn block_size(&self) -> usize {
        self.0.block_size()
    }
}

impl<H: BlockSizeUser + Clone + Digest> fmt::Debug for SequenceMAC<H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Deliberately reveals nothing about the key or sequence.
        f.write_str("SequenceMAC { .. }")
    }
}

#[cfg(test)]
mod tests {
    use sha2::{Sha256, Sha512, Sha512_256};
    use sha3::Sha3_256;

    use blake2::Blake2b512;

    use super::*;

    /// Decodes a lowercase hex string (as used by the official vectors).
    fn hex(s: &str) -> Vec<u8> {
        assert_eq!(s.len() % 2, 0, "odd-length hex string: {s}");
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("invalid hex"))
            .collect()
    }

    /// Adds each input as a separate item to the sequence, preserving order.
    ///
    /// Calls `add` once for each input. Errors are treated as test failures and
    /// reported with the provided context.
    ///
    /// This helper is intended for running test vectors.
    ///
    /// # Panics
    ///
    /// Panics if `add` returns an error. The panic message includes the context
    /// and the underlying error.
    fn add_inputs(
        inputs: &[Vec<u8>],
        context: &str,
        mut add: impl FnMut(&[u8]) -> Result<(), SequenceError>,
    ) {
        for input in inputs {
            add(input).unwrap_or_else(|e| panic!("{context}: add failed: {e}"));
        }
    }

    /// One record of an official C2SP test-vector file.
    #[derive(serde::Deserialize)]
    struct OfficialVector {
        hash_name: String,
        function_id: u8,
        key: String,
        customizer: String,
        inputs: Vec<String>,
        must_fail: bool,
        final_output: String,
        inner_hash: String,
        inner_header: String,
        outer_header: String,
    }

    /// Runs every vector from one official file against the public API and
    /// the internal intermediate values.
    fn run_official_vectors<H>(file: &str, expected_hash_name: &str, expected_function_id: u8)
    where
        H: BlockSizeUser + Clone + Digest,
    {
        let path = format!("{}/tests/vectors/{file}", env!("CARGO_MANIFEST_DIR"));
        let data =
            std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("failed to read {path}: {e}"));
        let vectors: Vec<OfficialVector> =
            serde_json::from_str(&data).unwrap_or_else(|e| panic!("failed to parse {file}: {e}"));
        assert!(!vectors.is_empty(), "{file}: no vectors");

        for (index, v) in vectors.iter().enumerate() {
            let context = format!("{file}[{index}]");
            assert_eq!(v.hash_name, expected_hash_name, "{context}: hash_name");
            assert_eq!(
                v.function_id, expected_function_id,
                "{context}: function_id"
            );

            let key = hex(&v.key);
            let customizer = hex(&v.customizer);
            let inputs: Vec<Vec<u8>> = v.inputs.iter().map(|i| hex(i)).collect();
            match v.function_id {
                1 => {
                    // SequenceMAC: short keys must be rejected.
                    let mac = match SequenceMAC::<H>::new(&key) {
                        Ok(mac) => {
                            assert!(
                                !v.must_fail,
                                "{context}: vector requires rejection of a {}-byte key",
                                key.len()
                            );
                            mac
                        }
                        Err(SequenceError::KeyTooShort { minimum, actual }) => {
                            assert!(v.must_fail, "{context}: unexpected KeyTooShort error");
                            assert_eq!(minimum, MIN_MAC_KEY_LEN, "{context}: minimum");
                            assert_eq!(actual, key.len(), "{context}: actual");
                            continue;
                        }
                        Err(e) => panic!("{context}: unexpected error: {e}"),
                    };

                    let mut mac = mac;
                    add_inputs(&inputs, &context, |input| mac.add(input));
                    assert_eq!(
                        hex(&v.final_output),
                        mac.result_with_customizer(&customizer),
                        "{context}: final_output"
                    );
                    assert_eq!(
                        hex(&v.inner_hash),
                        mac.0.inner_digest(),
                        "{context}: inner_hash"
                    );
                    assert_eq!(
                        hex(&v.inner_header),
                        mac.0.inner_header_bytes(),
                        "{context}: inner_header"
                    );
                    assert_eq!(
                        hex(&v.outer_header),
                        mac.0.outer_header_bytes(&customizer),
                        "{context}: outer_header"
                    );
                }
                2 => {
                    // SequenceHash
                    assert!(
                        v.key.is_empty(),
                        "{context}: hash vector must have empty key"
                    );
                    assert!(
                        !v.must_fail,
                        "{context}: hash vector must not require failure"
                    );

                    let mut hasher = SequenceHash::<H>::new();
                    add_inputs(&inputs, &context, |input| hasher.add(input));

                    assert_eq!(
                        hex(&v.final_output),
                        hasher.result_with_customizer(&customizer),
                        "{context}: final_output"
                    );
                    assert_eq!(
                        hex(&v.inner_hash),
                        hasher.0.inner_digest(),
                        "{context}: inner_hash"
                    );
                    assert_eq!(
                        hex(&v.inner_header),
                        hasher.0.inner_header_bytes(),
                        "{context}: inner_header"
                    );
                    assert_eq!(
                        hex(&v.outer_header),
                        hasher.0.outer_header_bytes(&customizer),
                        "{context}: outer_header"
                    );
                }
                function_id => {
                    panic!("{context}: unsupported function_id {function_id}");
                }
            }
        }
    }

    // ---- Official C2SP known-answer tests ----------------------------

    #[test]
    fn official_vectors_hash_sha256() {
        run_official_vectors::<Sha256>("hash_sha256.json", "sha256", 2);
    }

    #[test]
    fn official_vectors_hash_sha512() {
        run_official_vectors::<Sha512>("hash_sha512.json", "sha512", 2);
    }

    #[test]
    fn official_vectors_mac_sha256() {
        run_official_vectors::<Sha256>("mac_sha256.json", "sha256", 1);
    }

    #[test]
    fn official_vectors_mac_sha512() {
        run_official_vectors::<Sha512>("mac_sha512.json", "sha512", 1);
    }

    // ---- Independent reference vectors -------------------------------
    //
    // No official CCTV vectors exist for SHA-512/256, SHA3-256, or
    // BLAKE2b-512. The expected values in these files were generated by
    // `tests/reference/sequencehash_ref.py`, an independent Python
    // implementation written directly from the specification
    // pseudocode. That script first reproduces both official worked
    // examples (SHA-256 SequenceHash and SequenceMAC) from the spec,
    // so agreement with these vectors cross-validates this crate
    // against a second implementation in a different language.

    #[test]
    fn reference_vectors_hash_sha512_256() {
        run_official_vectors::<Sha512_256>("ref_hash_sha512_256.json", "sha512_256", 2);
    }

    #[test]
    fn reference_vectors_mac_sha512_256() {
        run_official_vectors::<Sha512_256>("ref_mac_sha512_256.json", "sha512_256", 1);
    }

    #[test]
    fn reference_vectors_hash_sha3_256() {
        run_official_vectors::<Sha3_256>("ref_hash_sha3_256.json", "sha3_256", 2);
    }

    #[test]
    fn reference_vectors_mac_sha3_256() {
        run_official_vectors::<Sha3_256>("ref_mac_sha3_256.json", "sha3_256", 1);
    }

    #[test]
    fn reference_vectors_hash_blake2b512() {
        run_official_vectors::<Blake2b512>("ref_hash_blake2b512.json", "blake2b", 2);
    }

    #[test]
    fn reference_vectors_mac_blake2b512() {
        run_official_vectors::<Blake2b512>("ref_mac_blake2b512.json", "blake2b", 1);
    }

    // ---- Regression tests (specification worked examples) ------------

    #[test]
    fn test_kat_hash() {
        let expected: Vec<u8> = vec![
            0xfe, 0x55, 0x0c, 0x16, 0x3f, 0x7c, 0xe3, 0xe8, 0xf6, 0x36, 0xca, 0x87, 0x70, 0x33,
            0x3c, 0x4c, 0xe3, 0x3a, 0x1d, 0x84, 0x24, 0xb4, 0xf3, 0x83, 0x03, 0x6d, 0x42, 0x49,
            0x29, 0x11, 0x11, 0x44,
        ];
        let input0: Vec<u8> = vec![];
        let input1: Vec<u8> = vec![0x01];
        let input2: Vec<u8> = vec![0x02, 0x02];
        let input3: Vec<u8> = vec![0x03, 0x03, 0x03];

        let mut hasher = SequenceHash::<Sha256>::new();
        hasher.add(&input0).unwrap();
        hasher.add(&input1).unwrap();
        hasher.add(&input2).unwrap();
        hasher.add(&input3).unwrap();

        let hash_output = hasher.result();
        assert_eq!(hash_output, expected);
    }

    #[test]
    fn test_kat_mac() {
        let key: Vec<u8> = vec![
            0x27, 0xec, 0xe6, 0x76, 0x4c, 0x77, 0xeb, 0x17, 0xe2, 0x8a, 0x40, 0x31, 0x87, 0x81,
            0x98, 0xf3, 0x7c, 0xe9, 0x52, 0x07, 0x20, 0x5f, 0xba, 0x86, 0x71, 0x39, 0x0c, 0x8d,
            0x74, 0x49, 0xdc, 0x91,
        ];
        let customizer: Vec<u8> = vec![0x00, 0x00, 0x00, 0x00];

        let expected: Vec<u8> = vec![
            0x48, 0x4a, 0xd1, 0x23, 0xab, 0x6f, 0x1f, 0xea, 0x03, 0xac, 0x9a, 0xe7, 0x65, 0xa3,
            0x8b, 0xd3, 0x41, 0x28, 0x36, 0x7f, 0x40, 0x8e, 0xad, 0xa7, 0xff, 0x8c, 0x21, 0xb3,
            0xcd, 0x85, 0x15, 0xc3,
        ];

        let input0: Vec<u8> = vec![
            0x74, 0xae, 0xe8, 0x3f, 0x30, 0xdb, 0x3f, 0xd8, 0x8d, 0x6e, 0x31, 0xad, 0x41, 0x71,
            0x0c, 0xb8, 0xd9, 0xa5, 0xdd, 0x01, 0xaa, 0xd1, 0xd1,
        ];
        let input1: Vec<u8> = vec![
            0xf1, 0xed, 0x6e, 0x58, 0xd4, 0x42, 0x90, 0x3e, 0x34, 0x57, 0x15, 0x44, 0xa8, 0xaf,
            0x4f, 0x49, 0xe8, 0x67, 0x90, 0x41, 0x79, 0x16, 0xf5, 0x38, 0x74, 0x69, 0x11, 0xed,
            0xbb, 0xd3, 0x4f, 0xb9,
        ];
        let input2: Vec<u8> = vec![0xbd, 0x12, 0x16, 0x35, 0xc5, 0xc7, 0x32];

        let mut hasher = SequenceMAC::<Sha256>::new(&key).unwrap();
        hasher.add(&input0).unwrap();
        hasher.add(&input1).unwrap();
        hasher.add(&input2).unwrap();

        let hash_output = hasher.result_with_customizer(&customizer);
        assert_eq!(hash_output, expected);
    }

    // ---- Functional tests --------------------------------------------

    #[test]
    fn empty_sequence_and_empty_item_differ() {
        let empty_seq = SequenceHash::<Sha256>::new();

        let mut one_empty_item = SequenceHash::<Sha256>::new();
        one_empty_item.add(b"").unwrap();

        assert_ne!(empty_seq.result(), one_empty_item.result());
    }

    #[test]
    fn item_boundaries_are_significant() {
        let mut two_items = SequenceHash::<Sha256>::new();
        two_items.add(b"hello").unwrap();
        two_items.add(b"world").unwrap();

        let mut one_item = SequenceHash::<Sha256>::new();
        one_item.add(b"helloworld").unwrap();

        assert_ne!(two_items.result(), one_item.result());

        // Different chunking of the same bytes also differs.
        let mut ab_c = SequenceHash::<Sha256>::new();
        ab_c.add(b"ab").unwrap();
        ab_c.add(b"c").unwrap();

        let mut a_bc = SequenceHash::<Sha256>::new();
        a_bc.add(b"a").unwrap();
        a_bc.add(b"bc").unwrap();

        assert_ne!(ab_c.result(), a_bc.result());
    }

    #[test]
    fn result_is_repeatable_and_customizers_differ() {
        let mut hasher = SequenceHash::<Sha256>::new();
        hasher.add(b"item").unwrap();

        let default_1 = hasher.result();
        let default_2 = hasher.result();
        assert_eq!(default_1, default_2);

        let custom_a = hasher.result_with_customizer(b"context-a");
        let custom_a_again = hasher.result_with_customizer(b"context-a");
        assert_eq!(custom_a, custom_a_again);

        let custom_b = hasher.result_with_customizer(b"context-b");
        assert_ne!(custom_a, custom_b);
        assert_ne!(default_1, custom_a);

        // The empty customization string equals `result`.
        assert_eq!(default_1, hasher.result_with_customizer(b""));
    }

    #[test]
    fn reset_restores_initial_state() {
        let mut hasher = SequenceHash::<Sha256>::new();
        hasher.add(b"a").unwrap();
        hasher.add(b"b").unwrap();
        let expected = hasher.result();

        hasher.add(b"c").unwrap();
        hasher.reset();

        // A reset hasher matches a fresh one (empty sequence).
        assert_eq!(hasher.result(), SequenceHash::<Sha256>::new().result());

        hasher.add(b"a").unwrap();
        hasher.add(b"b").unwrap();
        assert_eq!(hasher.result(), expected);
    }

    #[test]
    fn mac_reset_preserves_key() {
        let key = [0x07u8; 32];
        let mut mac = SequenceMAC::<Sha256>::new(&key).unwrap();
        mac.add(b"message").unwrap();
        let tag = mac.result();

        mac.reset();
        assert_eq!(
            mac.result(),
            SequenceMAC::<Sha256>::new(&key).unwrap().result()
        );

        mac.add(b"message").unwrap();
        assert_eq!(mac.result(), tag);
    }

    #[test]
    fn mac_minimum_valid_key() {
        // Exactly 32 bytes: accepted.
        let key = [0x11u8; MIN_MAC_KEY_LEN];
        assert!(SequenceMAC::<Sha256>::new(&key).is_ok());
    }

    #[test]
    fn mac_rejects_short_keys() {
        for len in [0usize, 1, 16, 31] {
            let key = vec![0u8; len];
            let err = SequenceMAC::<Sha256>::new(&key).unwrap_err();
            assert_eq!(
                err,
                SequenceError::KeyTooShort {
                    minimum: MIN_MAC_KEY_LEN,
                    actual: len,
                },
                "key length {len}"
            );
        }
    }

    #[test]
    fn mac_accepts_keys_longer_than_block_size() {
        // Longer than SHA-256's 64-byte block: hashed down by `Derive`.
        let long_key = vec![0x5au8; 100];
        let mut mac_a = SequenceMAC::<Sha256>::new(&long_key).unwrap();
        let mut mac_b = SequenceMAC::<Sha256>::new(&long_key).unwrap();
        mac_a.add(b"item").unwrap();
        mac_b.add(b"item").unwrap();
        assert_eq!(mac_a.result(), mac_b.result());

        // And longer than SHA-512's 128-byte block.
        let very_long_key = vec![0xa5u8; 300];
        assert!(SequenceMAC::<Sha512>::new(&very_long_key).is_ok());
    }

    #[test]
    fn different_keys_produce_different_tags() {
        let mut mac_a = SequenceMAC::<Sha256>::new(&[0x01u8; 32]).unwrap();
        let mut mac_b = SequenceMAC::<Sha256>::new(&[0x02u8; 32]).unwrap();
        mac_a.add(b"message").unwrap();
        mac_b.add(b"message").unwrap();
        assert_ne!(mac_a.result(), mac_b.result());
    }

    #[test]
    fn error_display_and_error_trait() {
        let err: SequenceError = SequenceMAC::<Sha256>::new(&[0u8; 31]).unwrap_err();
        assert_eq!(
            err.to_string(),
            "SequenceMAC key too short: got 31 bytes, but at least 32 bytes are required"
        );

        let err = SequenceError::TooManyItems;
        assert!(err.to_string().contains("2^128 - 1"));

        // Usable as a trait object through `std::error::Error`.
        fn assert_error(_: &dyn std::error::Error) {}
        assert_error(&SequenceError::TooManyItems);
    }

    #[test]
    fn output_and_block_sizes_for_supported_hashes() {
        // SequenceHash.
        assert_eq!(SequenceHash::<Sha256>::new().output_size(), 32);
        assert_eq!(SequenceHash::<Sha256>::new().block_size(), 64);
        assert_eq!(SequenceHash::<Sha512>::new().output_size(), 64);
        assert_eq!(SequenceHash::<Sha512>::new().block_size(), 128);
        assert_eq!(SequenceHash::<Sha512_256>::new().output_size(), 32);
        assert_eq!(SequenceHash::<Sha512_256>::new().block_size(), 128);

        // SequenceMAC.
        let key = [0u8; 32];
        assert_eq!(SequenceMAC::<Sha256>::new(&key).unwrap().output_size(), 32);
        assert_eq!(SequenceMAC::<Sha256>::new(&key).unwrap().block_size(), 64);
        assert_eq!(SequenceMAC::<Sha512>::new(&key).unwrap().output_size(), 64);
        assert_eq!(SequenceMAC::<Sha512>::new(&key).unwrap().block_size(), 128);
        assert_eq!(
            SequenceMAC::<Sha512_256>::new(&key).unwrap().output_size(),
            32
        );
        assert_eq!(
            SequenceMAC::<Sha512_256>::new(&key).unwrap().block_size(),
            128
        );
    }

    #[test]
    fn sha512_256_is_a_distinct_underlying_hash() {
        // No official CCTV vectors exist for SHA-512/256; verify the
        // construction behaves as a 32-byte-output, 128-byte-block hash
        // and differs from SHA-256 on the same sequence.
        let mut h512_256 = SequenceHash::<Sha512_256>::new();
        h512_256.add(b"hello").unwrap();
        h512_256.add(b"world").unwrap();
        let out = h512_256.result();
        assert_eq!(out.len(), 32);

        let mut h256 = SequenceHash::<Sha256>::new();
        h256.add(b"hello").unwrap();
        h256.add(b"world").unwrap();
        assert_ne!(out, h256.result());

        // Deterministic across instances.
        let mut again = SequenceHash::<Sha512_256>::new();
        again.add(b"hello").unwrap();
        again.add(b"world").unwrap();
        assert_eq!(out, again.result());
    }

    #[test]
    fn default_matches_new() {
        let a = SequenceHash::<Sha256>::default();
        let b = SequenceHash::<Sha256>::new();
        assert_eq!(a.result(), b.result());
    }

    #[test]
    fn clone_is_independent() {
        let mut hasher = SequenceHash::<Sha256>::new();
        hasher.add(b"item").unwrap();
        let mut clone = hasher.clone();

        hasher.add(b"more").unwrap();
        clone.add(b"other").unwrap();

        assert_ne!(hasher.result(), clone.result());

        // Both still match their own item sequences.
        let mut expected_a = SequenceHash::<Sha256>::new();
        expected_a.add(b"item").unwrap();
        expected_a.add(b"more").unwrap();
        let mut expected_b = SequenceHash::<Sha256>::new();
        expected_b.add(b"item").unwrap();
        expected_b.add(b"other").unwrap();
        assert_eq!(hasher.result(), expected_a.result());
        assert_eq!(clone.result(), expected_b.result());
    }

    #[test]
    fn debug_does_not_leak_sequence_or_key() {
        let key = [0x42u8; 32];
        let mut mac = SequenceMAC::<Sha256>::new(&key).unwrap();
        mac.add(b"secret item").unwrap();

        let mac_debug = format!("{mac:?}");
        assert!(!mac_debug.contains("secret"));
        assert!(!mac_debug.contains("42"));

        let fresh = SequenceHash::<Sha256>::new();
        let hash_debug = format!("{fresh:?}");
        assert!(hash_debug.contains("SequenceHash"));
    }

    #[test]
    fn mac_and_hash_are_domain_separated() {
        // Same inputs, but the function indicator and key handling differ:
        // SequenceHash (empty key, F=2) must not collide with any MAC.
        let mut hash = SequenceHash::<Sha256>::new();
        hash.add(b"shared input").unwrap();

        let mut mac = SequenceMAC::<Sha256>::new(&[0u8; 32]).unwrap();
        mac.add(b"shared input").unwrap();

        assert_ne!(hash.result(), mac.result());
    }

    // ---- Tag verification -------------------------------------------

    #[test]
    fn verify_accepts_correct_tag() {
        let key = [0x42u8; 32];
        let mut mac = SequenceMAC::<Sha256>::new(&key).unwrap();
        mac.add(b"header").unwrap();
        mac.add(b"body").unwrap();

        let tag = mac.result();
        assert!(mac.verify(&tag).is_ok());

        // Repeated verification succeeds and does not modify the hasher.
        assert!(mac.verify(&tag).is_ok());
        assert_eq!(mac.result(), tag);
    }

    #[test]
    fn verify_rejects_modified_tag() {
        let key = [0x42u8; 32];
        let mut mac = SequenceMAC::<Sha256>::new(&key).unwrap();
        mac.add(b"message").unwrap();

        let tag = mac.result();

        // A single flipped bit anywhere in the tag must be rejected.
        for byte in 0..tag.len() {
            let mut forged = tag.clone();
            forged[byte] ^= 0x01;
            assert_eq!(
                mac.verify(&forged),
                Err(SequenceError::TagMismatch),
                "flipped bit {byte} must be rejected"
            );
        }

        // All-zero and all-ones tags are rejected too.
        assert_eq!(mac.verify(&[0u8; 32]), Err(SequenceError::TagMismatch));
        assert_eq!(mac.verify(&[0xffu8; 32]), Err(SequenceError::TagMismatch));
    }

    #[test]
    fn verify_rejects_wrong_tag_lengths() {
        let key = [0x42u8; 32];
        let mut mac = SequenceMAC::<Sha256>::new(&key).unwrap();
        mac.add(b"message").unwrap();

        let tag = mac.result();
        assert_eq!(tag.len(), 32);

        for len in [0usize, 1, 16, 31, 33, 64] {
            let wrong_len = vec![0u8; len];
            assert_eq!(
                mac.verify(&wrong_len),
                Err(SequenceError::TagLengthMismatch {
                    expected: 32,
                    actual: len
                }),
                "tag length {len}"
            );
        }
    }

    #[test]
    fn verify_rejects_wrong_customizer_and_key() {
        let mut mac = SequenceMAC::<Sha256>::new(&[0x01u8; 32]).unwrap();
        mac.add(b"message").unwrap();

        let tag = mac.result_with_customizer(b"protocol-v1");

        // Right customizer, right tag: accepted.
        assert!(mac.verify_with_customizer(b"protocol-v1", &tag).is_ok());

        // Same tag, different customizer: rejected.
        assert_eq!(
            mac.verify_with_customizer(b"protocol-v2", &tag),
            Err(SequenceError::TagMismatch)
        );

        // Different key, same customizer and inputs: rejected.
        let mut other = SequenceMAC::<Sha256>::new(&[0x02u8; 32]).unwrap();
        other.add(b"message").unwrap();
        assert_eq!(
            other.verify_with_customizer(b"protocol-v1", &tag),
            Err(SequenceError::TagMismatch)
        );

        // Tampered message: rejected.
        let mut tampered = SequenceMAC::<Sha256>::new(&[0x01u8; 32]).unwrap();
        tampered.add(b"messagf").unwrap();
        assert_eq!(
            tampered.verify_with_customizer(b"protocol-v1", &tag),
            Err(SequenceError::TagMismatch)
        );
    }

    #[test]
    fn verify_works_for_longer_output_hashes() {
        // SHA-512: 64-byte tags.
        let key = [0x07u8; 32];
        let mut mac = SequenceMAC::<Sha512>::new(&key).unwrap();
        mac.add(b"message").unwrap();

        let tag = mac.result();
        assert_eq!(tag.len(), 64);
        assert!(mac.verify(&tag).is_ok());

        // Wrong length is reported against the actual output size.
        assert_eq!(
            mac.verify(&tag[..32]),
            Err(SequenceError::TagLengthMismatch {
                expected: 64,
                actual: 32
            })
        );

        let mut forged = tag.clone();
        forged[63] ^= 0x80;
        assert_eq!(mac.verify(&forged), Err(SequenceError::TagMismatch));
    }

    #[test]
    fn tag_error_display_and_error_trait() {
        let mismatch = SequenceError::TagMismatch;
        assert_eq!(
            mismatch.to_string(),
            "sequence tag mismatch: the provided tag does not match the computed tag"
        );

        let wrong_len = SequenceError::TagLengthMismatch {
            expected: 32,
            actual: 16,
        };
        assert_eq!(
            wrong_len.to_string(),
            "invalid sequence tag length: got 16 bytes, but 32 bytes are required"
        );

        // Usable as a trait object through `std::error::Error`.
        fn assert_error(_: &dyn std::error::Error) {}
        assert_error(&SequenceError::TagMismatch);
        assert_error(&SequenceError::TagLengthMismatch {
            expected: 32,
            actual: 16,
        });
    }
}
