//! Hashes a sequence of record fields with SequenceHash.
//!
//! Run with: `cargo run --example sequence_hash`
//!
//! Each `add` call contributes one independent item; the boundaries
//! between items are part of the hashed input.

use sequencehash::SequenceHash;
use sha2::Sha256;

/// Formats bytes as lowercase hex for display.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn main() {
    // A record is a sequence of fields. Hash the fields as separate
    // items so that different field boundaries always produce different
    // digests (no ambiguous concatenation).
    let version = b"v1";
    let name = b"example-record";
    let payload = b"payload bytes";

    let mut hasher: SequenceHash<Sha256> = SequenceHash::new();
    for field in [version.as_slice(), name.as_slice(), payload.as_slice()] {
        // `add` only fails after 2^128 - 1 items, which cannot happen
        // here; `expect` documents that assumption.
        hasher
            .add(field)
            .expect("sequence cannot reach the item limit in this example");
    }

    let digest = hasher.result();
    println!(
        "SequenceHash<Sha256> ({} bytes): {}",
        digest.len(),
        hex(&digest)
    );

    // `result` does not consume or modify the hasher, so the digest can
    // be recomputed at any time.
    assert_eq!(digest, hasher.result());
}
