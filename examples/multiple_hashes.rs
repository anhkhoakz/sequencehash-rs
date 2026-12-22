//! Hashes one sequence with several underlying hash functions.
//!
//! Run with: `cargo run --example multiple_hashes`
//!
//! SequenceHash is generic over the underlying digest. The type
//! parameter selects the hash function; the construction, item
//! semantics, and API stay identical. The digest length always equals
//! the output length of the chosen hash.

use sequencehash::SequenceHash;
use sha2::{Sha256, Sha512, Sha512_256};

/// Formats bytes as lowercase hex for display.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Hashes the same three-item sequence with each supported digest.
macro_rules! show {
    ($label:expr, $ty:ty) => {{
        let mut hasher: SequenceHash<$ty> = SequenceHash::new();
        for item in [b"alpha".as_slice(), b"beta".as_slice(), b"gamma".as_slice()] {
            hasher
                .add(item)
                .expect("sequence cannot reach the item limit in this example");
        }
        let digest = hasher.result();
        println!(
            "{:<12} output {} bytes / block {} bytes: {}",
            $label,
            hasher.output_size(),
            hasher.block_size(),
            hex(&digest),
        );
    }};
}

fn main() {
    show!("Sha256", Sha256);
    show!("Sha512", Sha512);
    show!("Sha512_256", Sha512_256);

    // Same sequence, same construction, different underlying hashes:
    // the digests differ from each other and from any single hash's
    // raw SHA digest of the concatenated input.
    let mut sha256: SequenceHash<Sha256> = SequenceHash::new();
    let mut sha512: SequenceHash<Sha512> = SequenceHash::new();
    for item in [b"alpha".as_slice(), b"beta".as_slice(), b"gamma".as_slice()] {
        sha256.add(item).expect("item limit unreachable");
        sha512.add(item).expect("item limit unreachable");
    }
    assert_ne!(sha256.result(), sha512.result());
}
