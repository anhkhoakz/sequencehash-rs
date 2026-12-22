//! Hashes the same sequence under different customization strings.
//!
//! Run with: `cargo run --example customizer`
//!
//! Customization strings are public domain-separation values: they bind
//! a digest to a context (protocol name, version, round, ...) so that
//! outputs computed in one context are invalid in another. They are not
//! secrets and do not replace keys.

use sequencehash::{SequenceHash, SequenceMAC};
use sha2::Sha256;

/// Formats bytes as lowercase hex for display.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn main() {
    let mut hasher: SequenceHash<Sha256> = SequenceHash::new();
    hasher
        .add(b"transcript")
        .expect("sequence cannot reach the item limit in this example");

    let v1 = hasher.result_with_customizer(b"protocol-v1");
    let v2 = hasher.result_with_customizer(b"protocol-v2");
    let default = hasher.result(); // empty customization string

    println!("protocol-v1: {}", hex(&v1));
    println!("protocol-v2: {}", hex(&v2));
    println!("(default):   {}", hex(&default));
    assert_ne!(v1, v2, "different contexts must produce different digests");

    // The same applies to SequenceMAC: one key, several contexts.
    let key = [0x42u8; 32];
    let mut mac: SequenceMAC<Sha256> = SequenceMAC::new(&key).expect("key is 32 bytes");
    mac.add(b"transcript")
        .expect("sequence cannot reach the item limit in this example");

    let session_a = mac.result_with_customizer(b"session-a");
    let session_b = mac.result_with_customizer(b"session-b");
    println!("MAC session-a: {}", hex(&session_a));
    println!("MAC session-b: {}", hex(&session_b));
    assert_ne!(session_a, session_b);
}
