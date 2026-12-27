/*!
Computes and verifies a SequenceMAC tag over a sequence of items.

Run with: `cargo run --example sequence_mac`

SECURITY: the key below is a fixed demonstration value. Never ship
hardcoded keys; generate real keys with a CSPRNG (for example via
the `rand` crate or your OS entropy source) and keep them secret.
*/

use sequencehash::{MIN_MAC_KEY_LEN, SequenceError, SequenceMAC};
use sha2::Sha256;

/// Formats bytes as lowercase hex for display.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn main() {
    // Demonstration key only: exactly the minimum allowed length.
    let demo_key = [0x42u8; MIN_MAC_KEY_LEN];

    // `SequenceMAC::new` rejects keys shorter than MIN_MAC_KEY_LEN bytes
    // instead of panicking; handle the error explicitly.
    let mut mac: SequenceMAC<Sha256> = match SequenceMAC::new(&demo_key) {
        Ok(mac) => mac,
        Err(SequenceError::KeyTooShort { minimum, actual }) => {
            eprintln!("invalid key: {actual} bytes, need at least {minimum}");
            std::process::exit(1);
        }
        Err(e) => {
            eprintln!("failed to initialize SequenceMAC: {e}");
            std::process::exit(1);
        }
    };

    // The authenticated message is a sequence of independent items.
    for item in [b"header".as_slice(), b"body".as_slice()] {
        mac.add(item)
            .expect("sequence cannot reach the item limit in this example");
    }

    let tag = mac.result();
    println!("tag ({} bytes): {}", tag.len(), hex(&tag));

    // `verify` compares the recomputed tag against the expected one in
    // constant time (via `subtle::ConstantTimeEq`), so callers never
    // need to compare tags themselves with `==`.
    match mac.verify(&tag) {
        Ok(()) => println!("tag verified"),
        Err(e) => {
            eprintln!("tag verification failed: {e}");
            std::process::exit(1);
        }
    }

    // A tampered tag is rejected with `SequenceError::TagMismatch`.
    let mut tampered = tag.clone();
    tampered[0] ^= 0x01;
    assert_eq!(mac.verify(&tampered), Err(SequenceError::TagMismatch));
    println!("tampered tag correctly rejected");
}
