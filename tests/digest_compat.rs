// SPDX-FileCopyrightText: 2026 Trail of Bits
// SPDX-FileCopyrightText: 2026 anhkhoakz
// SPDX-License-Identifier: Apache-2.0

/*!
Behavioral compatibility tests for every supported RustCrypto digest.

The crate claims generic compatibility with the `digest` 0.11
ecosystem. Official CCTV vectors cover SHA-256 and SHA-512 only;
SHA-512/256, SHA3-256, and BLAKE2b-512 are covered by independent
reference vectors in `src/lib.rs` (generated from a second
implementation of the specification).

For the remaining RustCrypto hash crates there is no independent
source of expected SequenceHash outputs — the construction itself
has no vectors outside CCTV — so this file exercises the public-API
*behavior* (item boundaries, customization, reset, SequenceMAC
verification, determinism) for each algorithm. Every compatibility
claim in the documentation rests on a test here.
*/

use blake2::{Blake2b512, Blake2s256};
use digest::{Digest, block_api::BlockSizeUser};
use sequencehash::{SequenceError, SequenceHash, SequenceMAC};
use sha3::{Sha3_256, Sha3_512};

/// Asserts the output and block sizes published by the construction
/// against the values from the specification's block-size table.
fn check_sizes<H>(output_size: usize, block_size: usize)
where
    H: BlockSizeUser + Clone + Digest,
{
    let hasher: SequenceHash<H> = SequenceHash::new();
    assert_eq!(hasher.output_size(), output_size);
    assert_eq!(hasher.block_size(), block_size);
}

/// Runs the generic behavioral checks against one digest.
fn check_behavior<H>()
where
    H: BlockSizeUser + Clone + Digest,
{
    let output_size = <H as Digest>::output_size();

    // Determinism: identical sequences hash identically.
    let mut hasher: SequenceHash<H> = SequenceHash::new();
    hasher.add(b"first").unwrap();
    hasher.add(b"second").unwrap();
    let digest = hasher.result();

    let mut again: SequenceHash<H> = SequenceHash::new();
    again.add(b"first").unwrap();
    again.add(b"second").unwrap();
    assert_eq!(digest, again.result());

    // The empty sequence differs from a single empty item.
    let mut one_empty: SequenceHash<H> = SequenceHash::new();
    one_empty.add(b"").unwrap();
    assert_ne!(SequenceHash::<H>::new().result(), one_empty.result());

    // Item boundaries are significant.
    let mut ab_c: SequenceHash<H> = SequenceHash::new();
    ab_c.add(b"ab").unwrap();
    ab_c.add(b"c").unwrap();

    let mut a_bc: SequenceHash<H> = SequenceHash::new();
    a_bc.add(b"a").unwrap();
    a_bc.add(b"bc").unwrap();
    assert_ne!(ab_c.result(), a_bc.result());

    let mut hello_world: SequenceHash<H> = SequenceHash::new();
    hello_world.add(b"hello").unwrap();
    hello_world.add(b"world").unwrap();

    let mut helloworld: SequenceHash<H> = SequenceHash::new();
    helloworld.add(b"helloworld").unwrap();
    assert_ne!(hello_world.result(), helloworld.result());

    // Customization strings separate domains; the empty customizer
    // matches `result()`.
    let v1 = hasher.result_with_customizer(b"protocol-v1");
    let v2 = hasher.result_with_customizer(b"protocol-v2");
    assert_ne!(v1, v2);
    assert_ne!(digest, v1);
    assert_eq!(digest, hasher.result_with_customizer(b""));

    // reset() reproduces fresh-instance behavior.
    hasher.reset();
    assert_eq!(hasher.result(), SequenceHash::<H>::new().result());
    hasher.add(b"first").unwrap();
    hasher.add(b"second").unwrap();
    assert_eq!(hasher.result(), digest);

    // SequenceMAC: deterministic, key-dependent, and verifiable.
    let key = [0x42u8; 32];
    let mut mac: SequenceMAC<H> = SequenceMAC::new(&key).unwrap();
    mac.add(b"header").unwrap();
    mac.add(b"body").unwrap();
    let tag = mac.result();
    assert_eq!(tag.len(), output_size);

    let mut mac_again: SequenceMAC<H> = SequenceMAC::new(&key).unwrap();
    mac_again.add(b"header").unwrap();
    mac_again.add(b"body").unwrap();
    assert_eq!(tag, mac_again.result());

    // Verification: correct tag accepted, modified tag and wrong-length
    // tag rejected, wrong key rejected.
    assert!(mac.verify(&tag).is_ok());

    let mut forged = tag.clone();
    forged[0] ^= 0x01;
    assert_eq!(mac.verify(&forged), Err(SequenceError::TagMismatch));

    assert_eq!(
        mac.verify(&tag[..output_size - 1]),
        Err(SequenceError::TagLengthMismatch {
            expected: output_size,
            actual: output_size - 1
        })
    );

    let mut other_key: SequenceMAC<H> = SequenceMAC::new(&[0x43u8; 32]).unwrap();
    other_key.add(b"header").unwrap();
    other_key.add(b"body").unwrap();
    assert_eq!(other_key.verify(&tag), Err(SequenceError::TagMismatch));

    // Customizer binding on the MAC.
    let tagged = mac.result_with_customizer(b"ctx");
    assert!(mac.verify_with_customizer(b"ctx", &tagged).is_ok());
    assert_eq!(
        mac.verify_with_customizer(b"other", &tagged),
        Err(SequenceError::TagMismatch)
    );
}

// ---- Sizes from the specification's block-size table ----------------

#[test]
fn sha3_256_sizes_match_the_specification_table() {
    // SHA3-256: rate 136 bytes, output 32 bytes.
    check_sizes::<Sha3_256>(32, 136);
}

#[test]
fn sha3_512_sizes_match_the_specification_table() {
    // SHA3-512: rate 72 bytes, output 64 bytes.
    check_sizes::<Sha3_512>(64, 72);
}

#[test]
fn blake2_sizes_match_the_specification_table() {
    // BLAKE2b: block 128 bytes, output 64 bytes.
    check_sizes::<Blake2b512>(64, 128);
    // BLAKE2s: block 64 bytes, output 32 bytes.
    check_sizes::<Blake2s256>(32, 64);
}

// ---- Behavioral compatibility, one test per digest ------------------

#[test]
fn sha2_behaves_like_a_supported_digest() {
    check_behavior::<sha2::Sha256>();
    check_behavior::<sha2::Sha512>();
    check_behavior::<sha2::Sha512_256>();
}

#[test]
fn sha3_behaves_like_a_supported_digest() {
    check_behavior::<Sha3_256>();
    check_behavior::<Sha3_512>();
}

#[test]
fn blake2_behaves_like_a_supported_digest() {
    check_behavior::<Blake2b512>();
    check_behavior::<Blake2s256>();
}

#[test]
fn ascon_hash256_behaves_like_a_supported_digest() {
    check_behavior::<ascon_hash256::AsconHash256>();
}

#[test]
fn bash_hash_behaves_like_a_supported_digest() {
    check_behavior::<bash_hash::BashHash256>();
}

#[test]
fn belt_hash_behaves_like_a_supported_digest() {
    check_behavior::<belt_hash::BeltHash>();
}

#[test]
fn fsb_behaves_like_a_supported_digest() {
    check_behavior::<fsb::Fsb256>();
}

#[test]
fn groestl_behaves_like_a_supported_digest() {
    check_behavior::<groestl::Groestl256>();
}

#[test]
fn jh_behaves_like_a_supported_digest() {
    check_behavior::<jh::Jh256>();
}

#[test]
fn kupyna_behaves_like_a_supported_digest() {
    check_behavior::<kupyna::Kupyna256>();
}

#[test]
fn ripemd_behaves_like_a_supported_digest() {
    check_behavior::<ripemd::Ripemd256>();
}

#[test]
fn shabal_behaves_like_a_supported_digest() {
    check_behavior::<shabal::Shabal256>();
}

#[test]
fn skein_behaves_like_a_supported_digest() {
    check_behavior::<skein::Skein512_512>();
}

#[test]
fn sm3_behaves_like_a_supported_digest() {
    check_behavior::<sm3::Sm3>();
}

#[test]
fn whirlpool_behaves_like_a_supported_digest() {
    check_behavior::<whirlpool::Whirlpool>();
}

// ---- Cross-algorithm domain separation ------------------------------

/// Hashes one fixed sequence with every supported digest.
macro_rules! all_outputs {
    ($($t:ty),+ $(,)?) => {{
        let mut outputs: Vec<Vec<u8>> = Vec::new();
        $(
            let mut hasher: SequenceHash<$t> = SequenceHash::new();
            hasher.add(b"shared").unwrap();
            outputs.push(hasher.result());
        )+
        outputs
    }};
}

#[test]
fn every_digest_produces_a_distinct_output() {
    // The same sequence through different underlying hashes must not
    // collide (domain separation by construction), regardless of output
    // size.
    let outputs = all_outputs!(
        sha2::Sha256,
        sha2::Sha512,
        sha2::Sha512_256,
        sha3::Sha3_256,
        sha3::Sha3_512,
        blake2::Blake2b512,
        blake2::Blake2s256,
        ascon_hash256::AsconHash256,
        bash_hash::BashHash256,
        belt_hash::BeltHash,
        fsb::Fsb256,
        groestl::Groestl256,
        jh::Jh256,
        kupyna::Kupyna256,
        ripemd::Ripemd256,
        shabal::Shabal256,
        skein::Skein512_512,
        sm3::Sm3,
        whirlpool::Whirlpool,
    );

    for (i, a) in outputs.iter().enumerate() {
        for b in outputs.iter().skip(i + 1) {
            assert_ne!(a, b);
        }
    }
}
