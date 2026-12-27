// SPDX-FileCopyrightText: 2026 Trail of Bits
// SPDX-FileCopyrightText: 2026 anhkhoakz
// SPDX-License-Identifier: Apache-2.0

/*!
Property-based tests for the public invariants of SequenceHash and
SequenceMAC, using `proptest`.

Official CCTV vectors pin down exact outputs; these tests pin down
the *relationships* between outputs (boundaries, customization,
reset, determinism) over arbitrary inputs.
*/

use proptest::prelude::*;
use sequencehash::{SequenceHash, SequenceMAC};

/// An arbitrary sequence of items (0 to 5 items, each 0 to 64 bytes).
fn items() -> impl Strategy<Value = Vec<Vec<u8>>> {
    prop::collection::vec(prop::collection::vec(any::<u8>(), 0..64), 0..6)
}

/// An arbitrary SequenceMAC key of 32 to 96 bytes.
fn mac_key() -> impl Strategy<Value = Vec<u8>> {
    prop::collection::vec(any::<u8>(), 32..96)
}

/// Two distinct customization strings.
fn distinct_customizers() -> impl Strategy<Value = (Vec<u8>, Vec<u8>)> {
    (
        prop::collection::vec(any::<u8>(), 0..64),
        prop::collection::vec(any::<u8>(), 0..64),
    )
        .prop_filter("customizers must differ", |(a, b)| a != b)
}

fn hash_all<H: digest::block_api::BlockSizeUser + Clone + digest::Digest>(
    items: &[Vec<u8>],
    customizer: &[u8],
) -> Vec<u8> {
    let mut hasher: SequenceHash<H> = SequenceHash::new();
    for item in items {
        hasher.add(item).unwrap();
    }
    hasher.result_with_customizer(customizer)
}

proptest! {
    /// The empty sequence is never the same input as one empty item.
    #[test]
    fn empty_sequence_differs_from_one_empty_item(
        customizer in prop::collection::vec(any::<u8>(), 0..64)
    ) {
        let empty_seq = SequenceHash::<sha2::Sha256>::new();

        let mut one_empty_item = SequenceHash::<sha2::Sha256>::new();
        one_empty_item.add(b"").unwrap();

        prop_assert_ne!(
            empty_seq.result_with_customizer(&customizer),
            one_empty_item.result_with_customizer(&customizer)
        );
    }

    /// Splitting the same bytes across items never equals hashing them
    /// as one item, for any split point.
    #[test]
    fn item_boundaries_affect_the_digest(
        data in prop::collection::vec(any::<u8>(), 0..128),
        split in any::<usize>()
    ) {
        let split = split % (data.len() + 1);

        let mut two_items = SequenceHash::<sha2::Sha256>::new();
        two_items.add(&data[..split]).unwrap();
        two_items.add(&data[split..]).unwrap();

        let mut one_item = SequenceHash::<sha2::Sha256>::new();
        one_item.add(&data).unwrap();

        prop_assert_ne!(two_items.result(), one_item.result());
    }

    /// Re-chunking the same bytes at a different boundary changes the
    /// digest: splitting at `s` never equals splitting at `s + 1`.
    #[test]
    fn different_chunkings_of_the_same_bytes_differ(
        data in prop::collection::vec(any::<u8>(), 3..96),
        split in any::<usize>()
    ) {
        let n = data.len();
        let s = 1 + split % (n - 2); // 1 ..= n - 2, so both splits are valid

        let mut first = SequenceHash::<sha2::Sha256>::new();
        first.add(&data[..s]).unwrap();
        first.add(&data[s..]).unwrap();

        let mut second = SequenceHash::<sha2::Sha256>::new();
        second.add(&data[..s + 1]).unwrap();
        second.add(&data[s + 1..]).unwrap();

        prop_assert_ne!(first.result(), second.result());
    }

    /// Distinct customization strings produce distinct digests.
    #[test]
    fn different_customizers_produce_different_outputs(
        items in items(),
        (custom_a, custom_b) in distinct_customizers()
    ) {
        prop_assert_ne!(
            hash_all::<sha2::Sha256>(&items, &custom_a),
            hash_all::<sha2::Sha256>(&items, &custom_b)
        );
    }

    /// `reset()` returns a hasher to fresh-instance behavior.
    #[test]
    fn reset_reproduces_fresh_instance(items in items()) {
        let mut hasher = SequenceHash::<sha2::Sha256>::new();
        for item in &items {
            hasher.add(item).unwrap();
        }
        let expected = hasher.result();

        // Scribble some more state, then reset.
        for item in &items {
            hasher.add(item).unwrap();
        }
        hasher.reset();
        prop_assert_eq!(hasher.result(), SequenceHash::<sha2::Sha256>::new().result());

        for item in &items {
            hasher.add(item).unwrap();
        }
        prop_assert_eq!(hasher.result(), expected);
    }

    /// `result()` never modifies the hasher: repeated calls agree, and
    /// the hasher keeps accepting items afterwards.
    #[test]
    fn result_is_repeatable(items in items()) {
        let mut hasher = SequenceHash::<sha2::Sha256>::new();
        for item in &items {
            hasher.add(item).unwrap();
        }

        let first = hasher.result();
        prop_assert_eq!(hasher.result(), first.clone());
        prop_assert_eq!(hasher.result_with_customizer(b""), first.clone());

        hasher.add(b"more").unwrap();
        prop_assert_ne!(hasher.result(), first);
    }

    /// SequenceMAC is deterministic: identical keys, items, and
    /// customizers always produce the same tag, `verify` accepts it,
    /// and a tag does not verify under a different customizer.
    #[test]
    fn sequence_mac_is_deterministic(
        key in mac_key(),
        items in items(),
        (custom_a, custom_b) in distinct_customizers()
    ) {
        let run = |customizer: &[u8]| {
            let mut mac = SequenceMAC::<sha2::Sha256>::new(&key).unwrap();
            for item in &items {
                mac.add(item).unwrap();
            }
            mac.result_with_customizer(customizer)
        };

        let tag = run(&custom_a);
        prop_assert_eq!(tag.clone(), run(&custom_a));

        let mut mac = SequenceMAC::<sha2::Sha256>::new(&key).unwrap();
        for item in &items {
            mac.add(item).unwrap();
        }
        prop_assert!(mac.verify_with_customizer(&custom_a, &tag).is_ok());
        prop_assert_eq!(
            mac.verify_with_customizer(&custom_b, &tag),
            Err(sequencehash::SequenceError::TagMismatch)
        );
    }

    /// Changing any single byte of any item changes the tag.
    #[test]
    fn mac_detects_modified_items(
        key in mac_key(),
        items in prop::collection::vec(prop::collection::vec(any::<u8>(), 1..32), 1..4),
        item_index in 0usize..4,
        byte_index in 0usize..32,
        xor in 1u8..=255
    ) {
        let item_index = item_index % items.len();
        let byte_index = byte_index % items[item_index].len();

        let tag_of = |items: &[Vec<u8>]| {
            let mut mac = SequenceMAC::<sha2::Sha256>::new(&key).unwrap();
            for item in items {
                mac.add(item).unwrap();
            }
            mac.result()
        };

        let original = tag_of(&items);

        let mut modified = items.clone();
        modified[item_index][byte_index] ^= xor;
        let forged = tag_of(&modified);

        prop_assert_ne!(original, forged.clone());
        let mut mac = SequenceMAC::<sha2::Sha256>::new(&key).unwrap();
        for item in &items {
            mac.add(item).unwrap();
        }
        prop_assert_eq!(mac.verify(&forged), Err(sequencehash::SequenceError::TagMismatch));
    }
}
