// SPDX-FileCopyrightText: 2026 Trail of Bits
// SPDX-FileCopyrightText: 2026 anhkhoakz
// SPDX-License-Identifier: Apache-2.0

/*!
Encoding, padding, and key-derivation helpers shared by
[`SequenceHash`](crate::SequenceHash) and [`SequenceMAC`](crate::SequenceMAC).

The constants and functions in this module implement the `EncodeMSBF`,
`EncodeLSBF`, `Encode`, `Pad`, and `Derive` helpers of the
[C2SP SequenceHash specification](https://c2sp.org/sequencehash).
*/

use digest::{Digest, block_api::BlockSizeUser};
use zeroize::{Zeroize, Zeroizing};

/// Function indicator for [`SequenceMAC`](crate::SequenceMAC) (`F_SEQMAC = 1`).
pub(crate) const FUNC_ID_SEQMAC: u128 = 1;

/// Function indicator for [`SequenceHash`](crate::SequenceHash) (`F_SEQHSH = 2`).
pub(crate) const FUNC_ID_SEQHSH: u128 = 2;

/// Tweak byte XORed into the derived inner key block (`0x55`).
pub(crate) const TWEAK_KEY_INNER: u8 = 0x55;

/// Tweak byte XORed into the derived outer key block (`0xaa`).
pub(crate) const TWEAK_KEY_OUTER: u8 = 0xaa;

/// Tweak byte XORed into the derived customizer block (`0x00`).
pub(crate) const TWEAK_CUSTOMIZER: u8 = 0x00;

/// Domain separator prefix of the inner header block.
pub(crate) const INIT_INNER: &[u8] = b"SEQHSH_I";

/// Domain separator prefix of the outer header block.
pub(crate) const INIT_OUTER: &[u8] = b"SEQHSH_O";

/// Length of the unpadded inner header (8 + 16 + 16 bytes).
pub(crate) const INNER_HEADER_SIZE: usize = 40;

/// Minimum SequenceMAC key length in bytes, required by the specification.
pub const MIN_MAC_KEY_LEN: usize = 32;

/// `EncodeMSBF`: encodes `x` as a 16-byte, most-significant-byte-first integer.
pub(crate) fn encode_int_msbf(x: u128) -> [u8; 16] {
    x.to_be_bytes()
}

/// `EncodeLSBF`: encodes `x` as a 16-byte, least-significant-byte-first integer.
pub(crate) fn encode_int_lsbf(x: u128) -> [u8; 16] {
    x.to_le_bytes()
}

/// Returns the smallest positive multiple of `block_size` that can hold `len` bytes.
///
/// An empty input requires one full block. A length that is already
/// block-aligned remains unchanged.
///
/// # Panics
///
/// Panics if `block_size` is zero. The caller must ensure that the
/// padded length is representable as `usize`.
pub(crate) fn padded_len(len: usize, block_size: usize) -> usize {
    len.div_ceil(block_size).max(1) * block_size
}

/// `Pad`: zero-pads `data` on the right to a positive multiple of `block_size`.
///
/// The empty input is padded to one full block of zeroes, and input that is
/// already a non-empty multiple of `block_size` is returned unchanged.
pub(crate) fn pad(mut data: Vec<u8>, block_size: usize) -> Vec<u8> {
    let target = padded_len(data.len(), block_size);

    data.reserve(target - data.len());
    data.resize(target, 0);

    data
}

/// `Derive`: turns `value` into a padded key or customizer block.
///
/// Inputs no longer than the hash block size are zero-padded to the block
/// size; longer inputs are hashed first and then padded. The first byte of
/// the result is XORed with `tweak`.
///
/// The returned buffer is [`Zeroizing`](zeroize::Zeroizing) so that derived
/// key material is wiped when it goes out of scope.
pub(crate) fn derive_value<H: BlockSizeUser + Digest>(
    value: &[u8],
    tweak: u8,
) -> Zeroizing<Vec<u8>> {
    let block_size = H::block_size();

    let derived_len = if value.len() > block_size {
        <H as Digest>::output_size()
    } else {
        value.len()
    };

    let target = derived_len.div_ceil(block_size).max(1) * block_size;

    let mut derived = Zeroizing::new(Vec::with_capacity(target));

    if value.len() > block_size {
        let mut hashed = H::digest(value);

        derived.extend_from_slice(&hashed);
        hashed[..].zeroize();
    } else {
        derived.extend_from_slice(value);
    }

    derived.resize(target, 0);
    derived[0] ^= tweak;

    derived
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use sha2::Sha256;

    use super::*;

    // `Pad` always produces a positive block-aligned buffer that
    // preserves its input as a prefix.
    proptest::proptest! {
        #[test]
        fn pad_produces_positive_block_multiple_preserving_input(
            data in proptest::collection::vec(any::<u8>(), 0..300),
            block_size in 1usize..=256
        ) {
            let padded = pad(data.clone(), block_size);

            prop_assert!(!padded.is_empty());
            prop_assert_eq!(padded.len() % block_size, 0);
            prop_assert!(padded.len() >= data.len());
            prop_assert_eq!(&padded[..data.len()], &data[..]);
            prop_assert!(padded[data.len()..].iter().all(|&b| b == 0));
        }
    }

    // `Derive` returns exactly one block (or a positive multiple),
    // applies the tweak to the first byte, and hashes inputs longer
    // than the block size.
    proptest::proptest! {
        #[test]
        fn derive_value_is_block_aligned_and_applies_tweak(
            value in proptest::collection::vec(any::<u8>(), 0..400),
            tweak in any::<u8>()
        ) {
            let block_size = <Sha256 as BlockSizeUser>::block_size();
            let derived = derive_value::<Sha256>(&value, tweak);

            prop_assert!(!derived.is_empty());
            prop_assert_eq!(derived.len() % block_size, 0);

            if value.len() > block_size {
                // Long inputs are hashed first: after the tweaked first
                // byte, the rest matches the hash padded to a block.
                let hashed = Sha256::digest(&value);
                prop_assert_eq!(derived.len(), block_size);
                prop_assert_eq!(derived[0], hashed[0] ^ tweak);
                prop_assert_eq!(&derived[1..hashed.len()], &hashed[1..]);
                prop_assert!(derived[hashed.len()..].iter().all(|&b| b == 0));
            } else {
                // Short inputs are zero-padded verbatim, with only the
                // first byte XORed by the tweak.
                prop_assert_eq!(derived.len(), block_size);
                prop_assert_eq!(derived[0], value.first().copied().unwrap_or(0) ^ tweak);
                if let Some(rest) = value.get(1..) {
                    prop_assert_eq!(&derived[1..value.len()], rest);
                }
                // The zero tail starts after the input (and after the
                // tweaked first byte when the input is empty).
                prop_assert!(derived[value.len().max(1)..].iter().all(|&b| b == 0));
            }
        }
    }

    // `EncodeMSBF` / `EncodeLSBF` are fixed-width round-trips.
    proptest::proptest! {
        #[test]
        fn integer_encodings_roundtrip(x in any::<u128>()) {
            let msbf = encode_int_msbf(x);
            let lsbf = encode_int_lsbf(x);

            prop_assert_eq!(msbf.len(), 16);
            prop_assert_eq!(lsbf.len(), 16);
            prop_assert_eq!(u128::from_be_bytes(msbf), x);
            prop_assert_eq!(u128::from_le_bytes(lsbf), x);

            // The two encodings are byte-reversals of each other.
            prop_assert_eq!(msbf, {
                let mut reversed = lsbf;
                reversed.reverse();
                reversed
            });
        }
    }
}
