// SPDX-FileCopyrightText: 2026 Trail of Bits
// SPDX-FileCopyrightText: 2026 anhkhoakz
// SPDX-License-Identifier: Apache-2.0

/*!
The shared `SequenceFunction` construction behind
[`SequenceHash`](crate::SequenceHash) and [`SequenceMAC`](crate::SequenceMAC).
*/

use digest::{Digest, block_api::BlockSizeUser};
use zeroize::Zeroize;

use crate::SequenceError;
use crate::common;

/// Core state of one SequenceFunction instance.
///
/// Holds the running inner hash, the fixed outer hash prefix
/// (`K_O`), and the initial inner state used by [`Self::reset`].
#[derive(Clone)]
pub(crate) struct SequenceFunc<H> {
    /// Inner hash over `K_I || HeaderI || Encode(M_1) || ... || Encode(M_n)`.
    inner: H,
    /// Outer hash prefix over `K_O`; never mutated after construction,
    /// because the outer hash is only finalized in `result*`.
    outer: H,
    /// Snapshot of `inner` right after `K_I || HeaderI`, for `reset`.
    inner_init: H,
    /// Length of the key in bytes, committed to both headers.
    key_len: u128,
    /// Function indicator (`F_SEQHSH` or `F_SEQMAC`).
    func_id: u128,
    /// Number of items added so far (`n`).
    count: u128,
}

impl<H: BlockSizeUser + Clone + Digest> SequenceFunc<H> {
    /// `HeaderI(b, F, K) = Pad('SEQHSH_I' || EncodeMSBF(F) || EncodeMSBF(len(K)), b)`.
    fn inner_header(func_id: u128, key_len: u128) -> Vec<u8> {
        let block_size = H::block_size();

        let mut header =
            Vec::with_capacity(common::padded_len(common::INNER_HEADER_SIZE, block_size));

        header.extend_from_slice(common::INIT_INNER);
        header.extend_from_slice(&common::encode_int_msbf(func_id));
        header.extend_from_slice(&common::encode_int_msbf(key_len));
        common::pad(header, block_size)
    }

    /// `HeaderO(b, F, S, K) = Pad('SEQHSH_O' || EncodeMSBF(F) || EncodeMSBF(len(S)) || EncodeMSBF(len(K)), b)`.
    fn outer_header(&self, customizer: &[u8]) -> Vec<u8> {
        let block_size = H::block_size();

        let mut header =
            Vec::with_capacity(common::padded_len(common::INNER_HEADER_SIZE, block_size));

        header.extend_from_slice(common::INIT_OUTER);
        header.extend_from_slice(&common::encode_int_msbf(self.func_id));
        header.extend_from_slice(&common::encode_int_msbf(customizer.len() as u128));
        header.extend_from_slice(&common::encode_int_msbf(self.key_len));
        common::pad(header, block_size)
    }

    /// Initializes the inner and outer hash states for `func_id` and `key`.
    ///
    /// Derived key blocks are zeroized as soon as they have been absorbed.
    pub(crate) fn new(func_id: u128, key: &[u8]) -> Self {
        let key_len = key.len() as u128;

        // Inner hash: absorb K_I, then HeaderI.
        let mut inner = H::new();

        // Outer hash: absorb K_O. The rest of the outer input depends on the
        // customization string and is assembled in `result_with_customizer`.
        let mut outer = H::new();

        {
            let mut key_block = common::derive_value::<H>(key, common::TWEAK_KEY_INNER);

            inner.update(&key_block[..]);

            key_block[0] ^= common::TWEAK_KEY_INNER ^ common::TWEAK_KEY_OUTER;

            outer.update(&key_block[..]);
        }

        inner.update(Self::inner_header(func_id, key_len));

        Self {
            inner_init: inner.clone(),
            inner,
            outer,
            key_len,
            func_id,
            count: 0,
        }
    }

    /// Appends one item as `data || EncodeLSBF(len(data))` to the inner hash.
    ///
    /// Fails with [`SequenceError::TooManyItems`] when the sequence already
    /// holds the maximum of `2^128 - 1` items. On failure the state is left
    /// unchanged.
    pub(crate) fn add(&mut self, data: &[u8]) -> Result<(), SequenceError> {
        let next_count = self
            .count
            .checked_add(1)
            .ok_or(SequenceError::TooManyItems)?;

        self.inner.update(data);
        self.inner
            .update(common::encode_int_lsbf(data.len() as u128));

        self.count = next_count;
        Ok(())
    }

    /// Computes the final digest for the given customization string.
    ///
    /// Does not modify any stored state, so it may be called repeatedly and
    /// with different customization strings.
    pub(crate) fn result_with_customizer(&self, customizer: &[u8]) -> Vec<u8> {
        let mut inner_hash = self.inner.clone().finalize();

        let outer_header = self.outer_header(customizer);
        let customizer_block = common::derive_value::<H>(customizer, common::TWEAK_CUSTOMIZER);

        let mut outer = self.outer.clone();
        outer.update(&outer_header);
        outer.update(&customizer_block[..]);
        outer.update(common::encode_int_msbf(self.count));
        outer.update(common::encode_int_msbf(<H as Digest>::output_size() as u128));
        outer.update(&inner_hash);
        let output = outer.finalize().to_vec();

        // The inner hash commits to key material for SequenceMAC; wipe our
        // copy once it has been absorbed by the outer hash.
        inner_hash[..].zeroize();
        output
    }

    /// Computes the final digest with the empty customization string.
    pub(crate) fn result(&self) -> Vec<u8> {
        self.result_with_customizer(&[])
    }

    /// Restores the inner hash to `K_I || HeaderI` and resets the item count.
    ///
    /// The outer state never changes after construction and is not touched.
    pub(crate) fn reset(&mut self) {
        self.inner = self.inner_init.clone();
        self.count = 0;
    }

    /// Block size `b` of the underlying hash.
    pub(crate) fn block_size(&self) -> usize {
        H::block_size()
    }

    /// Output length `L` of the underlying hash, and of the digest.
    pub(crate) fn output_size(&self) -> usize {
        <H as Digest>::output_size()
    }

    /// Test-only access to the finalized inner hash (for known-answer tests).
    #[cfg(test)]
    pub(crate) fn inner_digest(&self) -> Vec<u8> {
        self.inner.clone().finalize().to_vec()
    }

    /// Test-only access to the inner header block (for known-answer tests).
    #[cfg(test)]
    pub(crate) fn inner_header_bytes(&self) -> Vec<u8> {
        Self::inner_header(self.func_id, self.key_len)
    }

    /// Test-only access to the outer header block (for known-answer tests).
    #[cfg(test)]
    pub(crate) fn outer_header_bytes(&self, customizer: &[u8]) -> Vec<u8> {
        self.outer_header(customizer)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use sha2::Sha256;

    use super::*;
    use crate::common::{FUNC_ID_SEQHSH, MIN_MAC_KEY_LEN};

    /// A failed `add` must leave the inner state and the count untouched.
    #[test]
    fn counter_overflow_leaves_state_unchanged() {
        let mut func: SequenceFunc<Sha256> = SequenceFunc::new(FUNC_ID_SEQHSH, &[]);
        func.count = u128::MAX;

        let before = func.inner_digest();
        let err = func.add(b"one more item").unwrap_err();

        assert_eq!(err, SequenceError::TooManyItems);
        assert_eq!(func.count, u128::MAX);
        assert_eq!(func.inner_digest(), before);
    }

    /// The item count reaching the maximum is observable through the result,
    /// and further items are rejected.
    #[test]
    fn accepts_up_to_max_items() {
        let mut func: SequenceFunc<Sha256> = SequenceFunc::new(FUNC_ID_SEQHSH, &[]);
        func.count = u128::MAX - 1;
        assert!(func.add(b"last").is_ok());
        assert_eq!(func.count, u128::MAX);
        assert!(func.add(b"too many").is_err());
    }

    /// `derive_value` follows the specification's `Derive` function.
    #[test]
    fn derive_value_matches_spec_examples() {
        // Derive('', SHA-256, 0x00) is one full block of zeroes.
        let d = common::derive_value::<Sha256>(&[], 0x00);
        assert_eq!(d.as_slice(), &[0u8; 64]);

        // Derive of exactly one block: padded, first byte XORed with 0xff.
        let w = [0x57u8; 64];
        let d = common::derive_value::<Sha256>(&w, 0xff);
        assert_eq!(d.len(), 64);
        assert_eq!(d[0], 0x57 ^ 0xff);
        assert_eq!(&d[1..], &[0x57; 63]);

        // Derive of a longer-than-block input: hashed, then padded, with
        // the tweak XORed into the first byte of the padded block.
        let w = [0x57u8; 65];
        let d = common::derive_value::<Sha256>(&w, 0x5a);
        let hashed = Sha256::digest(w);
        assert_eq!(d.len(), 64);
        assert_eq!(&d[1..32], &hashed[1..32]);
        assert_eq!(&d[32..], &[0u8; 32]);
        assert_eq!(d[0], hashed[0] ^ 0x5a);
    }

    /// Header blocks match `HeaderI` / `HeaderO` from the specification.
    #[test]
    fn header_blocks_match_spec_worked_example() {
        // SequenceHash worked example: F = 2, K empty.
        let func: SequenceFunc<Sha256> = SequenceFunc::new(FUNC_ID_SEQHSH, &[]);
        let expected_inner: [u8; 64] = [
            0x53, 0x45, 0x51, 0x48, 0x53, 0x48, 0x5f, 0x49, // 'SEQHSH_I'
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // F = 2
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, // len(K) = 0
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, // padding
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00,
        ];
        assert_eq!(func.inner_header_bytes(), expected_inner);

        let expected_outer: [u8; 64] = [
            0x53, 0x45, 0x51, 0x48, 0x53, 0x48, 0x5f, 0x4f, // 'SEQHSH_O'
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // F = 2
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, // len(S) = 0
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, // len(K) = 0
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, // padding
        ];
        assert_eq!(func.outer_header_bytes(&[]), expected_outer);
    }

    /// The MAC worked example from the specification uses a 32-byte key.
    #[test]
    fn min_mac_key_is_32() {
        assert_eq!(MIN_MAC_KEY_LEN, 32);
        let key = [0x27u8; 32];
        let func: SequenceFunc<Sha256> = SequenceFunc::new(crate::common::FUNC_ID_SEQMAC, &key);
        assert_eq!(func.key_len, 32);
    }

    // A failed `add` never modifies the state, for arbitrary payloads.
    proptest::proptest! {
        #[test]
        fn failed_add_never_modifies_state(
            data in proptest::collection::vec(any::<u8>(), 0..256)
        ) {
            let mut func: SequenceFunc<Sha256> = SequenceFunc::new(FUNC_ID_SEQHSH, &[]);
            func.count = u128::MAX;

            let before = func.inner_digest();
            prop_assert_eq!(func.add(&data).unwrap_err(), SequenceError::TooManyItems);
            prop_assert_eq!(func.count, u128::MAX);
            prop_assert_eq!(func.inner_digest(), before);

            // The finalization inputs are unchanged as well.
            prop_assert_eq!(func.result(), {
                let mut reference: SequenceFunc<Sha256> = SequenceFunc::new(FUNC_ID_SEQHSH, &[]);
                reference.count = u128::MAX;
                reference.result()
            });
        }
    }
}
