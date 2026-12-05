//! Winternitz One-Time Signature utilities.
//!
//! Provides traits that allow implementations of hash-based signature schemes to be built on top of
//! generic WOTS implementations. This allows schemes such as [`xmss`], [`lms`], and [`slh-dsa`] to
//! be implemented without having to re-implement WOTS themselves.
//!
//! [`xmss`]: https://docs.rs/xmss/latest/xmss/
//! [`lms`]: https://docs.rs/lms-signature/latest/lms_signature/
//! [`slh-dsa`]: https://docs.rs/slh-dsa/latest/slh_dsa/

use digest::{
    Digest, Output,
    array::{Array, ArraySize},
    common::{InnerIvInit, InnerUser},
};

/// A message, key, or chain element of a WOTS scheme.
pub type Element<S> = Output<<S as InnerUser>::Inner>;

/// Winternitz one time signature.
pub type Signature<S> = Array<Element<S>, <S as Scheme>::SignatureLength>;

/// A WOTS scheme initialized with a digest and its public seed.
pub trait Scheme: InnerIvInit<Inner: Digest> {
    /// The number of bits in a message digit (1, 2, 4, or 8).
    const W: u8;

    /// The number of chain elements in a signature, at most 65,536.
    type SignatureLength: ArraySize;

    /// The chain function of the WOTS scheme. It takes a chain index, a hash index, and an input
    /// element, and returns the output of the chain function.
    fn chain(&self, chain_index: u16, hash_index: u8, element: &Element<Self>) -> Element<Self>;

    /// Encodes a message into a sequence of digits. Each digit is in the range `0..2^W`.
    ///
    /// The encoding's digits must sum to a constant for the scheme to be sound.
    fn encode(message: &Element<Self>) -> impl Iterator<Item = u8>;

    /// Compresses a sequence of elements into a single element. Compression is used to compute the
    /// verifying key from the signature from the last chain element of each chain.
    fn compress(&self, elements: impl IntoIterator<Item = Element<Self>>) -> Element<Self>;

    /// Generates elements from a key. The generated elements are used as the first elements of each
    /// chain.
    fn generate(&self, key: &Element<Self>) -> impl Iterator<Item = Element<Self>>;

    /// Sign a pre-hashed message with a signing key.
    fn sign(&self, key: &Element<Self>, message: &Element<Self>) -> Signature<Self> {
        kernel::<Self>(
            self.generate(key)
                .zip(Self::encode(message).map(|end| 0..end)),
            self,
        )
        .collect()
    }

    /// Verify the signature of a pre-hashed message with a verifying key.
    fn verifying_key_from_signature(
        &self,
        message: &Element<Self>,
        signature: &Signature<Self>,
    ) -> Element<Self> {
        let end = u8::MAX >> (8 - Self::W);
        self.compress(kernel::<Self>(
            signature
                .iter()
                .cloned()
                .zip(Self::encode(message).map(|digit| digit..end)),
            self,
        ))
    }

    /// Compute the verifying key derived from a signing key.
    fn verifying_key(&self, key: &Element<Self>) -> Element<Self> {
        let end = u8::MAX >> (8 - Self::W);
        self.compress(kernel::<Self>(
            self.generate(key).zip(core::iter::repeat(0..end)),
            self,
        ))
    }
}

const fn digit_mask<const W: u8>() -> u8 {
    const { assert!(matches!(W, 1 | 2 | 4 | 8), "Invalid digit width") };
    u8::MAX >> (8 - W)
}

/// Encodes the message into digits, most significant digit first within each byte.
#[allow(clippy::integer_division_remainder_used)] // Function does not handle secrets.
pub fn encode<const W: u8>(message: &[u8]) -> impl Iterator<Item = u8> {
    let mask = digit_mask::<W>();
    message.iter().flat_map(move |&byte| {
        (0..8 / W)
            .rev()
            .map(move |position| (byte >> (position * W)) & mask)
    })
}

/// Encodes the message digits, followed by the requested number of checksum digits.
/// 
/// The checksum is accumulated as each message digit is yielded and must fit in `u32`.
/// Its digits are emitted most significant first, with leading zeros as needed.
/// If the count is too small, only the least significant digits are emitted.
#[allow(clippy::integer_division_remainder_used)] // Function does not handle secrets.
pub fn encode_with_checksum<const W: u8>(
    message: &[u8],
    checksum_digits: usize,
) -> impl Iterator<Item = u8> {
    let mask = digit_mask::<W>();
    let width = usize::from(W);
    let mut digits = encode::<W>(message).fuse();
    let mut checksum_positions = (0..checksum_digits).rev();
    let mut sum = 0u32;

    core::iter::from_fn(move || match digits.next() {
        Some(digit) => {
            sum += u32::from(mask - digit);
            Some(digit)
        }
        None => checksum_positions.next().map(|position| {
            if position < 32 / width {
                (sum >> (position * width)).to_le_bytes()[0] & mask
            } else {
                0
            }
        }),
    })
}

/// Iterates over elements and the range of chain indices at which the chain function should be
/// applied.
fn kernel<S: Scheme>(
    elements: impl IntoIterator<Item = (Element<S>, core::ops::Range<u8>)>,
    s: &S,
) -> impl Iterator<Item = Element<S>> {
    elements
        .into_iter()
        .enumerate()
        .map(|(i, (mut element, hash_indices))| {
            let i = u16::try_from(i).expect("chain index must fit in u16");
            hash_indices.for_each(|j| {
                element = s.chain(i, j, &element);
            });
            element
        })
}

#[cfg(test)]
mod tests {
    use super::{encode, encode_with_checksum};

    #[test]
    fn encodes_with_and_without_checksum() {
        assert!(encode::<4>(&[0x12]).eq([1, 2]));
        assert!(encode_with_checksum::<4>(&[0x12], 3).eq([1, 2, 0, 1, 11]));
    }
}
