//! Winternitz One-Time Signature utilities.
//!
//! Provides traits that allow implementations of hash-based signature schemes to be built on top of
//! generic WOTS implementations. This allows schemes such as [`xmss`], [`lms`], and [`slh-dsa`] to
//! be implemented without having to re-implement WOTS themselves.
//!
//! [`xmss`]: https://docs.rs/xmss/latest/xmss/
//! [`lms`]: https://docs.rs/lms-signature/latest/lms_signature/
//! [`slh-dsa`]: https://docs.rs/slh-dsa/latest/slh_dsa/

use core::ops::{Mul, Sub};

use digest::{
    Digest, Output,
    array::{Array, ArraySize},
    common::{InnerIvInit, InnerUser, Iv},
    consts::{U1, U64},
    typenum::{IsLessOrEqual, True, Unsigned},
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

/// A Merkle scheme, initially at layer zero and index zero when constructed from its seed.
/// Operations leave the scheme at the last address used.
pub trait MerkleScheme: Scheme {
    /// The height of each tree in the scheme. The total height across all layers
    /// must fit in the 64-bit signature index.
    type Height: ArraySize + Mul<Self::Layers, Output: IsLessOrEqual<U64, Output = True>>;
    /// The number of layers in the scheme.
    type Layers: ArraySize + Sub<U1, Output: ArraySize>;

    /// Set the current layer of the scheme.
    ///
    /// The caller must ensure that `layer < Self::Layers::U8` to avoid unspecified behavior.
    fn layer(&mut self, layer: u8);

    /// For the current layer, set the leaf index of the scheme.
    ///
    /// The caller must ensure that `leaf < 2^Self::Height` to avoid unspecified behavior.
    fn leaf(&mut self, leaf: u32);

    /// Sets the full signature index across all layers.
    ///
    /// The caller must ensure that `index < 2^(Self::Height * Self::Layers)`.
    fn index(&mut self, index: u64);

    fn parent(
        &self,
        height: u8,
        index: u32,
        node: &Element<Self>,
        sibling: &Element<Self>,
    ) -> (Element<Self>, u32);
}

/// Reconstructs the top root from a node and signatures for consecutive upper layers.
///
/// Creates a scheme from `seed` and selects the full signature `index`, which must
/// be less than `2^(S::Height * S::Layers)`. Fewer signatures start reconstruction
/// above the bottom layer; an empty iterator returns `node` unchanged. The iterator
/// must contain at most `S::Layers` entries.
pub fn root<'a, S: MerkleScheme>(
    seed: &Iv<S>,
    index: u64,
    node: &Element<S>,
    signatures: impl ExactSizeIterator<Item = (&'a Signature<S>, &'a [Element<S>])>,
) -> Element<S> {
    let mut scheme = S::inner_iv_init(S::Inner::new(), seed);
    scheme.index(index);
    let base_layer = S::Layers::USIZE.saturating_sub(signatures.len());
    let mask = (1u64 << S::Height::USIZE) - 1;
    let mut node = node.clone();
    for (offset, (signature, authentication_path)) in signatures.enumerate() {
        let layer = base_layer + offset;
        scheme.layer(layer as u8);
        let mut index = ((index >> (layer * S::Height::USIZE)) & mask) as u32;
        let base_height = S::Height::USIZE.saturating_sub(authentication_path.len());
        node = scheme.verifying_key_from_signature(&node, signature);

        for (height, sibling) in authentication_path.iter().enumerate() {
            (node, index) = scheme.parent((base_height + height) as u8, index, &node, sibling);
        }
    }
    node
}

pub trait MessageDigest: Scheme {
    fn message_digest(
        &self,
        message: &[&[u8]],
        randomizer: &Element<Self>,
        root: &Element<Self>,
    ) -> Element<Self>;
}

/// Encode message digits followed by the checksum, most significant digit first.
pub fn encode<const W: u8>(message: &[u8], checksum_digits: usize) -> impl Iterator<Item = u8> {
    const { assert!(matches!(W, 1 | 2 | 4 | 8), "Invalid digit width") };
    let mask = u8::MAX >> (8 - W);
    let message_digits = message.len() * (8 / usize::from(W));
    let len = message_digits + checksum_digits;
    let mut checksum = 0u32;

    (0..len).map(move |iteration| {
        if iteration < message_digits {
            let bit = iteration * usize::from(W);
            let value = (message[bit / 8] >> (8 - usize::from(W) - bit % 8)) & mask;
            checksum += u32::from(mask - value);
            value
        } else {
            // Reading the significant checksum digits directly also accounts
            // for standards that left-align the checksum in a byte string.
            let shift = (len - 1 - iteration) * usize::from(W);
            (checksum >> shift).to_le_bytes()[0] & mask
        }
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
    use super::*;
    use digest::{FixedOutput, HashMarker, OutputSizeUser, Update, consts::U2};

    #[derive(Default)]
    struct TestDigest;

    impl OutputSizeUser for TestDigest {
        type OutputSize = U2;
    }

    impl HashMarker for TestDigest {}

    impl Update for TestDigest {
        fn update(&mut self, _: &[u8]) {
            unreachable!()
        }
    }

    impl FixedOutput for TestDigest {
        fn finalize_into(self, _: &mut Output<Self>) {
            unreachable!()
        }
    }

    struct TestScheme;

    impl InnerUser for TestScheme {
        type Inner = TestDigest;
    }

    impl digest::common::IvSizeUser for TestScheme {
        type IvSize = digest::consts::U0;
    }

    impl InnerIvInit for TestScheme {
        fn inner_iv_init(_: TestDigest, _: &Iv<Self>) -> Self {
            Self
        }
    }

    impl Scheme for TestScheme {
        type SignatureLength = U1;
        const W: u8 = 1;

        fn chain(&self, chain_index: u16, _: u8, _: &Element<Self>) -> Element<Self> {
            chain_index.to_be_bytes().into()
        }

        fn encode(_: &Element<Self>) -> impl Iterator<Item = u8> {
            core::iter::empty()
        }

        fn compress(&self, _: impl IntoIterator<Item = Element<Self>>) -> Element<Self> {
            unreachable!()
        }

        fn generate(&self, _: &Element<Self>) -> impl Iterator<Item = Element<Self>> {
            core::iter::empty()
        }
    }

    // Exercise the iterator directly so no signature-sized allocation is needed.
    fn chains(count: usize) -> impl Iterator<Item = Element<TestScheme>> {
        let elements = core::iter::repeat_with(|| (Element::<TestScheme>::default(), 0..1));
        kernel(elements.take(count), &TestScheme)
    }

    #[test]
    fn maximum_chain_index() {
        let count = usize::from(u16::MAX) + 1;
        assert_eq!(
            chains(count).last().expect("last chain").as_slice(),
            [0xff; 2]
        );
    }

    #[test]
    #[should_panic(expected = "chain index must fit in u16")]
    fn overflowing_chain_index() {
        let count = usize::from(u16::MAX) + 2;
        let _ = chains(count).last();
    }
}
