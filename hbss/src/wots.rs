//! Winternitz One-Time Signature utilities.
//!
//! Provides traits that allow implementations of hash-based signature schemes to be built on top of
//! generic WOTS implementations. This allows schemes such as [`xmss`], [`lms`], and [`slh-dsa`] to
//! be implemented without having to re-implement WOTS themselves.
//!
//! [`xmss`]: https://docs.rs/xmss/latest/xmss/
//! [`lms`]: https://docs.rs/lms-signature/latest/lms_signature/
//! [`slh-dsa`]: https://docs.rs/slh-dsa/latest/slh_dsa/

use core::{
    cmp::Ordering,
    fmt::Debug,
    hash::{Hash, Hasher},
    ops::{Mul, Sub},
};

use digest::{
    Digest, Output,
    array::{Array, ArraySize},
    consts::{U1, U64},
    typenum::{IsLessOrEqual, True, Unsigned},
};

#[cfg(feature = "spki")]
use crate::Spki;

#[cfg(feature = "spki")]
use spki::{
    AlgorithmIdentifier, AssociatedAlgorithmIdentifier, Error as KeyError, Result as KeyResult,
    SubjectPublicKeyInfoRef,
    der::{self, EncodeValue, Tagged, Writer},
};

#[cfg(all(feature = "spki", feature = "alloc"))]
use {
    alloc::vec,
    spki::{
        Document, DynAssociatedAlgorithmIdentifier, EncodePublicKey,
        der::{Encode, FixedTag, Header, Length, SliceWriter, Tag},
    },
};

/// A message, key, or chain element of a WOTS scheme.
pub type Element<S> = Output<<S as Scheme>::Digest>;

/// Winternitz one time signature.
pub type Signature<S> = Array<Element<S>, <S as Scheme>::SignatureLength>;

/// A WOTS scheme.
pub trait Scheme: Sized + for<'a> From<&'a Self::Seed> {
    /// Digest whose output is used for messages, keys, and chain elements.
    type Digest: Digest;

    /// The number of bits in a message digit (1, 2, 4, or 8).
    const W: u8;

    /// The number of chain elements in a signature, at most 65,536.
    type SignatureLength: ArraySize;

    /// The seed from which the scheme is derived.
    type Seed;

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
    seed: &S::Seed,
    index: u64,
    node: &Element<S>,
    signatures: impl ExactSizeIterator<Item = (&'a Signature<S>, &'a [Element<S>])>,
) -> Element<S> {
    let mut scheme = S::from(seed);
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

/// The verifying key for a WOTS scheme.
#[repr(C)]
pub struct VerifyingKey<S: Scheme> {
    /// The public seed from which all digests are derived.
    pub seed: S::Seed,
    /// The root of the WOTS tree.
    pub root: Element<S>,
}

impl<S: Scheme<Seed: Clone>> Clone for VerifyingKey<S> {
    fn clone(&self) -> Self {
        Self {
            root: self.root.clone(),
            seed: self.seed.clone(),
        }
    }
}

impl<S> Copy for VerifyingKey<S>
where
    S: Scheme<Seed: Copy>,
    Element<S>: Copy,
{
}

impl<S: Scheme<Seed: Debug>> Debug for VerifyingKey<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VerifyingKey")
            .field("root", &self.root)
            .field("seed", &self.seed)
            .finish()
    }
}

impl<S: Scheme<Seed: PartialEq>> PartialEq for VerifyingKey<S> {
    fn eq(&self, other: &Self) -> bool {
        self.root == other.root && self.seed == other.seed
    }
}

impl<S: Scheme<Seed: Eq>> Eq for VerifyingKey<S> {}

impl<S: Scheme<Seed: PartialOrd>> PartialOrd for VerifyingKey<S> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        match self.root.cmp(&other.root) {
            Ordering::Equal => self.seed.partial_cmp(&other.seed),
            ordering => Some(ordering),
        }
    }
}

impl<S: Scheme<Seed: Ord>> Ord for VerifyingKey<S> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.root
            .cmp(&other.root)
            .then_with(|| self.seed.cmp(&other.seed))
    }
}

impl<S: Scheme<Seed: Hash>> Hash for VerifyingKey<S> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.root.hash(state);
        self.seed.hash(state);
    }
}

#[cfg(feature = "spki")]
impl<S: Scheme + AssociatedAlgorithmIdentifier> AssociatedAlgorithmIdentifier for VerifyingKey<S> {
    type Params = S::Params;

    const ALGORITHM_IDENTIFIER: AlgorithmIdentifier<Self::Params> = S::ALGORITHM_IDENTIFIER;
}

#[cfg(feature = "spki")]
impl<S: Spki + AssociatedAlgorithmIdentifier> TryFrom<SubjectPublicKeyInfoRef<'_>>
    for VerifyingKey<S>
{
    type Error = KeyError;

    fn try_from(info: SubjectPublicKeyInfoRef<'_>) -> KeyResult<Self> {
        struct ParameterWriter<'a>(&'a [u8]);

        impl Writer for ParameterWriter<'_> {
            fn write(&mut self, bytes: &[u8]) -> der::Result<()> {
                self.0 = self.0.strip_prefix(bytes).ok_or(der::ErrorKind::Failed)?;
                Ok(())
            }
        }

        let expected = S::ALGORITHM_IDENTIFIER;
        info.algorithm.assert_algorithm_oid(expected.oid)?;
        match (expected.parameters, info.algorithm.parameters) {
            (None, None) => {}
            (Some(expected), Some(actual)) if expected.tag() == actual.tag() => {
                let mut writer = ParameterWriter(actual.value());
                expected
                    .encode_value(&mut writer)
                    .map_err(|_| KeyError::KeyMalformed)?;
                if !writer.0.is_empty() {
                    return Err(KeyError::KeyMalformed);
                }
            }
            _ => return Err(KeyError::KeyMalformed),
        }

        S::decode_key(info.subject_public_key).ok_or(KeyError::KeyMalformed)
    }
}

#[cfg(all(feature = "spki", feature = "alloc"))]
impl<S: Spki> FixedTag for VerifyingKey<S> {
    const TAG: Tag = Tag::BitString;
}

#[cfg(all(feature = "spki", feature = "alloc"))]
impl<S: Spki> EncodeValue for VerifyingKey<S> {
    fn value_len(&self) -> der::Result<Length> {
        S::key_len(self) + Length::ONE
    }

    fn encode_value(&self, writer: &mut impl Writer) -> der::Result<()> {
        writer.write_byte(0)?;
        S::encode_key(self, writer)
    }
}

#[cfg(all(feature = "spki", feature = "alloc"))]
impl<S: Spki + AssociatedAlgorithmIdentifier> EncodePublicKey for VerifyingKey<S> {
    fn to_public_key_der(&self) -> KeyResult<Document> {
        let algorithm = self.algorithm_identifier()?;
        let value_len = (algorithm.encoded_len()? + self.encoded_len()?)?;
        let mut bytes = vec![0; usize::try_from(value_len.for_tlv(Tag::Sequence)?)?];
        let mut writer = SliceWriter::new(&mut bytes);
        Header::new(Tag::Sequence, value_len).encode(&mut writer)?;
        algorithm.encode(&mut writer)?;
        self.encode(&mut writer)?;
        let written = writer.finish()?.len();
        bytes.truncate(written);
        Ok(Document::try_from(bytes)?)
    }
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

    impl From<&()> for TestScheme {
        fn from(_: &()) -> Self {
            Self
        }
    }

    impl Scheme for TestScheme {
        type Digest = TestDigest;
        type Seed = ();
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
