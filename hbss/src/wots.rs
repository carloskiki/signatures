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
    ops::Mul,
};

use digest::{
    Digest, Output,
    array::{Array, ArraySize},
    consts::U64,
    typenum::{IsLessOrEqual, True, Unsigned},
};

#[cfg(feature = "spki")]
use spki::{
    AlgorithmIdentifier, AssociatedAlgorithmIdentifier, Error as KeyError, Result as KeyResult,
    SignatureAlgorithmIdentifier, SubjectPublicKeyInfoRef,
    der::{self, EncodeValue, Tagged, Writer},
};

#[cfg(all(feature = "spki", feature = "alloc"))]
use {
    alloc::vec::Vec,
    spki::{
        Document, DynAssociatedAlgorithmIdentifier, EncodePublicKey, SubjectPublicKeyInfo,
        der::asn1::BitStringRef,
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

    /// The number of bits in a message digit (commonly 4 or 8).
    const W: u32;

    /// The number of chain elements in a signature.
    type SignatureLength: ArraySize;

    /// The seed from which the scheme is derived.
    type Seed;

    /// The chain function of the WOTS scheme. It takes a chain index, a hash index, and an input
    /// element, and returns the output of the chain function.
    fn chain(&self, chain_index: u32, hash_index: u32, element: &Element<Self>) -> Element<Self>;

    /// Encodes a message into a sequence of digits. Each digit is in the range `0..2^W`.
    ///
    /// The encoding's digits must sum to a constant for the scheme to be sound.
    fn encode(message: &Element<Self>) -> impl Iterator<Item = u32>;

    /// Compresses a sequence of elements into a single element. Compression is used to compute the
    /// verifying key from the signature from the last chain element of each chain.
    fn compress(&self, elements: impl IntoIterator<Item = Element<Self>>) -> Element<Self>;

    /// Generates elements from a key. The generated elements are used as the first elements of each
    /// chain.
    fn generate(&self, key: &Element<Self>) -> impl Iterator<Item = Element<Self>>;

    /// Writes the scheme-specific public key encoding used by SPKI.
    #[cfg(all(feature = "spki", feature = "alloc"))]
    fn encode_key(key: &VerifyingKey<Self>, writer: &mut impl Writer) -> der::Result<()>;

    /// Decodes a scheme-specific public key, returning `None` for malformed input.
    #[cfg(feature = "spki")]
    fn decode_key(bytes: &[u8]) -> Option<VerifyingKey<Self>>;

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
        self.compress(kernel::<Self>(
            signature
                .iter()
                .cloned()
                .zip(Self::encode(message).map(|digit| digit..(1 << Self::W) - 1)),
            self,
        ))
    }

    /// Compute the verifying key derived from a signing key.
    fn verifying_key(&self, key: &Element<Self>) -> Element<Self> {
        self.compress(kernel::<Self>(
            self.generate(key)
                .zip(core::iter::repeat(0..(1 << Self::W) - 1)),
            self,
        ))
    }
}

pub trait MerkleScheme: Scheme {
    /// The height of each tree in the scheme. The total height across all layers
    /// must fit in the 64-bit signature index.
    type Height: ArraySize + Mul<Self::Layers, Output: IsLessOrEqual<U64, Output = True>>;
    /// The number of layers in the scheme.
    type Layers: ArraySize;

    /// Set the current layer of the scheme.
    ///
    /// The caller must ensure that `layer < Self::Layers::U8` to avoid unspecified behavior.
    fn layer(&mut self, layer: u8);

    /// For the current layer, set the leaf index of the scheme.
    ///
    /// The caller must ensure that `leaf < 2^Self::Height::U32` to avoid unspecified behavior.
    fn leaf(&mut self, leaf: u32);

    /// Return the current index.
    ///
    /// In multi-tree schemes this index covers the full position across all trees.
    fn index(&mut self) -> &mut u64;

    fn parent(
        &self,
        height: u8,
        index: u32,
        node: &Element<Self>,
        sibling: &Element<Self>,
    ) -> (Element<Self>, u32);

    /// Reconstructs the top root from a node and signatures for consecutive upper layers.
    /// Fewer signatures start reconstruction above the bottom layer; an empty iterator
    /// returns `node` unchanged. The iterator must contain at most `Self::Layers` entries.
    fn root<'a>(
        &mut self,
        node: &Element<Self>,
        signatures: impl ExactSizeIterator<Item = (&'a Signature<Self>, &'a [Element<Self>])>,
    ) -> Element<Self>
    where
        Self::Height: Unsigned,
    {
        let index = *self.index();
        let base_layer = Self::Layers::USIZE.saturating_sub(signatures.len());
        let mut node = node.clone();
        for (offset, (signature, authentication_path)) in signatures.enumerate() {
            let layer = base_layer + offset;
            self.layer(layer as u8);
            let base_height = Self::Height::USIZE.saturating_sub(authentication_path.len());
            node = Scheme::verifying_key_from_signature(self, &node, signature);
            let mask = (1u64 << Self::Height::USIZE) - 1;
            let mut index = ((index >> (layer * Self::Height::USIZE)) & mask) as u32;

            for (height, sibling) in authentication_path.iter().enumerate() {
                (node, index) = self.parent((base_height + height) as u8, index, &node, sibling);
            }
        }
        node
    }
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
pub fn encode<const W: u32>(message: &[u8], checksum_digits: usize) -> impl Iterator<Item = u32> {
    const { assert!(matches!(W, 1 | 2 | 4 | 8), "Invalid digit width") };
    let mask = (1 << W) - 1;
    let message_digits = message.len() * (8 / W as usize);
    let len = message_digits + checksum_digits;
    let mut checksum = 0u32;

    (0..len).map(move |iteration| {
        if iteration < message_digits {
            let bit = iteration * W as usize;
            let value = (u32::from(message[bit / 8]) >> (8 - W as usize - bit % 8)) & mask;
            checksum += mask - value;
            value
        } else {
            // Reading the significant checksum digits directly also accounts
            // for standards that left-align the checksum in a byte string.
            let shift = (len - 1 - iteration) * W as usize;
            (checksum >> shift) & mask
        }
    })
}

/// Iterates over elements and the range of chain indices at which the chain function should be
/// applied.
fn kernel<S: Scheme>(
    elements: impl IntoIterator<Item = (Element<S>, core::ops::Range<u32>)>,
    s: &S,
) -> impl Iterator<Item = Element<S>> {
    elements
        .into_iter()
        .enumerate()
        .map(|(i, (mut element, hash_indices))| {
            let i = i
                .try_into()
                .expect("elements should be shorter than `u32::MAX`");
            hash_indices.for_each(|j| {
                element = s.chain(i, j, &element);
            });
            element
        })
}

/// The verifying key for a WOTS scheme.
pub struct VerifyingKey<S: Scheme> {
    /// The root of the WOTS tree.
    pub root: Element<S>,
    /// The public seed from which all digests are derived.
    pub seed: S::Seed,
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
impl<S: Scheme + AssociatedAlgorithmIdentifier> SignatureAlgorithmIdentifier for VerifyingKey<S> {
    type Params = S::Params;

    const SIGNATURE_ALGORITHM_IDENTIFIER: AlgorithmIdentifier<Self::Params> =
        S::ALGORITHM_IDENTIFIER;
}

#[cfg(feature = "spki")]
impl<S: Scheme + AssociatedAlgorithmIdentifier> TryFrom<SubjectPublicKeyInfoRef<'_>>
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

        info.algorithm
            .assert_algorithm_oid(S::ALGORITHM_IDENTIFIER.oid)?;
        match (
            S::ALGORITHM_IDENTIFIER.parameters,
            info.algorithm.parameters,
        ) {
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

        let bytes = info
            .subject_public_key
            .as_bytes()
            .ok_or(KeyError::KeyMalformed)?;
        S::decode_key(bytes).ok_or(KeyError::KeyMalformed)
    }
}

#[cfg(all(feature = "spki", feature = "alloc"))]
impl<S: Scheme + AssociatedAlgorithmIdentifier> EncodePublicKey for VerifyingKey<S> {
    fn to_public_key_der(&self) -> KeyResult<Document> {
        struct KeyWriter(Vec<u8>);

        impl Writer for KeyWriter {
            fn write(&mut self, bytes: &[u8]) -> der::Result<()> {
                self.0.extend_from_slice(bytes);
                Ok(())
            }
        }

        let mut writer = KeyWriter(Vec::new());
        S::encode_key(self, &mut writer)?;
        SubjectPublicKeyInfo {
            algorithm: self.algorithm_identifier()?,
            subject_public_key: BitStringRef::new(0, &writer.0)?,
        }
        .try_into()
    }
}
