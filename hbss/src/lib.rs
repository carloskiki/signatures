//! Winternitz One-Time Signature Scheme (WOTS) implementations.
//!
//! These implementations are the building block of hash-based signature schemes presented in the
//! following standards:
//! * [RFC 8391](https://www.rfc-editor.org/info/rfc8391/) XMSS: eXtended Merkle Signature Scheme.
//! * [RFC 8554](https://www.rfc-editor.org/info/rfc8554/) Leighton-Micali Hash-Based Signatures
//! * [SP 800-208](https://csrc.nist.gov/pubs/sp/800/208/final) Recommendation for RFC 8391 and RFC
//!   8554 parameter sets.
//! * [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) Stateless Hash-Based Digital Signature Standard.
//!
//! The implementations are not intended to be used directly.
use digest::{
    Digest, FixedOutput, HashMarker, Output, OutputSizeUser, Update,
    array::{Array, ArraySize},
    typenum::{IsLessOrEqual, True},
};

/// Implementation defined in `RFC 8391`.
#[cfg(feature = "rfc8391")]
pub mod rfc8391;

/// Implementation defined in `RFC 8554`.
#[cfg(feature = "rfc8554")]
pub mod rfc8554;

/// Refinement of the WOTS schemes defined in `RFC 8391` and `RFC 8554`, supporting the parameter
/// sets defined in `SP 800-208`.
#[cfg(feature = "sp800-208")]
pub mod sp800_208;

/// Implementation defined in `FIPS 205`.
#[cfg(feature = "fips205")]
pub mod fips205;

pub mod storage;

#[cfg(all(
    test,
    any(feature = "rfc8391", feature = "rfc8554", feature = "fips205")
))]
mod tests;

/// A message, key, or chain element of a WOTS scheme.
pub type Element<S> = Output<<S as Scheme>::Digest>;

/// A fixed-size WOTS signature.
pub type Signature<S> = Array<Element<S>, <S as Scheme>::SignatureLength>;

/// A WOTS scheme.
pub trait Scheme: Sized {
    /// Digest whose output is used for messages, keys, and chain elements.
    type Digest: Digest;

    /// The number of bits in a message digit (1, 2, 4, or 8).
    const W: u32;

    /// The number of chain elements in a signature.
    type SignatureLength: ArraySize;

    /// The chain function of the WOTS scheme. It takes a chain index, a hash index, and an input
    /// element, and returns the output of the chain function.
    fn chain(&self, chain_index: u32, hash_index: u32, element: &Element<Self>) -> Element<Self>;

    /// Encodes a message into a sequence of digits. Each digit is in the range `0..2^W`.
    fn encode(message: &Element<Self>) -> impl Iterator<Item = u32>;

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
                .zip(std::iter::repeat(0..(1 << Self::W) - 1)),
            self,
        ))
    }
}

pub trait MerkleScheme: Scheme {
    fn parent(
        &self,
        height: u8,
        depth: u8,
        index: u32,
        node: &Element<Self>,
        sibling: &Element<Self>,
    ) -> (u32, Element<Self>);

    fn leaf(&mut self, index: u32);

    fn verifying_key_from_signature(
        &self,
        message: &Element<Self>,
        signature: &Signature<Self>,
        authentication_path: &[Element<Self>],
        mut index: u32,
    ) -> Element<Self> {
        let path_len = u8::try_from(authentication_path.len())
            .expect("authentication path length should not exceed u8::MAX");
        let mut node = Scheme::verifying_key_from_signature(self, message, signature);

        for (height, sibling) in authentication_path.iter().enumerate() {
            let height = height as u8;
            (index, node) = self.parent(height, path_len - 1 - height, index, &node, sibling);
        }

        node
    }
}

pub trait MultiTreeScheme: MerkleScheme {
    fn tree(&mut self, layer: u8, index: u64);
}

pub trait Storage<W: MerkleScheme> {
    fn initialize(scheme: &mut W, key: &Element<W>) -> Self;

    fn authentication_path(
        &mut self,
        scheme: &mut W,
        key: &Element<W>,
    ) -> impl Iterator<Item = Element<W>>;

    fn index(&self) -> u64;
}

/// Digest wrapper which truncates the output of `D` to `S` bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TruncateWrapper<D, S> {
    digest: D,
    size: std::marker::PhantomData<S>,
}

impl<D: Digest, S> Default for TruncateWrapper<D, S> {
    fn default() -> Self {
        Self {
            digest: D::new(),
            size: std::marker::PhantomData,
        }
    }
}

impl<D: Digest, S> HashMarker for TruncateWrapper<D, S> {}

impl<D: Digest, S> Update for TruncateWrapper<D, S> {
    fn update(&mut self, data: &[u8]) {
        Digest::update(&mut self.digest, data);
    }
}

impl<D, S> OutputSizeUser for TruncateWrapper<D, S>
where
    D: Digest,
    S: ArraySize + IsLessOrEqual<D::OutputSize, Output = True>,
{
    type OutputSize = S;
}

impl<D, S> FixedOutput for TruncateWrapper<D, S>
where
    D: Digest,
    S: ArraySize + IsLessOrEqual<D::OutputSize, Output = True>,
{
    fn finalize_into(self, out: &mut Output<Self>) {
        let full_output = self.digest.finalize();
        let output_size = out.len();
        out.copy_from_slice(&full_output[..output_size]);
    }
}

/// Encodes message digits followed by the checksum, most significant digit first.
#[cfg(any(feature = "rfc8391", feature = "rfc8554", feature = "fips205"))]
fn encode<const W: u32>(message: &[u8], checksum_digits: usize) -> impl Iterator<Item = u32> {
    const { assert!(matches!(W, 1 | 2 | 4 | 8), "Invalid digit width") };
    let mask = (1 << W) - 1;
    let message_digits = message.len() * (8 / W as usize);
    let len = message_digits + checksum_digits;
    let mut checksum = 0u32;
    let mut iterations = 0..len;

    std::iter::from_fn(move || {
        let iteration = iterations.next()?;
        Some(if iteration < message_digits {
            let bit = iteration * W as usize;
            let value = (u32::from(message[bit / 8]) >> (8 - W as usize - bit % 8)) & mask;
            checksum += mask - value;
            value
        } else {
            // Reading the significant checksum digits directly also accounts
            // for standards that left-align the checksum in a byte string.
            let shift = (len - 1 - iteration) * W as usize;
            (checksum >> shift) & mask
        })
    })
}

/// Iterates over elements and the range of chain indices at which the chain function should be
/// applied.
fn kernel<S: Scheme>(
    elements: impl IntoIterator<Item = (Element<S>, std::ops::Range<u32>)>,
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
