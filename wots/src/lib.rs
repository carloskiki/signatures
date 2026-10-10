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
    array::ArraySize,
    typenum::{IsLessOrEqual, True, Unsigned},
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

#[cfg(all(
    test,
    any(feature = "rfc8391", feature = "rfc8554", feature = "fips205")
))]
mod tests;

/// A WOTS scheme.
pub trait Scheme: Sized {
    /// Digest whose output is used for messages, keys, and chain elements.
    type Digest: Digest;

    /// The radix of a message digit.
    type W: Unsigned;

    /// The number of digits in the checksum.
    type ChecksumDigits: Unsigned;

    /// The chain function of the WOTS scheme. It takes a chain index, a hash index, and an input
    /// element, and returns the output of the chain function.
    fn chain(
        &self,
        chain_index: u32,
        hash_index: u32,
        element: &Output<Self::Digest>,
    ) -> Output<Self::Digest>;

    /// Encodes a message into a sequence of digits. Each digit is in the range `0..W`.
    fn encode(&self, message: &Output<Self::Digest>) -> impl Iterator<Item = u32>;

    /// Compresses a sequence of elements into a single element. Compression is used to compute the
    /// verifying of the signature from the last chain element of each chain.
    fn compress(
        &self,
        elements: impl IntoIterator<Item = Output<Self::Digest>>,
    ) -> Output<Self::Digest>;

    /// Generates elements from a key. The generated elements are used as the first elements of each
    /// chain.
    fn generate(&self, key: &Output<Self::Digest>) -> impl Iterator<Item = Output<Self::Digest>>;

    /// Sign a pre-hashed message with a signing key.
    fn sign(
        &self,
        key: &Output<Self::Digest>,
        message: &Output<Self::Digest>,
    ) -> impl Iterator<Item = Output<Self::Digest>> {
        kernel(
            self.generate(key)
                .zip(self.encode(message).map(|end| 0..end)),
            self,
        )
    }

    /// Verify the signature of a pre-hashed message with a verifying key.
    fn verify(
        &self,
        key: &Output<Self::Digest>,
        message: &Output<Self::Digest>,
        signature: impl IntoIterator<Item = Output<Self::Digest>>,
    ) -> bool {
        let mut equal_length = true;
        &self.compress(kernel(
            zip_eq(
                signature.into_iter(),
                self.encode(message).map(|digit| digit..Self::W::U32 - 1),
                &mut equal_length,
            ),
            self,
        )) == key
            && equal_length
    }

    /// Compute the verifying key derived from a signing key.
    fn verifying_key(&self, key: &Output<Self::Digest>) -> Output<Self::Digest> {
        self.compress(kernel(
            self.generate(key)
                .zip(std::iter::repeat(0..Self::W::U32 - 1)),
            self,
        ))
    }
}

/// Zips two iterators, and sets `equal = false` if lengths do not match.
fn zip_eq<A: Iterator, B: Iterator>(
    a: A,
    b: B,
    equal: &mut bool,
) -> impl Iterator<Item = (A::Item, B::Item)> {
    pub struct ZipEq<'a, A, B> {
        equal: &'a mut bool,
        a: A,
        b: B,
    }

    impl<I, J> Iterator for ZipEq<'_, I, J>
    where
        I: Iterator,
        J: Iterator,
    {
        type Item = (I::Item, J::Item);

        fn next(&mut self) -> Option<Self::Item> {
            match (self.a.next(), self.b.next()) {
                (None, None) => None,
                (Some(a), Some(b)) => Some((a, b)),
                (None, Some(_)) | (Some(_), None) => {
                    *self.equal = false;
                    None
                }
            }
        }
    }
    ZipEq { equal, a, b }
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
fn encode<const LOG_W: u32>(message: &[u8], checksum_digits: usize) -> impl Iterator<Item = u32> {
    const { assert!(matches!(LOG_W, 1 | 2 | 4 | 8), "Invalid digit width") };
    let mask = (1 << LOG_W) - 1;
    let message_digits = message.len() * (8 / LOG_W as usize);
    let len = message_digits + checksum_digits;
    let mut checksum = 0u32;
    let mut iterations = 0..len;

    std::iter::from_fn(move || {
        let iteration = iterations.next()?;
        Some(if iteration < message_digits {
            let bit = iteration * LOG_W as usize;
            let value = (u32::from(message[bit / 8]) >> (8 - LOG_W as usize - bit % 8)) & mask;
            checksum += mask - value;
            value
        } else {
            // Reading the significant checksum digits directly also accounts
            // for standards that left-align the checksum in a byte string.
            let shift = (len - 1 - iteration) * LOG_W as usize;
            (checksum >> shift) & mask
        })
    })
}

/// Iterates over elements and the range of chain indices at which the chain function should be
/// applied.
fn kernel<S: Scheme>(
    elements: impl IntoIterator<Item = (Output<S::Digest>, std::ops::Range<u32>)>,
    s: &S,
) -> impl Iterator<Item = Output<S::Digest>> {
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
