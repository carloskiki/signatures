#![no_std]
#![doc = include_str!("../README.md")]
#![doc(
    html_logo_url = "https://raw.githubusercontent.com/RustCrypto/media/8f1a9894/logo.svg",
    html_favicon_url = "https://raw.githubusercontent.com/RustCrypto/media/8f1a9894/logo.svg"
)]

#[cfg(all(feature = "spki", feature = "alloc"))]
extern crate alloc;

#[cfg(test)]
extern crate std;

use core::{
    cmp::Ordering,
    fmt::Debug,
    hash::{Hash, Hasher},
};
use digest::{
    Digest, FixedOutput, HashMarker, Output, OutputSizeUser, Update,
    array::ArraySize,
    common::{InnerUser, Iv, IvSizeUser},
    typenum::{IsLessOrEqual, True},
};

#[cfg(feature = "spki")]
pub use spki;

#[cfg(feature = "spki")]
use spki::{
    AlgorithmIdentifier, AssociatedAlgorithmIdentifier, Error as KeyError, Result as KeyResult,
    SubjectPublicKeyInfoRef,
    der::{self, EncodeValue, Tagged, Writer, asn1::BitStringRef},
};

#[cfg(all(feature = "spki", feature = "alloc"))]
use {
    alloc::vec,
    spki::{
        Document, DynAssociatedAlgorithmIdentifier, EncodePublicKey,
        der::{Encode, FixedTag, Header, Length, SliceWriter, Tag},
    },
};

pub mod wots;

/// Merkle tree traversal and authentication path computation.
pub mod storage;

/// SPKI encoding and decoding for hash-based verifying keys.
#[cfg(feature = "spki")]
pub trait Spki: InnerUser<Inner: OutputSizeUser> + IvSizeUser + Sized {
    /// Returns the byte length of the scheme-specific public key encoding.
    #[cfg(feature = "alloc")]
    fn key_len(key: &VerifyingKey<Self>) -> Length;

    /// Writes the scheme-specific public key encoding used by SPKI.
    ///
    /// # Errors
    /// 
    /// Returns an error if the writer fails.
    #[cfg(feature = "alloc")]
    fn encode_key(key: &VerifyingKey<Self>, writer: &mut impl Writer) -> der::Result<()>;

    /// Decodes a scheme-specific public key bit string, returning `None` for malformed input.
    fn decode_key(key: BitStringRef<'_>) -> Option<VerifyingKey<Self>>;
}

#[cfg(all(test, any(feature = "rfc8391", feature = "fips205")))]
mod tests;

/// A hash-based signature verifying key.
#[repr(C)]
pub struct VerifyingKey<S: InnerUser<Inner: OutputSizeUser> + IvSizeUser> {
    /// The public seed from which all digests are derived.
    pub seed: Iv<S>,
    /// The root hash.
    pub root: Output<S::Inner>,
}

impl<S: InnerUser<Inner: OutputSizeUser> + IvSizeUser> Clone for VerifyingKey<S> {
    fn clone(&self) -> Self {
        Self {
            root: self.root.clone(),
            seed: self.seed.clone(),
        }
    }
}

impl<S> Copy for VerifyingKey<S>
where
    S: InnerUser<Inner: OutputSizeUser> + IvSizeUser,
    Iv<S>: Copy,
    Output<S::Inner>: Copy,
{
}

impl<S: InnerUser<Inner: OutputSizeUser> + IvSizeUser> Debug for VerifyingKey<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VerifyingKey")
            .field("root", &self.root)
            .field("seed", &self.seed)
            .finish()
    }
}

impl<S: InnerUser<Inner: OutputSizeUser> + IvSizeUser> PartialEq for VerifyingKey<S> {
    fn eq(&self, other: &Self) -> bool {
        self.root == other.root && self.seed == other.seed
    }
}

impl<S: InnerUser<Inner: OutputSizeUser> + IvSizeUser> Eq for VerifyingKey<S> {}

impl<S: InnerUser<Inner: OutputSizeUser> + IvSizeUser> PartialOrd for VerifyingKey<S> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<S: InnerUser<Inner: OutputSizeUser> + IvSizeUser> Ord for VerifyingKey<S> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.root
            .cmp(&other.root)
            .then_with(|| self.seed.cmp(&other.seed))
    }
}

impl<S: InnerUser<Inner: OutputSizeUser> + IvSizeUser> Hash for VerifyingKey<S> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.root.hash(state);
        self.seed.hash(state);
    }
}

#[cfg(feature = "spki")]
impl<S: InnerUser<Inner: OutputSizeUser> + IvSizeUser + AssociatedAlgorithmIdentifier>
    AssociatedAlgorithmIdentifier for VerifyingKey<S>
{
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

/// Digest wrapper which truncates the output of `D` to `S` bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TruncateWrapper<D, S> {
    digest: D,
    size: core::marker::PhantomData<S>,
}

impl<D: Digest, S> Default for TruncateWrapper<D, S> {
    fn default() -> Self {
        Self {
            digest: D::new(),
            size: core::marker::PhantomData,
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
