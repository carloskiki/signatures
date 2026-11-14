#![no_std]

//! Hash-based signature scheme utilities.
//!
//! This crate provides low-level traits meant as building blocks for hash-based signature schemes.
#[cfg(all(feature = "spki", feature = "alloc"))]
extern crate alloc;

#[cfg(test)]
extern crate std;

use digest::{
    Digest, FixedOutput, HashMarker, Output, OutputSizeUser, Update,
    array::ArraySize,
    typenum::{IsLessOrEqual, True},
};

#[cfg(feature = "spki")]
use crate::wots::{Scheme, VerifyingKey};

#[cfg(feature = "spki")]
use spki::der::asn1::BitStringRef;

#[cfg(all(feature = "spki", feature = "alloc"))]
use spki::der::{self, Length, Writer};

pub mod wots;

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

/// SPKI encoding and decoding for a WOTS scheme.
#[cfg(feature = "spki")]
pub trait Spki: Scheme {
    /// Returns the byte length of the scheme-specific public key encoding.
    #[cfg(feature = "alloc")]
    fn key_len(key: &VerifyingKey<Self>) -> Length;

    /// Writes the scheme-specific public key encoding used by SPKI.
    #[cfg(feature = "alloc")]
    fn encode_key(key: &VerifyingKey<Self>, writer: &mut impl Writer) -> der::Result<()>;

    /// Decodes a scheme-specific public key bit string, returning `None` for malformed input.
    fn decode_key(key: BitStringRef<'_>) -> Option<VerifyingKey<Self>>;
}

#[cfg(all(
    test,
    any(feature = "rfc8391", feature = "rfc8554", feature = "fips205")
))]
mod tests;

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
