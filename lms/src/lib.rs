#![no_std]

//! Leighton-Micali signatures (LMS) as specified in RFC 8554 and RFC 9858.
//!
//! [`Lms`] builds an LMS tree from the [`ots::LmOts`] LM-OTS implementation.
//! Signing requires a mutable key and fresh randomness for each signature.
//!
//! Signing keys are stateful: never sign with two copies of the same key state.
//! Persist the updated state before releasing a signature to the application.

#[cfg(test)]
extern crate std;

use core::{
    cmp::Ordering,
    fmt::Debug,
    hash::{Hash, Hasher},
};
use digest::{
    Digest, XofFixedWrapper,
    array::Array,
    common::Iv,
    consts::{U24, U32},
    typenum::Unsigned,
};
use hbss::{
    VerifyingKey,
    storage::{CacheCompatible, TraversalCache},
    wots::{self, Element, MerkleScheme, MessageDigest, Scheme},
};
use signature::{
    Error, KeypairRef, MultipartVerifier, RandomizedMultipartSignerMut, RandomizedSignerMut,
    SignatureEncoding, Verifier, rand_core::TryCryptoRng,
};
use zerocopy::{
    ByteEq, ByteHash, FromBytes, Immutable, IntoBytes, KnownLayout, SizeError, Unaligned,
    big_endian,
};

pub mod hss;
pub mod lms;
pub mod ots;

type Sha256_192 = hbss::TruncateWrapper<sha2::Sha256, U24>;
type Shake256_256 = XofFixedWrapper<shake::Shake256, U32>;
type Shake256_192 = XofFixedWrapper<shake::Shake256, U24>;

#[cfg(test)]
mod tests;

/// Algorithms with a typecode assigned by RFC 8554 or RFC 9858.
pub trait TypeCode {
    /// The algorithm's assigned typecode.
    const TYPECODE: u32;
}

/// LMS parameters.
pub trait LmsParameters: Scheme + TypeCode {
    /// The one-time signature scheme used for the tree's leaves.
    type Ots: Scheme<Inner = Self::Inner, SignatureLength = Self::SignatureLength> + TypeCode;
}

/// An LMS signature encoded in the RFC 8554, Section 5.4 wire format.
#[repr(C)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned, IntoBytes, ByteEq, ByteHash)]
pub struct Signature<S: MerkleScheme + LmsParameters> {
    pub index: big_endian::U32,
    pub ots_signature: ots::Signature<S::Ots>,
    pub typecode: big_endian::U32,
    /// The path from the signing leaf to the root, starting at the leaf.
    pub authentication_path: Array<Element<S>, S::Height>,
}

impl<S: MerkleScheme + LmsParameters> Clone for Signature<S> {
    fn clone(&self) -> Self {
        Self {
            index: self.index,
            ots_signature: self.ots_signature.clone(),
            typecode: self.typecode,
            authentication_path: self.authentication_path.clone(),
        }
    }
}

impl<S: MerkleScheme + LmsParameters> Copy for Signature<S>
where
    ots::Signature<S::Ots>: Copy,
    Array<Element<S>, S::Height>: Copy,
{
}

impl<S: MerkleScheme + LmsParameters> Debug for Signature<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Signature")
            .field("index", &self.index.get())
            .field("randomizer", &self.ots_signature.randomizer)
            .field("signature", &self.ots_signature.signature)
            .field("authentication_path", &self.authentication_path)
            .finish()
    }
}

impl<S: MerkleScheme + LmsParameters> PartialOrd for Signature<S>
where
    Self: IntoBytes + Immutable,
{
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<S: MerkleScheme + LmsParameters> Ord for Signature<S>
where
    Self: IntoBytes + Immutable,
{
    fn cmp(&self, other: &Self) -> Ordering {
        self.as_bytes().cmp(other.as_bytes())
    }
}

impl<S: MerkleScheme + LmsParameters> AsRef<[u8]> for Signature<S>
where
    Self: IntoBytes + Immutable,
{
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl<'a, S: MerkleScheme + LmsParameters> TryFrom<&'a [u8]> for Signature<S>
where
    Self: FromBytes,
{
    type Error = SizeError<&'a [u8], Self>;

    /// Reads the signature bytes. Verification checks the typecodes and index.
    fn try_from(bytes: &'a [u8]) -> Result<Self, Self::Error> {
        Self::read_from_bytes(bytes)
    }
}

impl<S: MerkleScheme + LmsParameters> SignatureEncoding for Signature<S>
where
    Self: Copy + FromBytes + IntoBytes + Immutable + 'static,
{
    type Repr = Self;

    fn to_bytes(&self) -> Self::Repr {
        *self
    }

    fn encoded_len(&self) -> usize {
        size_of::<Self>()
    }
}

/// A stateful LMS signing key.
///
/// Cloning a key duplicates its signing state. Never use both copies to sign.
#[derive(zeroize::ZeroizeOnDrop)]
pub struct SigningKey<S: MerkleScheme<Height: CacheCompatible>> {
    /// The secret seed used to derive all LM-OTS private keys.
    pub private_seed: Element<S>,
    /// The corresponding LMS verifying key.
    #[zeroize(skip)]
    pub verifying_key: VerifyingKey<S>,
    #[zeroize(skip)]
    index: u32,
    #[zeroize(skip)]
    storage: TraversalCache<S>,
}

impl<S: MerkleScheme<Height: CacheCompatible>> SigningKey<S> {
    /// Initializes a signing key and its traversal cache at leaf zero.
    ///
    /// Both the private seed and the public identifier must be uniformly random.
    pub fn new(private_seed: Element<S>, seed: impl Into<Iv<S>>) -> Self {
        let seed = seed.into();
        let mut scheme = S::inner_iv_init(S::Inner::new(), &seed);
        let (storage, root) = TraversalCache::initialize(&mut scheme, &private_seed);
        Self {
            private_seed,
            verifying_key: VerifyingKey { root, seed },
            index: 0,
            storage,
        }
    }
}

impl<S: MerkleScheme<Height: CacheCompatible>> Debug for SigningKey<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SigningKey")
            .field("index", &self.index)
            .field("verifying_key", &self.verifying_key)
            .finish_non_exhaustive()
    }
}

impl<S: MerkleScheme<Height: CacheCompatible>> PartialEq for SigningKey<S> {
    fn eq(&self, other: &Self) -> bool {
        self.index == other.index
            && self.private_seed == other.private_seed
            && self.verifying_key == other.verifying_key
            && self.storage == other.storage
    }
}

impl<S: MerkleScheme<Height: CacheCompatible>> Eq for SigningKey<S> {}

impl<S: MerkleScheme<Height: CacheCompatible>> PartialOrd for SigningKey<S> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        (
            &self.index,
            &self.private_seed,
            &self.verifying_key,
            &self.storage,
        )
            .partial_cmp(&(
                &other.index,
                &other.private_seed,
                &other.verifying_key,
                &other.storage,
            ))
    }
}

impl<S: MerkleScheme<Height: CacheCompatible>> Ord for SigningKey<S> {
    fn cmp(&self, other: &Self) -> Ordering {
        (
            &self.index,
            &self.private_seed,
            &self.verifying_key,
            &self.storage,
        )
            .cmp(&(
                &other.index,
                &other.private_seed,
                &other.verifying_key,
                &other.storage,
            ))
    }
}

impl<S: MerkleScheme<Height: CacheCompatible>> Hash for SigningKey<S> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.index.hash(state);
        self.private_seed.hash(state);
        self.verifying_key.hash(state);
        self.storage.hash(state);
    }
}

impl<S: MerkleScheme<Height: CacheCompatible>> Clone for SigningKey<S> {
    fn clone(&self) -> Self {
        Self {
            private_seed: self.private_seed.clone(),
            verifying_key: self.verifying_key.clone(),
            index: self.index,
            storage: self.storage.clone(),
        }
    }
}

impl<S: MerkleScheme<Height: CacheCompatible>> KeypairRef for SigningKey<S> {
    type VerifyingKey = VerifyingKey<S>;
}

impl<S: MerkleScheme<Height: CacheCompatible>> AsRef<VerifyingKey<S>> for SigningKey<S> {
    fn as_ref(&self) -> &VerifyingKey<S> {
        &self.verifying_key
    }
}

impl<S: MerkleScheme<Height: CacheCompatible> + LmsParameters + MessageDigest>
    RandomizedSignerMut<Signature<S>> for SigningKey<S>
{
    fn try_sign_with_rng<R: TryCryptoRng + ?Sized>(
        &mut self,
        rng: &mut R,
        message: &[u8],
    ) -> Result<Signature<S>, Error> {
        self.try_multipart_sign_with_rng(rng, &[message])
    }
}

impl<S: MerkleScheme<Height: CacheCompatible> + LmsParameters + MessageDigest>
    RandomizedMultipartSignerMut<Signature<S>> for SigningKey<S>
{
    fn try_multipart_sign_with_rng<R: TryCryptoRng + ?Sized>(
        &mut self,
        rng: &mut R,
        message: &[&[u8]],
    ) -> Result<Signature<S>, Error> {
        let index = self.index;
        if u64::from(index) >= (1u64 << S::Height::USIZE) {
            return Err(Error::new());
        }
        let mut randomizer = Element::<S>::default();
        rng.try_fill_bytes(&mut randomizer)
            .map_err(|_| Error::new())?;

        // Consume the one-time key before performing any signing operations.
        let mut scheme = S::inner_iv_init(S::Inner::new(), &self.verifying_key.seed);
        let authentication_path = self
            .storage
            .authentication_path(&mut scheme, &self.private_seed, index)
            .ok_or_else(Error::new)?;
        self.index += 1;
        scheme.leaf(index);
        let digest = scheme.message_digest(message, &randomizer, &self.verifying_key.root);
        let signature = scheme.sign(&self.private_seed, &digest);
        Ok(Signature {
            index: index.into(),
            ots_signature: ots::Signature {
                typecode: S::Ots::TYPECODE.into(),
                randomizer,
                signature,
            },
            typecode: S::TYPECODE.into(),
            authentication_path,
        })
    }
}

impl<S: MerkleScheme + LmsParameters + MessageDigest> MultipartVerifier<Signature<S>>
    for VerifyingKey<S>
{
    fn multipart_verify(&self, message: &[&[u8]], signature: &Signature<S>) -> Result<(), Error> {
        let index = signature.index.get();
        if signature.typecode.get() != S::TYPECODE
            || signature.ots_signature.typecode.get() != S::Ots::TYPECODE
            || u64::from(index) >= (1u64 << S::Height::USIZE)
        {
            return Err(Error::new());
        }
        let mut scheme = S::inner_iv_init(S::Inner::new(), &self.seed);
        scheme.leaf(index);
        let digest =
            scheme.message_digest(message, &signature.ots_signature.randomizer, &self.root);
        let signatures = core::iter::once((
            &signature.ots_signature.signature,
            signature.authentication_path.as_slice(),
        ));
        let root = wots::root::<S>(&self.seed, u64::from(index), &digest, signatures);
        (root == self.root).then_some(()).ok_or_else(Error::new)
    }
}

impl<S: MerkleScheme + LmsParameters + MessageDigest> Verifier<Signature<S>> for VerifyingKey<S> {
    fn verify(&self, message: &[u8], signature: &Signature<S>) -> Result<(), Error> {
        self.multipart_verify(&[message], signature)
    }
}
