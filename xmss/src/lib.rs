#![no_std]
#![doc = include_str!("../README.md")]
#![doc(
    html_logo_url = "https://raw.githubusercontent.com/RustCrypto/media/8f1a9894/logo.svg",
    html_favicon_url = "https://raw.githubusercontent.com/RustCrypto/media/8f1a9894/logo.svg"
)]

pub mod nist;
pub mod rfc;

#[cfg(feature = "spki")]
mod spki;

use crate::{
    nist::Nist,
    rfc::{Rfc, message_digest, prefix_len},
};
use core::{
    cmp::Ordering,
    fmt::Debug,
    hash::{Hash, Hasher},
};
use hbss::{
    merkle::{self, CacheCompatible, TraversalCache, root_and_path, root_from_signature},
    winternitz::{self, Element},
};
use sha2::digest::{
    Digest, OutputSizeUser, XofFixedWrapper,
    array::{
        Array, ArraySize,
        typenum::{Diff, U1, Unsigned},
    },
    common::{AlgorithmName, Iv},
    consts::{U24, U32, U64},
};

pub use hbss::VerifyingKey;
use signature::{Error, KeypairRef, MultipartVerifier, SignatureEncoding, SignerMut, Verifier};

#[cfg(feature = "rand_core")]
use signature::{RandomizedMultipartSignerMut, RandomizedSignerMut, rand_core::TryCryptoRng};

use zerocopy::{ByteEq, ByteHash, FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

macro_rules! impl_algorithm_name {
    ($scheme:ident, $hash:ty, $family:literal) => {
        impl<H: Unsigned, L: Unsigned> AlgorithmName for $scheme<$hash, H, L> {
            // RFC 8391, Sections 5.3 and 5.4; SP 800-208, Section 5 (parameter-set names).
            fn write_alg_name(f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                let bits = <$hash as OutputSizeUser>::OutputSize::USIZE * 8;
                if L::USIZE == 1 {
                    write!(f, concat!("XMSS-", $family, "_{}_{}"), H::USIZE, bits)
                } else {
                    write!(
                        f,
                        concat!("XMSSMT-", $family, "_{}/{}_{}"),
                        H::USIZE * L::USIZE,
                        L::USIZE,
                        bits,
                    )
                }
            }
        }
    };
}

impl_algorithm_name!(Rfc, sha2::Sha256, "SHA2");
impl_algorithm_name!(Rfc, sha2::Sha512, "SHA2");
impl_algorithm_name!(Rfc, XofFixedWrapper<shake::Shake128, U32>, "SHAKE");
impl_algorithm_name!(Rfc, XofFixedWrapper<shake::Shake256, U64>, "SHAKE");

impl_algorithm_name!(Nist, sha2::Sha256, "SHA2");
impl_algorithm_name!(Nist, nist::Sha256_192, "SHA2");
impl_algorithm_name!(Nist, XofFixedWrapper<shake::Shake256, U32>, "SHAKE256");
impl_algorithm_name!(Nist, XofFixedWrapper<shake::Shake256, U24>, "SHAKE256");

/// Encoded signature index size for an XMSS scheme.
pub trait IndexSize {
    /// Number of bytes in the encoded index.
    type Size: ArraySize;
}

/// XMSS(^MT) signature.
#[repr(C)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned, IntoBytes, ByteEq, ByteHash)]
pub struct Signature<S: merkle::Scheme + IndexSize> {
    /// The index of the key that produced this signature, in big-endian order.
    pub index: Array<u8, S::Size>,
    /// The signature randomizer.
    pub randomizer: Element<S>,
    /// The one-time-signature(s).
    ///
    /// The first signs the message, with others signing the root of higher trees for multi-tree
    /// signatures.
    pub signature: Array<winternitz::Signature<S>, S::Layers>,
    /// The authentication path for each one-time-signature.
    pub authentication_path: Array<Array<Element<S>, S::Height>, S::Layers>,
}

impl<S: merkle::Scheme + IndexSize> Signature<S> {
    /// Returns the index of the key that produced this signature.
    pub fn index(&self) -> u64 {
        // The index cannot be more than 64 bits because merkle::Scheme ensures Height * Layers <= 64.
        let mut index_bytes = [0; 8];
        let start = index_bytes.len() - self.index.len();
        index_bytes[start..].copy_from_slice(&self.index);
        u64::from_be_bytes(index_bytes)
    }
}

impl<S: merkle::Scheme + IndexSize> Clone for Signature<S> {
    fn clone(&self) -> Self {
        Self {
            index: self.index.clone(),
            randomizer: self.randomizer.clone(),
            signature: self.signature.clone(),
            authentication_path: self.authentication_path.clone(),
        }
    }
}

impl<S: merkle::Scheme + IndexSize> Copy for Signature<S>
where
    Array<u8, S::Size>: Copy,
    Element<S>: Copy,
    Array<winternitz::Signature<S>, S::Layers>: Copy,
    Array<Array<Element<S>, S::Height>, S::Layers>: Copy,
{
}

impl<S: merkle::Scheme + IndexSize> Debug for Signature<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Signature")
            .field("index", &self.index())
            .field("randomizer", &self.randomizer)
            .field("signature", &self.signature)
            .field("authentication_path", &self.authentication_path)
            .finish()
    }
}

impl<S: merkle::Scheme + IndexSize> PartialOrd for Signature<S>
where
    Self: IntoBytes + Immutable,
{
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<S: merkle::Scheme + IndexSize> Ord for Signature<S>
where
    Self: IntoBytes + Immutable,
{
    fn cmp(&self, other: &Self) -> Ordering {
        self.as_bytes().cmp(other.as_bytes())
    }
}

impl<S: merkle::Scheme + IndexSize> AsRef<[u8]> for Signature<S>
where
    Self: IntoBytes + Immutable,
{
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl<S: merkle::Scheme + IndexSize> TryFrom<&[u8]> for Signature<S>
where
    Self: FromBytes,
{
    type Error = Error;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        Self::read_from_bytes(bytes).map_err(|_| Error::new())
    }
}

impl<S: merkle::Scheme + IndexSize> SignatureEncoding for Signature<S>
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

/// Signing key.
#[derive(zeroize::ZeroizeOnDrop)]
pub struct SigningKey<S: merkle::Scheme<Height: CacheCompatible>> {
    /// The private seed.
    ///
    /// This is the secret key used to generate all one-time-signatures.
    pub private_seed: Element<S>,
    /// The private seed used for [`randomizer`](Signature::randomizer) generation.
    pub prf_seed: Element<S>,
    /// The verifying key corresponding to this signing key.
    #[zeroize(skip)]
    pub verifying_key: VerifyingKey<S>,
    /// The next signature index, or `None` when all one-time keys have been consumed.
    #[zeroize(skip)]
    index: Option<u64>,
    /// The cache used for faster signing.
    #[zeroize(skip)]
    storage: TraversalCache<S>,
    /// The signatures for the upper layers of the tree, used for multi-tree signatures.
    #[allow(clippy::type_complexity)]
    #[zeroize(skip)]
    upper_signatures:
        Array<(winternitz::Signature<S>, Array<Element<S>, S::Height>), Diff<S::Layers, U1>>,
}

impl<S: merkle::Scheme<Height: CacheCompatible>> SigningKey<S> {
    /// Initializes the signing key at `initial_index`.
    ///
    /// Use zero for a fresh key, or the next unused index when restoring a key. An index
    /// outside the scheme's capacity produces an exhausted key.
    pub fn new(
        private_seed: Element<S>,
        prf_seed: Element<S>,
        seed: Iv<S>,
        initial_index: u64,
    ) -> Self {
        let height = S::Height::U64 * S::Layers::U64;
        let index = (u128::from(initial_index) < (1u128 << height)).then_some(initial_index);
        let address = index.unwrap_or_default();
        let mut scheme = S::inner_iv_init(S::Inner::new(), &seed);
        scheme.index(address);
        scheme.layer(0);
        let leaf = Self::leaf_at(address, 0);
        let (storage, mut root) = TraversalCache::initialize(&mut scheme, &private_seed, leaf);
        let mut upper_signatures = Array::<_, Diff<S::Layers, U1>>::default();
        for (layer, signature) in upper_signatures.iter_mut().enumerate() {
            let layer = layer + 1;
            #[allow(clippy::cast_possible_truncation)]
            scheme.layer(layer as u8);
            let leaf = Self::leaf_at(address, layer);
            let wots = scheme.sign(&private_seed, &root);
            let (parent_root, path) = root_and_path(&mut scheme, &private_seed, leaf);
            *signature = (wots, path);
            root = parent_root;
        }
        Self {
            index,
            private_seed,
            prf_seed,
            verifying_key: VerifyingKey { root, seed },
            storage,
            upper_signatures,
        }
    }

    #[allow(clippy::cast_possible_truncation)]
    fn leaf_at(index: u64, layer: usize) -> u32 {
        let mask = (1u64 << S::Height::USIZE) - 1;
        // The mask retains at most 32 bits, so the leaf index fits in u32.
        ((index >> (layer * S::Height::USIZE)) & mask) as u32
    }
}

impl<S: merkle::Scheme<Height: CacheCompatible>> Debug for SigningKey<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SigningKey")
            .field("index", &self.index)
            .field("verifying_key", &self.verifying_key)
            .finish_non_exhaustive()
    }
}

impl<S: merkle::Scheme<Height: CacheCompatible>> PartialEq for SigningKey<S> {
    fn eq(&self, other: &Self) -> bool {
        self.index == other.index
            && self.private_seed == other.private_seed
            && self.prf_seed == other.prf_seed
            && self.verifying_key == other.verifying_key
            && self.storage == other.storage
            && self.upper_signatures == other.upper_signatures
    }
}

impl<S: merkle::Scheme<Height: CacheCompatible>> Eq for SigningKey<S> {}

impl<S: merkle::Scheme<Height: CacheCompatible>> PartialOrd for SigningKey<S> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        self.cmp(other).into()
    }
}

impl<S: merkle::Scheme<Height: CacheCompatible>> Ord for SigningKey<S> {
    fn cmp(&self, other: &Self) -> Ordering {
        (
            &self.index,
            &self.private_seed,
            &self.prf_seed,
            &self.verifying_key,
            &self.storage,
            &self.upper_signatures,
        )
            .cmp(&(
                &other.index,
                &other.private_seed,
                &other.prf_seed,
                &other.verifying_key,
                &other.storage,
                &other.upper_signatures,
            ))
    }
}

impl<S: merkle::Scheme<Height: CacheCompatible>> Hash for SigningKey<S> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.index.hash(state);
        self.private_seed.hash(state);
        self.prf_seed.hash(state);
        self.verifying_key.hash(state);
        self.storage.hash(state);
        self.upper_signatures.hash(state);
    }
}

impl<S: merkle::Scheme<Height: CacheCompatible>> Clone for SigningKey<S> {
    fn clone(&self) -> Self {
        Self {
            index: self.index,
            private_seed: self.private_seed.clone(),
            prf_seed: self.prf_seed.clone(),
            verifying_key: self.verifying_key.clone(),
            storage: self.storage.clone(),
            upper_signatures: self.upper_signatures.clone(),
        }
    }
}

impl<S: merkle::Scheme<Height: CacheCompatible>> KeypairRef for SigningKey<S> {
    type VerifyingKey = VerifyingKey<S>;
}

impl<S: merkle::Scheme<Height: CacheCompatible>> AsRef<VerifyingKey<S>> for SigningKey<S> {
    fn as_ref(&self) -> &VerifyingKey<S> {
        &self.verifying_key
    }
}

impl<S: merkle::Scheme<Height: CacheCompatible> + IndexSize> SigningKey<S> {
    /// Signs a multipart message and advances the signing index.
    ///
    /// # Errors
    /// Returns an error if the signing key is exhausted.
    pub fn try_multipart_sign(&mut self, msg: &[&[u8]]) -> Result<Signature<S>, Error> {
        let index = self.index.ok_or_else(Error::new)?;
        let mut digest = S::Inner::new();
        let mut prefix = Element::<S>::default();
        let n = prefix.len();
        prefix[n - 1] = 3;
        digest.update(&prefix[n - prefix_len(n)..]);
        digest.update(&self.prf_seed);
        // The PRF input is the index encoded as 32 big-endian bytes.
        digest.update([0; 24]);
        digest.update(index.to_be_bytes());
        self.sign_with_randomizer(msg, index, digest.finalize())
    }

    #[allow(clippy::cast_possible_truncation)]
    fn sign_with_randomizer(
        &mut self,
        msg: &[&[u8]],
        index: u64,
        randomizer: Element<S>,
    ) -> Result<Signature<S>, Error> {
        let height = S::Height::U64 * S::Layers::U64;
        self.index = index
            .checked_add(1)
            .filter(|next| u128::from(*next) < (1u128 << height));

        let mut scheme = S::inner_iv_init(S::Inner::new(), &self.verifying_key.seed);
        scheme.index(index);
        scheme.layer(0);
        let leaf = Self::leaf_at(index, 0);
        if leaf == 0 && index != 0 {
            let (storage, mut root) =
                TraversalCache::initialize(&mut scheme, &self.private_seed, 0);
            self.storage = storage;
            for (layer, signature) in self.upper_signatures.iter_mut().enumerate() {
                let layer = layer + 1;
                scheme.layer(layer as u8);
                let leaf = Self::leaf_at(index, layer);
                let wots = scheme.sign(&self.private_seed, &root);
                let (parent_root, path) = root_and_path(&mut scheme, &self.private_seed, leaf);
                *signature = (wots, path);
                root = parent_root;
                if leaf != 0 {
                    break;
                }
            }
            // Select the bottom tree for authentication-path generation.
            scheme.index(index);
            scheme.layer(0);
        }
        let path = self
            .storage
            .authentication_path(&mut scheme, &self.private_seed, leaf)
            .ok_or_else(Error::new)?;
        scheme.leaf(leaf);
        let message = message_digest::<S::Inner>(index, &randomizer, &self.verifying_key.root, msg);
        let signature = scheme.sign(&self.private_seed, &message);
        let mut encoded_index = Array::<u8, S::Size>::default();
        let index_bytes = index.to_be_bytes();
        let start = index_bytes.len() - encoded_index.len();
        encoded_index.copy_from_slice(&index_bytes[start..]);
        let mut result = Signature {
            index: encoded_index,
            randomizer,
            signature: Array::default(),
            authentication_path: Array::default(),
        };
        result.signature[0] = signature;
        result.authentication_path[0] = path;
        for (layer, (signature, path)) in self.upper_signatures.iter().enumerate() {
            result.signature[layer + 1] = signature.clone();
            result.authentication_path[layer + 1] = path.clone();
        }
        Ok(result)
    }
}

impl<S: merkle::Scheme<Height: CacheCompatible> + IndexSize> SignerMut<Signature<S>>
    for SigningKey<S>
{
    fn try_sign(&mut self, msg: &[u8]) -> Result<Signature<S>, Error> {
        self.try_multipart_sign(&[msg])
    }
}

#[cfg(feature = "rand_core")]
impl<S: merkle::Scheme<Height: CacheCompatible>> common::Generate for SigningKey<S> {
    fn try_generate_from_rng<R: TryCryptoRng + ?Sized>(rng: &mut R) -> Result<Self, R::Error> {
        let private_seed = Element::<S>::try_generate_from_rng(rng)?;
        let prf_seed = Element::<S>::try_generate_from_rng(rng)?;
        let public_seed = Iv::<S>::try_generate_from_rng(rng)?;
        Ok(Self::new(private_seed, prf_seed, public_seed, 0))
    }
}

#[cfg(feature = "rand_core")]
impl<S: merkle::Scheme<Height: CacheCompatible> + IndexSize> RandomizedSignerMut<Signature<S>>
    for SigningKey<S>
{
    fn try_sign_with_rng<R: TryCryptoRng + ?Sized>(
        &mut self,
        rng: &mut R,
        msg: &[u8],
    ) -> Result<Signature<S>, Error> {
        self.try_multipart_sign_with_rng(rng, &[msg])
    }
}

#[cfg(feature = "rand_core")]
impl<S: merkle::Scheme<Height: CacheCompatible> + IndexSize>
    RandomizedMultipartSignerMut<Signature<S>> for SigningKey<S>
{
    fn try_multipart_sign_with_rng<R: TryCryptoRng + ?Sized>(
        &mut self,
        rng: &mut R,
        msg: &[&[u8]],
    ) -> Result<Signature<S>, Error> {
        let index = self.index.ok_or_else(Error::new)?;
        let mut randomizer = Element::<S>::default();
        rng.try_fill_bytes(&mut randomizer)
            .map_err(|_| Error::new())?;
        self.sign_with_randomizer(msg, index, randomizer)
    }
}

impl<S: merkle::Scheme<Height: CacheCompatible> + IndexSize> MultipartVerifier<Signature<S>>
    for VerifyingKey<S>
{
    fn multipart_verify(&self, msg: &[&[u8]], signature: &Signature<S>) -> Result<(), Error> {
        let index = signature.index();
        let height = S::Height::U64 * S::Layers::U64;
        if u128::from(index) >= (1u128 << height) {
            return Err(Error::new());
        }

        let message = message_digest::<S::Inner>(index, &signature.randomizer, &self.root, msg);
        let signatures = signature.signature.iter().zip(
            signature
                .authentication_path
                .iter()
                .map(|path| path.as_slice()),
        );
        let root = root_from_signature::<S>(&self.seed, index, &message, signatures);
        (root == self.root).then_some(()).ok_or_else(Error::new)
    }
}

impl<S: merkle::Scheme<Height: CacheCompatible> + IndexSize> Verifier<Signature<S>>
    for VerifyingKey<S>
{
    fn verify(&self, msg: &[u8], signature: &Signature<S>) -> Result<(), Error> {
        self.multipart_verify(&[msg], signature)
    }
}
