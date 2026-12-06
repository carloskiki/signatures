//! Leighton-Micali one-time signatures (LM-OTS).

#[cfg(test)]
mod tests;

use core::{
    fmt::Debug,
    ops::{Add, Div, Mul},
};
use digest::{
    Digest, Output,
    array::ArraySize,
    common::{Generate, InnerIvInit, InnerUser, Iv, IvSizeUser},
    consts::{U1, U2, U4, U8, U12, U16, U30, U255},
    typenum::{Log2, Logarithm2, Prod, Quot, Sum, Unsigned},
};
pub use hbss::VerifyingKey;
use hbss::winternitz::{self, Element};
use signature::{Error, MultipartVerifier, SignatureEncoding, Verifier, rand_core::TryCryptoRng};
use zerocopy::{
    ByteEq, ByteHash, FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned, big_endian,
};

use crate::{Sha256_192, Shake256_192, Shake256_256, TypeCode};

const D_PBLC: u16 = 0x8080;
const D_MESG: u16 = 0x8181;

/// Generic LM-OTS scheme with digest `D` and `W` bits per digit (1, 2, 4, or 8).
///
/// The digest output size determines the lengths of keys, randomizers, and chain
/// elements, and the number of chains in a signature.
///
/// It is recommended to use a standardized scheme which are available through type aliases, such as
/// [`LmOtsSha256N32W4`].
#[derive(Clone, Debug)]
pub struct LmOts<D, const W: u8> {
    digest: D,
    /// LMS leaf number q.
    pub address: u32,
}

impl<D: Digest, const W: u8> From<&[u8; 16]> for LmOts<D, W> {
    fn from(identifier: &[u8; 16]) -> Self {
        Self::inner_iv_init(D::new(), identifier.into())
    }
}

impl<D, const W: u8> InnerUser for LmOts<D, W> {
    type Inner = D;
}

impl<D, const W: u8> IvSizeUser for LmOts<D, W> {
    type IvSize = U16;
}

impl<D: Digest, const W: u8> InnerIvInit for LmOts<D, W> {
    fn inner_iv_init(mut digest: D, identifier: &Iv<Self>) -> Self {
        digest.update(identifier);
        Self { digest, address: 0 }
    }
}

impl<D: Digest + Clone, const W: u8> LmOts<D, W> {
    pub(super) fn identifier_digest(&self) -> D {
        self.digest.clone()
    }

    fn digest_state(&self) -> D {
        let mut digest = self.identifier_digest();
        digest.update(self.address.to_be_bytes());
        digest
    }

    /// Hashes one chain step, or expands a secret element when `hash_index = 255`.
    fn digest(&self, chain_index: u16, hash_index: u8, value: &Output<D>) -> Output<D> {
        let mut digest = self.digest_state();
        digest.update(chain_index.to_be_bytes());
        digest.update([hash_index]);
        digest.update(value);
        digest.finalize()
    }
}

/// Computes the LM-OTS message digest Q from I, q, D_MESG, C, and the message.
pub(crate) fn message_digest<D: Digest>(
    identifier: &[u8],
    index: u32,
    randomizer: &Output<D>,
    message: &[&[u8]],
) -> Output<D> {
    let mut digest = D::new();
    digest.update(identifier);
    digest.update(index.to_be_bytes());
    digest.update(D_MESG.to_be_bytes());
    digest.update(randomizer);
    for part in message {
        digest.update(part);
    }
    digest.finalize()
}

macro_rules! impl_scheme {
    ($width:ty, $digits_per_byte:ty, $checksum_factor:ty) => {
        impl<D: Digest + Clone> winternitz::Scheme for LmOts<D, { <$width>::U8 }>
        where
            D::OutputSize: Mul<$digits_per_byte>
                + Mul<$checksum_factor, Output: Logarithm2<Output: Div<$width>>>,
            Prod<D::OutputSize, $digits_per_byte>: Add<
                    Quot<Log2<Prod<D::OutputSize, $checksum_factor>>, $width>,
                    Output: Add<U1, Output: ArraySize>,
                >,
        {
            const W: u8 = <$width>::U8;
            // u = n * (8 / w), max_checksum = n * (8 / w) * (2^w - 1).
            // p = u + floor(log2(max_checksum) / w) + 1 (RFC 8554, Appendix B).
            type SignatureLength = Sum<
                Sum<
                    Prod<D::OutputSize, $digits_per_byte>,
                    Quot<Log2<Prod<D::OutputSize, $checksum_factor>>, $width>,
                >,
                U1,
            >;

            fn chain(
                &self,
                chain_index: u16,
                hash_index: u8,
                element: &Element<Self>,
            ) -> Element<Self> {
                self.digest(chain_index, hash_index, element)
            }

            #[allow(clippy::integer_division_remainder_used)]
            fn encode(message: &Element<Self>) -> impl Iterator<Item = u8> {
                let checksum_digits =
                    Self::SignatureLength::USIZE - D::OutputSize::USIZE * (8 / <$width>::USIZE);
                winternitz::encode_with_checksum::<{ <$width>::U8 }>(message, checksum_digits)
            }

            fn compress(&self, elements: impl IntoIterator<Item = Element<Self>>) -> Element<Self> {
                let mut digest = self.digest_state();
                digest.update(D_PBLC.to_be_bytes());
                for element in elements {
                    digest.update(element);
                }
                digest.finalize()
            }

            fn generate(&self, key: &Element<Self>) -> impl Iterator<Item = Element<Self>> {
                (0..Self::SignatureLength::U16)
                    .map(move |chain_index| self.digest(chain_index, 0xff, key))
            }
        }
    };
}

// Arguments: w, 8 / w, (8 / w) * (2^w - 1).
impl_scheme!(U1, U8, U8);
impl_scheme!(U2, U4, U12);
impl_scheme!(U4, U2, U30);
impl_scheme!(U8, U1, U255);

macro_rules! impl_typecode {
    ($digest:ty, $first_typecode:literal) => {
        impl<const W: u8> TypeCode for LmOts<$digest, W> {
            const TYPECODE: u32 = $first_typecode
                + match W {
                    1 => 0,
                    2 => 1,
                    4 => 2,
                    8 => 3,
                    _ => panic!("Invalid W parameter"),
                };
        }
    };
}

impl_typecode!(sha2::Sha256, 0x01);
impl_typecode!(Sha256_192, 0x05);
impl_typecode!(Shake256_256, 0x09);
impl_typecode!(Shake256_192, 0x0d);

/// LMOTS_SHA256_N32_W1.
pub type LmOtsSha256N32W1 = LmOts<sha2::Sha256, 1>;
/// LMOTS_SHA256_N32_W2.
pub type LmOtsSha256N32W2 = LmOts<sha2::Sha256, 2>;
/// LMOTS_SHA256_N32_W4.
pub type LmOtsSha256N32W4 = LmOts<sha2::Sha256, 4>;
/// LMOTS_SHA256_N32_W8.
pub type LmOtsSha256N32W8 = LmOts<sha2::Sha256, 8>;

/// LMOTS_SHA256_N24_W1.
pub type LmOtsSha256N24W1 = LmOts<Sha256_192, 1>;
/// LMOTS_SHA256_N24_W2.
pub type LmOtsSha256N24W2 = LmOts<Sha256_192, 2>;
/// LMOTS_SHA256_N24_W4.
pub type LmOtsSha256N24W4 = LmOts<Sha256_192, 4>;
/// LMOTS_SHA256_N24_W8.
pub type LmOtsSha256N24W8 = LmOts<Sha256_192, 8>;

/// LMOTS_SHAKE_N32_W1.
pub type LmOtsShakeN32W1 = LmOts<Shake256_256, 1>;
/// LMOTS_SHAKE_N32_W2.
pub type LmOtsShakeN32W2 = LmOts<Shake256_256, 2>;
/// LMOTS_SHAKE_N32_W4.
pub type LmOtsShakeN32W4 = LmOts<Shake256_256, 4>;
/// LMOTS_SHAKE_N32_W8.
pub type LmOtsShakeN32W8 = LmOts<Shake256_256, 8>;

/// LMOTS_SHAKE_N24_W1.
pub type LmOtsShakeN24W1 = LmOts<Shake256_192, 1>;
/// LMOTS_SHAKE_N24_W2.
pub type LmOtsShakeN24W2 = LmOts<Shake256_192, 2>;
/// LMOTS_SHAKE_N24_W4.
pub type LmOtsShakeN24W4 = LmOts<Shake256_192, 4>;
/// LMOTS_SHAKE_N24_W8.
pub type LmOtsShakeN24W8 = LmOts<Shake256_192, 8>;

/// An LM-OTS signature in RFC 8554.
#[repr(C)]
#[derive(Immutable, FromBytes, IntoBytes, Unaligned, KnownLayout, ByteEq, ByteHash)]
pub struct Signature<S: winternitz::Scheme> {
    /// The LM-OTS typecode.
    pub typecode: big_endian::U32,
    /// The LM-OTS randomizer C.
    pub randomizer: Element<S>,
    /// The LM-OTS chain elements Y.
    pub signature: winternitz::Signature<S>,
}

impl<S: winternitz::Scheme> Debug for Signature<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Signature")
            .field("typecode", &self.typecode.get())
            .field("randomizer", &self.randomizer)
            .field("signature", &self.signature)
            .finish()
    }
}

impl<S: winternitz::Scheme> Clone for Signature<S> {
    fn clone(&self) -> Self {
        Self {
            typecode: self.typecode,
            randomizer: self.randomizer.clone(),
            signature: self.signature.clone(),
        }
    }
}

impl<S: winternitz::Scheme> Copy for Signature<S>
where
    Element<S>: Copy,
    winternitz::Signature<S>: Copy,
{
}

impl<S: winternitz::Scheme> AsRef<[u8]> for Signature<S>
where
    Self: IntoBytes + Immutable,
{
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl<'a, S: winternitz::Scheme> TryFrom<&'a [u8]> for Signature<S>
where
    Self: FromBytes,
{
    type Error = zerocopy::SizeError<&'a [u8], Self>;

    fn try_from(bytes: &'a [u8]) -> Result<Self, Self::Error> {
        Self::read_from_bytes(bytes)
    }
}

impl<S: winternitz::Scheme> SignatureEncoding for Signature<S>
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

/// A standalone LM-OTS signing key with address zero.
///
/// Use a fresh secret seed and identifier for each key. Rebuilding a key
/// from the same inputs would let you reuse a one-time key.
#[derive(zeroize::ZeroizeOnDrop)]
pub struct SigningKey<S: winternitz::Scheme> {
    /// The private key element.
    pub priavte_key: Element<S>,
    /// The verifying key derived from the private key and seed.
    #[zeroize(skip)]
    pub verifying_key: VerifyingKey<S>,
}

impl<S: winternitz::Scheme> Debug for SigningKey<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SigningKey")
            .field("verifying_key", &self.verifying_key)
            .finish_non_exhaustive()
    }
}

impl<S: winternitz::Scheme> SigningKey<S> {
    /// Creates a key from a uniformly random secret seed and public identifier.
    pub fn new(priavte_key: Element<S>, public_seed: impl Into<Iv<S>>) -> Self {
        let public_seed = public_seed.into();
        let scheme = S::inner_iv_init(S::Inner::new(), &public_seed);
        let root = scheme.verifying_key(&priavte_key);
        Self {
            priavte_key,
            verifying_key: VerifyingKey {
                seed: public_seed,
                root,
            },
        }
    }
}

impl<S: winternitz::Scheme> Generate for SigningKey<S> {
    fn try_generate_from_rng<R: TryCryptoRng + ?Sized>(rng: &mut R) -> Result<Self, R::Error> {
        let private_seed = Element::<S>::try_generate_from_rng(rng)?;
        let identifier = Iv::<S>::try_generate_from_rng(rng)?;
        Ok(Self::new(private_seed, identifier))
    }
}

impl<S: winternitz::Scheme + TypeCode> SigningKey<S> {
    /// Consumes the key and signs a message with a fresh randomizer.
    ///
    /// The key is not consumed if the RNG fails.
    ///
    /// # Errors
    ///
    /// If the RNG fails, returns the RNG error and the key.
    pub fn sign<R: TryCryptoRng + ?Sized>(
        self,
        rng: &mut R,
        message: &[u8],
    ) -> Result<Signature<S>, (R::Error, Self)> {
        let mut randomizer = Element::<S>::default();
        if let Err(error) = rng.try_fill_bytes(&mut randomizer) {
            return Err((error, self));
        }
        let scheme = S::inner_iv_init(S::Inner::new(), &self.verifying_key.seed);
        let digest =
            message_digest::<S::Inner>(&self.verifying_key.seed, 0, &randomizer, &[message]);
        let signature = scheme.sign(&self.priavte_key, &digest);
        Ok(Signature {
            typecode: S::TYPECODE.into(),
            randomizer,
            signature,
        })
    }
}

impl<S: winternitz::Scheme + TypeCode> MultipartVerifier<Signature<S>> for VerifyingKey<S> {
    fn multipart_verify(&self, msg: &[&[u8]], signature: &Signature<S>) -> Result<(), Error> {
        if signature.typecode.get() != S::TYPECODE {
            return Err(Error::new());
        }
        let scheme = S::inner_iv_init(S::Inner::new(), &self.seed);
        let digest = message_digest::<S::Inner>(&self.seed, 0, &signature.randomizer, msg);
        if scheme.verifying_key_from_signature(&digest, &signature.signature) != self.root {
            return Err(Error::new());
        }
        Ok(())
    }
}

impl<S: winternitz::Scheme + TypeCode> Verifier<Signature<S>> for VerifyingKey<S> {
    fn verify(&self, msg: &[u8], signature: &Signature<S>) -> Result<(), Error> {
        self.multipart_verify(&[msg], signature)
    }
}
