//! Leighton-Micali signatures (LMS).

use crate::{LmsParameters, Sha256_192, Shake256_192, Shake256_256, TypeCode, ots::LmOts};
use core::{marker::PhantomData, ops::Mul};
use digest::{
    Digest,
    array::ArraySize,
    common::{InnerIvInit, InnerUser, Iv, IvSizeUser},
    consts::{U1, U5, U10, U15, U16, U20, U25, U64},
    typenum::{IsLessOrEqual, True, Unsigned},
};
pub use hbss::VerifyingKey;
use hbss::wots::{Element, MerkleScheme, MessageDigest, Scheme};

const D_LEAF: u16 = 0x8282;
const D_INTR: u16 = 0x8383;

/// LMS using digest `D`, tree height `H`, and `W` bits per LM-OTS digit.
///
/// Heights must be less than 32 so that node addresses fit in `u32`;
/// `W` is 1, 2, 4, or 8. The same digest is used for LM-OTS and tree nodes.
/// RFC 8554 and RFC 9858 define typecodes at heights 5, 10, 15, 20, and 25.
/// Other parameters can be used through [`Scheme`] and [`MerkleScheme`].
#[derive(Clone, Debug)]
pub struct Lms<D, H, const W: u8> {
    ots: LmOts<D, W>,
    height: PhantomData<H>,
}

impl<D: Digest, H: Unsigned, const W: u8> From<&[u8; 16]> for Lms<D, H, W> {
    fn from(identifier: &[u8; 16]) -> Self {
        Self::inner_iv_init(D::new(), identifier.into())
    }
}

impl<D, H, const W: u8> InnerUser for Lms<D, H, W> {
    type Inner = D;
}

impl<D, H, const W: u8> IvSizeUser for Lms<D, H, W> {
    type IvSize = U16;
}

impl<D: Digest, H: Unsigned, const W: u8> InnerIvInit for Lms<D, H, W> {
    fn inner_iv_init(digest: D, identifier: &Iv<Self>) -> Self {
        const { assert!(H::USIZE < 32, "LMS node addresses must fit in u32") };
        Self {
            ots: LmOts::inner_iv_init(digest, identifier),
            height: PhantomData,
        }
    }
}

impl<D: Digest + Clone, H: Unsigned, const W: u8> Scheme for Lms<D, H, W>
where
    LmOts<D, W>: Scheme<Inner = D>,
{
    type SignatureLength = <LmOts<D, W> as Scheme>::SignatureLength;
    const W: u8 = W;

    fn chain(&self, chain_index: u16, hash_index: u8, element: &Element<Self>) -> Element<Self> {
        self.ots.chain(chain_index, hash_index, element)
    }

    fn encode(message: &Element<Self>) -> impl Iterator<Item = u8> {
        LmOts::<D, W>::encode(message)
    }

    fn compress(&self, elements: impl IntoIterator<Item = Element<Self>>) -> Element<Self> {
        // RFC 8554, Section 5.3: hash the LM-OTS public key into an LMS leaf.
        let key = self.ots.compress(elements);
        let mut digest = self.ots.identifier_digest();
        digest.update(((1u32 << H::U32) + self.ots.address).to_be_bytes());
        digest.update(D_LEAF.to_be_bytes());
        digest.update(key);
        digest.finalize()
    }

    fn generate(&self, key: &Element<Self>) -> impl Iterator<Item = Element<Self>> {
        self.ots.generate(key)
    }
}

impl<D: Digest + Clone, H, const W: u8> MerkleScheme for Lms<D, H, W>
where
    LmOts<D, W>: Scheme<Inner = D>,
    H: ArraySize + Mul<U1, Output: IsLessOrEqual<U64, Output = True>>,
{
    type Height = H;
    type Layers = U1;

    fn layer(&mut self, _: u8) {}

    fn leaf(&mut self, leaf: u32) {
        self.ots.address = leaf;
    }

    #[allow(clippy::cast_possible_truncation, clippy::as_conversions)]
    fn index(&mut self, index: u64) {
        // Height is <= 32, so the index fits in u32.
        self.ots.address = index as u32;
    }

    #[allow(clippy::integer_division_remainder_used)]
    fn parent(
        &self,
        height: u8,
        index: u32,
        node: &Element<Self>,
        sibling: &Element<Self>,
    ) -> (Element<Self>, u32) {
        // The cache uses zero-based indices within each tree level; RFC 8554
        // numbers nodes from the root (1), with leaves starting at 2^h.
        let parent = index / 2;
        let address = (1u32 << (H::U32 - u32::from(height) - 1)) + parent;
        let mut digest = self.ots.identifier_digest();
        digest.update(address.to_be_bytes());
        digest.update(D_INTR.to_be_bytes());
        let (left, right) = if index % 2 == 0 {
            (node, sibling)
        } else {
            (sibling, node)
        };
        digest.update(left);
        digest.update(right);
        (digest.finalize(), parent)
    }
}

impl<D: Digest + Clone, H: Unsigned, const W: u8> MessageDigest for Lms<D, H, W>
where
    LmOts<D, W>: MessageDigest<Inner = D>,
{
    fn message_digest(
        &self,
        message: &[&[u8]],
        randomizer: &Element<Self>,
        root: &Element<Self>,
    ) -> Element<Self> {
        self.ots.message_digest(message, randomizer, root)
    }
}

macro_rules! impl_parameters {
    ($digest:ty, $name:literal, $first_typecode:literal) => {
        impl<H: Unsigned, const W: u8> TypeCode for Lms<$digest, H, W> {
            const TYPECODE: u32 = $first_typecode
                + match H::U32 {
                    5 => 0,
                    10 => 1,
                    15 => 2,
                    20 => 3,
                    25 => 4,
                    _ => panic!("Invalid height"),
                };
        }

        impl<H: Unsigned, const W: u8> LmsParameters for Lms<$digest, H, W>
        where
            LmOts<$digest, W>: Scheme<Inner = $digest>,
        {
            type Ots = LmOts<$digest, W>;
        }

        impl<H: Unsigned, const W: u8> digest::common::AlgorithmName for Lms<$digest, H, W> {
            fn write_alg_name(f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                write!(f, concat!($name, "_H{}"), H::U32)
            }
        }
    };
}

impl_parameters!(sha2::Sha256, "LMS_SHA256_M32", 0x05);
impl_parameters!(Sha256_192, "LMS_SHA256_M24", 0x0a);
impl_parameters!(Shake256_256, "LMS_SHAKE_M32", 0x0f);
impl_parameters!(Shake256_192, "LMS_SHAKE_M24", 0x14);

/// LMS_SHA256_M32_H5 with `W` bits per LM-OTS digit.
pub type LmsSha256M32H5<const W: u8 = 4> = Lms<sha2::Sha256, U5, W>;
/// LMS_SHA256_M32_H10 with `W` bits per LM-OTS digit.
pub type LmsSha256M32H10<const W: u8 = 4> = Lms<sha2::Sha256, U10, W>;
/// LMS_SHA256_M32_H15 with `W` bits per LM-OTS digit.
pub type LmsSha256M32H15<const W: u8 = 4> = Lms<sha2::Sha256, U15, W>;
/// LMS_SHA256_M32_H20 with `W` bits per LM-OTS digit.
pub type LmsSha256M32H20<const W: u8 = 4> = Lms<sha2::Sha256, U20, W>;
/// LMS_SHA256_M32_H25 with `W` bits per LM-OTS digit.
pub type LmsSha256M32H25<const W: u8 = 4> = Lms<sha2::Sha256, U25, W>;

/// LMS_SHA256_M24_H5 with `W` bits per LM-OTS digit.
pub type LmsSha256M24H5<const W: u8 = 4> = Lms<Sha256_192, U5, W>;
/// LMS_SHA256_M24_H10 with `W` bits per LM-OTS digit.
pub type LmsSha256M24H10<const W: u8 = 4> = Lms<Sha256_192, U10, W>;
/// LMS_SHA256_M24_H15 with `W` bits per LM-OTS digit.
pub type LmsSha256M24H15<const W: u8 = 4> = Lms<Sha256_192, U15, W>;
/// LMS_SHA256_M24_H20 with `W` bits per LM-OTS digit.
pub type LmsSha256M24H20<const W: u8 = 4> = Lms<Sha256_192, U20, W>;
/// LMS_SHA256_M24_H25 with `W` bits per LM-OTS digit.
pub type LmsSha256M24H25<const W: u8 = 4> = Lms<Sha256_192, U25, W>;

/// LMS_SHAKE_M32_H5 with `W` bits per LM-OTS digit.
pub type LmsShakeM32H5<const W: u8 = 4> = Lms<Shake256_256, U5, W>;
/// LMS_SHAKE_M32_H10 with `W` bits per LM-OTS digit.
pub type LmsShakeM32H10<const W: u8 = 4> = Lms<Shake256_256, U10, W>;
/// LMS_SHAKE_M32_H15 with `W` bits per LM-OTS digit.
pub type LmsShakeM32H15<const W: u8 = 4> = Lms<Shake256_256, U15, W>;
/// LMS_SHAKE_M32_H20 with `W` bits per LM-OTS digit.
pub type LmsShakeM32H20<const W: u8 = 4> = Lms<Shake256_256, U20, W>;
/// LMS_SHAKE_M32_H25 with `W` bits per LM-OTS digit.
pub type LmsShakeM32H25<const W: u8 = 4> = Lms<Shake256_256, U25, W>;

/// LMS_SHAKE_M24_H5 with `W` bits per LM-OTS digit.
pub type LmsShakeM24H5<const W: u8 = 4> = Lms<Shake256_192, U5, W>;
/// LMS_SHAKE_M24_H10 with `W` bits per LM-OTS digit.
pub type LmsShakeM24H10<const W: u8 = 4> = Lms<Shake256_192, U10, W>;
/// LMS_SHAKE_M24_H15 with `W` bits per LM-OTS digit.
pub type LmsShakeM24H15<const W: u8 = 4> = Lms<Shake256_192, U15, W>;
/// LMS_SHAKE_M24_H20 with `W` bits per LM-OTS digit.
pub type LmsShakeM24H20<const W: u8 = 4> = Lms<Shake256_192, U20, W>;
/// LMS_SHAKE_M24_H25 with `W` bits per LM-OTS digit.
pub type LmsShakeM24H25<const W: u8 = 4> = Lms<Shake256_192, U25, W>;
