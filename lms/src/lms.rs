//! Leighton-Micali signatures (LMS).

use crate::{LmsParameters, TypeCode, ots::LmOts};
use core::{marker::PhantomData, ops::Mul};
use digest::{
    Digest,
    array::ArraySize,
    consts::{U1, U5, U10, U15, U20, U25, U64},
    typenum::{IsLessOrEqual, True, Unsigned},
};
pub use hbss::wots::VerifyingKey;
use hbss::wots::{Element, MerkleScheme, MessageDigest, Scheme};

const D_LEAF: u16 = 0x8282;
const D_INTR: u16 = 0x8383;

/// LMS using digest `D`, tree height `H`, and `W` bits per LM-OTS digit.
///
/// Heights must be less than 32 so that node addresses fit in `u32`;
/// `W` is 1, 2, 4, or 8. The same digest is used for LM-OTS and tree nodes.
/// RFC 8554 defines typecodes for SHA-256 at heights 5, 10, 15, 20, and 25.
/// Other parameters can be used through [`Scheme`] and [`MerkleScheme`].
#[derive(Clone, Debug)]
pub struct Lms<D, H, const W: u8> {
    ots: LmOts<D, W>,
    height: PhantomData<H>,
}

impl<D: Digest, H: Unsigned, const W: u8> From<&[u8; 16]> for Lms<D, H, W> {
    fn from(identifier: &[u8; 16]) -> Self {
        const { assert!(H::USIZE < 32, "LMS node addresses must fit in u32") };
        Self {
            ots: LmOts::from(identifier),
            height: PhantomData,
        }
    }
}

impl<D: Digest + Clone, H: Unsigned, const W: u8> Scheme for Lms<D, H, W>
where
    LmOts<D, W>: Scheme<Digest = D>,
{
    type Digest = D;
    type Seed = [u8; 16];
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
    LmOts<D, W>: Scheme<Digest = D>,
    H: ArraySize + Mul<U1, Output: IsLessOrEqual<U64, Output = True>>,
{
    type Height = H;
    type Layers = U1;

    fn layer(&mut self, _: u8) {}

    fn leaf(&mut self, leaf: u32) {
        self.ots.address = leaf;
    }

    fn index(&mut self, index: u64) {
        // Height is less than 32, so the index fits in u32.
        self.ots.address = index as u32;
    }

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
    LmOts<D, W>: MessageDigest<Digest = D>,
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

impl<H: Unsigned, const W: u8> TypeCode for Lms<sha2::Sha256, H, W> {
    const TYPECODE: u32 = match H::U32 {
        5 => 5,
        10 => 6,
        15 => 7,
        20 => 8,
        25 => 9,
        _ => panic!("Invalid height"),
    };
}

impl<H: Unsigned, const W: u8> LmsParameters for Lms<sha2::Sha256, H, W>
where
    LmOts<sha2::Sha256, W>: Scheme<Digest = sha2::Sha256>,
{
    type Ots = LmOts<sha2::Sha256, W>;
}

impl<H: Unsigned, const W: u8> digest::common::AlgorithmName for Lms<sha2::Sha256, H, W> {
    fn write_alg_name(f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "LMS_SHA256_M32_H{}", H::U32)
    }
}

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
