#![allow(non_camel_case_types)]

use crate::{
    IndexSize,
    wots::{Element, MerkleScheme, MessageDigest, Scheme},
};
use core::{
    marker::PhantomData,
    ops::{Add, Div, Mul, Sub},
};
use sha2::digest::{
    Digest, Output, OutputSizeUser, XofFixedWrapper,
    array::{Array, ArraySize},
    common::AlgorithmName,
    const_oid::{AssociatedOid, ObjectIdentifier},
    consts::{U1, U2, U3, U4, U5, U6, U7, U8, U10, U12, U16, U20, U32, U64},
    typenum::{
        Eq as TypeEq, IsEqual, IsLessOrEqual, IsNotEqual, Len, Length, NotEq, Prod, Quot, Sum,
        True, Unsigned,
    },
};

#[cfg(feature = "spki")]
use hbss::Spki;

#[cfg(feature = "spki")]
use spki::{
    AlgorithmIdentifier, AssociatedAlgorithmIdentifier,
    der::asn1::{AnyRef, BitStringRef},
};

#[cfg(all(feature = "spki", feature = "alloc"))]
use spki::der::{self, Length as DerLength, Writer};

/// RFC 8391 implementation with Merkle height `H` and `L` hypertree layers.
///
/// This is a generic implementation viable for any digest `D` and any hypertree parameters `H` and
/// `L`. See the type aliases within this module for RFC 8391 compliant parameter sets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Generic<D: OutputSizeUser, H, L> {
    /// The full signature index, shared by all hypertree layers.
    pub index: u64,
    /// The current hypertree layer, numbered from zero.
    pub layer: u8,
    digest: D,
    parameters: PhantomData<(H, L)>,
}

impl<D: OutputSizeUser, H, L> Generic<D, H, L> {
    // SP 800-208's 192-bit parameter sets use four-byte domain prefixes.
    const PREFIX_LEN: usize = if D::OutputSize::USIZE == 24 {
        4
    } else {
        D::OutputSize::USIZE
    };
}

impl<D: Digest, H, L> From<&Output<D>> for Generic<D, H, L> {
    // RFC 8391, Section 5.1 (PRF initialization).
    fn from(seed: &Output<D>) -> Self {
        let mut digest = D::new();
        let mut prefix = Output::<D>::default();
        prefix[D::OutputSize::USIZE - 1] = 3;
        digest.update(&prefix[D::OutputSize::USIZE - Self::PREFIX_LEN..]);
        digest.update(seed);
        Self {
            index: 0,
            layer: 0,
            digest,
            parameters: PhantomData,
        }
    }
}

impl<D: Digest + Clone, H: Unsigned, L> Generic<D, H, L> {
    // RFC 8391, Sections 2.5 and 5.1 (addressed PRF).
    fn prf(&self, kind: u8, high_index: u32, low_index: u32, bit_mask: u8) -> Output<D> {
        let index = self.index >> (usize::from(self.layer) * H::USIZE);
        let tree = index >> H::USIZE;
        let address = index & ((1u64 << H::USIZE) - 1);
        let mut digest = self.digest.clone();
        digest.update(u32::from(self.layer).to_be_bytes());
        digest.update(tree.to_be_bytes());
        digest.update([0; 3]);
        digest.update([kind]);
        // D tree addresses have a zero padding word instead of a leaf address.
        digest.update(if kind == 2 { 0 } else { address }.to_be_bytes());
        digest.update(high_index.to_be_bytes());
        digest.update(low_index.to_be_bytes());
        digest.update([0; 3]);
        digest.update([bit_mask]);
        digest.finalize()
    }
}

impl<D: Digest + Clone, H, L> MerkleScheme for Generic<D, H, L>
where
    D::OutputSize: Mul<U2, Output: Add<U3, Output: ArraySize>>,
    Sum<Prod<D::OutputSize, U2>, U3>: Len<Output: ArraySize>,
    H: ArraySize
        + IsLessOrEqual<U32, Output = True>
        + Mul<L, Output: IsLessOrEqual<U64, Output = True>>,
    L: ArraySize + Sub<U1, Output: ArraySize>,
{
    type Height = H;
    type Layers = L;

    // RFC 8391, Section 2.5 (layer address).
    fn layer(&mut self, layer: u8) {
        self.layer = layer;
    }

    // RFC 8391, Sections 2.5 and 4.2.4 (OTS address selection).
    fn leaf(&mut self, leaf: u32) {
        let shift = usize::from(self.layer) * H::USIZE;
        let mask = ((1u64 << H::USIZE) - 1) << shift;
        self.index = (self.index & !mask) | (u64::from(leaf) << shift);
    }

    // RFC 8391, Section 4.1.3 (private-key index).
    fn index(&mut self) -> &mut u64 {
        &mut self.index
    }

    // RFC 8391, Section 4.1.10, Algorithm 13 (parent reconstruction).
    fn parent(
        &self,
        height: u8,
        index: u32,
        node: &Element<Self>,
        sibling: &Element<Self>,
    ) -> (Element<Self>, u32) {
        let (left, right) = if index.is_multiple_of(2) {
            (node, sibling)
        } else {
            (sibling, node)
        };
        let index = index / 2;
        (
            self.rand_hash(2, u32::from(height), index, left, right),
            index,
        )
    }
}

impl<D: Digest + Clone, H: Unsigned, L> Generic<D, H, L> {
    // RFC 8391, Section 4.1.4, Algorithm 7 (RAND_HASH).
    // Uses L-tree (kind 1) and hash tree (kind 2) addresses.
    fn rand_hash(
        &self,
        kind: u8,
        height: u32,
        index: u32,
        left: &Output<D>,
        right: &Output<D>,
    ) -> Output<D> {
        let key = self.prf(kind, height, index, 0);
        let bm_0 = self.prf(kind, height, index, 1);
        let bm_1 = self.prf(kind, height, index, 2);

        let mut h = D::new();
        let mut index = 0;
        let mut prefix = Output::<D>::default();
        prefix[D::OutputSize::USIZE - 1] = 1;
        h.update(&prefix[D::OutputSize::USIZE - Generic::<D, H, L>::PREFIX_LEN..]);

        h.update(&key);
        h.update(bm_0.map(|x| {
            let byte = x ^ left[index];
            index += 1;
            byte
        }));
        index = 0;
        h.update(bm_1.map(|x| {
            let byte = x ^ right[index];
            index += 1;
            byte
        }));
        h.finalize()
    }
}

impl<D: Digest + Clone, H: Unsigned, L> Scheme for Generic<D, H, L>
where
    D::OutputSize: Mul<U2, Output: Add<U3, Output: ArraySize>>,
    Sum<Prod<D::OutputSize, U2>, U3>: Len<Output: ArraySize>,
{
    type Digest = D;
    type Seed = Output<D>;

    const W: u32 = 4;
    type SignatureLength = Sum<Prod<D::OutputSize, U2>, U3>;

    // RFC 8391, Section 3.1.2, Algorithm 2 (single chain step).
    fn chain(&self, chain_index: u32, hash_index: u32, element: &Element<Self>) -> Element<Self> {
        let key = self.prf(0, chain_index, hash_index, 0);
        let bm = self.prf(0, chain_index, hash_index, 1);
        let mut index = 0;

        let mut digest = D::new();
        let prefix = Output::<D>::default();
        digest.update(&prefix[D::OutputSize::USIZE - Generic::<D, H, L>::PREFIX_LEN..]);

        digest.update(&key);
        digest.update(bm.map(|x| {
            let byte = x ^ element[index];
            index += 1;
            byte
        }));
        digest.finalize()
    }

    // RFC 8391, Sections 2.6 and 3.1.5 (digits and checksum).
    fn encode(message: &Element<Self>) -> impl Iterator<Item = u32> {
        crate::wots::encode::<4>(message, 3)
    }

    // RFC 8391, Section 4.1.5, Algorithm 8 (ltree).
    fn compress(&self, elements: impl IntoIterator<Item = Element<Self>>) -> Element<Self> {
        let mut layers = Array::<Element<Self>, Length<Self::SignatureLength>>::default();
        let mut len = 0u32;

        for mut node in elements {
            let mut height = 0u32;
            let mut index = len;

            while index % 2 == 1 {
                node = self.rand_hash(1, height, index / 2, &layers[height as usize], &node);
                index /= 2;
                height += 1;
            }

            layers[height as usize] = node;
            len += 1;
        }

        let first_height = len.trailing_zeros() as usize;
        let mut root = Element::<Self>::default();

        for (height, layer) in layers.into_iter().enumerate().skip(first_height) {
            if len & (1 << height) != 0 {
                root = if height == first_height {
                    layer
                } else {
                    self.rand_hash(
                        1,
                        u32::try_from(height).expect("height never exceeds 8"),
                        (len >> height) / 2,
                        &layer,
                        &root,
                    )
                };
            }
        }

        root
    }

    // RFC 8391, Section 3.1.7 (WOTS+ secret-element generation).
    fn generate(&self, key: &Element<Self>) -> impl Iterator<Item = Element<Self>> {
        (0..Self::SignatureLength::U32).map(move |i| {
            let mut digest = D::new();
            digest.update(&{
                let mut prefix = Output::<D>::default();
                prefix[D::OutputSize::USIZE - 1] = 3;
                prefix
            });
            digest.update(key);
            digest.update([0; 28]);
            digest.update(i.to_be_bytes());
            digest.finalize()
        })
    }
}

impl<D: Digest + Clone, H, L> MessageDigest for Generic<D, H, L>
where
    D::OutputSize: Mul<U2, Output: Add<U3, Output: ArraySize>>,
    Sum<Prod<D::OutputSize, U2>, U3>: Len<Output: ArraySize>,
    H: Unsigned + IsLessOrEqual<U32, Output = True>,
{
    // RFC 8391, Sections 4.1.9, 4.2.4 and 5.1 (H_msg).
    // Algorithms 12 and 16 hash R || root || toByte(index, n) || M.
    fn message_digest(
        &self,
        message: &[&[u8]],
        randomizer: &Element<Self>,
        root: &Element<Self>,
    ) -> Element<Self> {
        let mut digest = D::new();
        let mut prefix = Output::<D>::default();
        prefix[D::OutputSize::USIZE - 1] = 2;
        digest.update(&prefix[D::OutputSize::USIZE - Self::PREFIX_LEN..]);
        digest.update(randomizer);
        digest.update(root);

        let mut encoded_index = Output::<D>::default();
        let index = self.index.to_be_bytes();
        encoded_index[D::OutputSize::USIZE - index.len()..].copy_from_slice(&index);
        digest.update(encoded_index);
        for part in message {
            digest.update(part);
        }
        digest.finalize()
    }
}

impl<D: OutputSizeUser, H, L: Unsigned> AssociatedOid for Generic<D, H, L> {
    const OID: ObjectIdentifier = if L::USIZE == 1 {
        ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.6.34")
    } else {
        ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.6.35")
    };
}

#[cfg(feature = "spki")]
impl<D: OutputSizeUser, H, L: Unsigned> AssociatedAlgorithmIdentifier for Generic<D, H, L> {
    type Params = AnyRef<'static>;

    const ALGORITHM_IDENTIFIER: AlgorithmIdentifier<Self::Params> = AlgorithmIdentifier {
        oid: Self::OID,
        parameters: None,
    };
}

// The equality bits select the fixed XMSS width or the rounded-up XMSSMT width.
type XmssMtIndexSize<H, L> = Prod<Quot<Sum<Prod<H, L>, U7>, U8>, NotEq<L, U1>>;

#[cfg(feature = "spki")]
// RFC 8391, Appendices B.1 and C.1 (parameter identifiers).
const fn parameter_id(height: u64, layers: u64, xmss_base: u32, xmssmt_base: u32) -> u32 {
    match (height, layers) {
        (10, 1) => xmss_base + 1,
        (16, 1) => xmss_base + 2,
        (20, 1) => xmss_base + 3,
        (10, 2) => xmssmt_base + 1,
        (5, 4) => xmssmt_base + 2,
        (20, 2) => xmssmt_base + 3,
        (10, 4) => xmssmt_base + 4,
        (5, 8) => xmssmt_base + 5,
        (20, 3) => xmssmt_base + 6,
        (10, 6) => xmssmt_base + 7,
        (5, 12) => xmssmt_base + 8,
        _ => panic!("unsupported XMSS parameter set for SPKI"),
    }
}

macro_rules! impl_parameters {
    ($hash:ty, $family:literal, $xmss_base:expr, $xmssmt_base:expr) => {
        impl<H, L> IndexSize for Generic<$hash, H, L>
        where
            L: ArraySize + IsEqual<U1> + IsNotEqual<U1>,
            H: ArraySize + Mul<L, Output: Add<U7, Output: Div<U8, Output: Mul<NotEq<L, U1>>>>>,
            U4: Mul<TypeEq<L, U1>, Output: Add<XmssMtIndexSize<H, L>, Output: ArraySize>>,
        {
            type Size = Sum<Prod<U4, TypeEq<L, U1>>, XmssMtIndexSize<H, L>>;
        }

        #[cfg(feature = "spki")]
        impl<H: Unsigned, L: Unsigned> Spki for Generic<$hash, H, L>
        where
            Self: Scheme<Digest = $hash, Seed = Output<$hash>>,
        {
            #[cfg(feature = "alloc")]
            // RFC 8391, Sections 4.1.7 and 4.2.2 (public-key size).
            fn key_len(_key: &crate::VerifyingKey<Self>) -> DerLength {
                DerLength::new(4 + 2 * <$hash as OutputSizeUser>::OutputSize::U32)
            }

            #[cfg(feature = "alloc")]
            // RFC 8391, Sections 4.1.7 and 4.2.2 (public-key serialization).
            fn encode_key(
                key: &crate::VerifyingKey<Self>,
                writer: &mut impl Writer,
            ) -> der::Result<()> {
                let identifier = const { parameter_id(H::U64, L::U64, $xmss_base, $xmssmt_base) };
                writer.write(&identifier.to_be_bytes())?;
                writer.write(&key.root)?;
                writer.write(&key.seed)
            }

            // RFC 8391, Sections 4.1.7 and 4.2.2 (public-key parsing).
            fn decode_key(key: BitStringRef<'_>) -> Option<crate::VerifyingKey<Self>> {
                let expected = const { parameter_id(H::U64, L::U64, $xmss_base, $xmssmt_base) };
                let bytes = key.as_bytes()?;
                let (identifier, bytes) = bytes.split_at_checked(4)?;
                if identifier != expected.to_be_bytes() {
                    return None;
                }
                let (root, seed) =
                    bytes.split_at_checked(<$hash as OutputSizeUser>::OutputSize::USIZE)?;
                Some(crate::VerifyingKey {
                    root: root.try_into().ok()?,
                    seed: seed.try_into().ok()?,
                })
            }
        }

        impl<H: Unsigned, L: Unsigned> AlgorithmName for Generic<$hash, H, L> {
            // RFC 8391, Sections 5.3 and 5.4 (parameter-set names).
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

impl_parameters!(sha2::Sha256, "SHA2", 0, 0);
impl_parameters!(sha2::Sha512, "SHA2", 3, 8);
impl_parameters!(XofFixedWrapper<shake::Shake128, U32>, "SHAKE", 6, 16);
impl_parameters!(XofFixedWrapper<shake::Shake256, U64>, "SHAKE", 9, 24);

/// RFC 8391 `XMSS-SHA2_10_256` parameter set.
pub type XmssSha2_10_256 = Generic<sha2::Sha256, U10, U1>;

/// RFC 8391 `XMSS-SHA2_16_256` parameter set.
pub type XmssSha2_16_256 = Generic<sha2::Sha256, U16, U1>;

/// RFC 8391 `XMSS-SHA2_20_256` parameter set.
pub type XmssSha2_20_256 = Generic<sha2::Sha256, U20, U1>;

/// RFC 8391 `XMSS-SHA2_10_512` parameter set.
pub type XmssSha2_10_512 = Generic<sha2::Sha512, U10, U1>;

/// RFC 8391 `XMSS-SHA2_16_512` parameter set.
pub type XmssSha2_16_512 = Generic<sha2::Sha512, U16, U1>;

/// RFC 8391 `XMSS-SHA2_20_512` parameter set.
pub type XmssSha2_20_512 = Generic<sha2::Sha512, U20, U1>;

/// RFC 8391 `XMSS-SHAKE_10_256` parameter set.
pub type XmssShake_10_256 = Generic<XofFixedWrapper<shake::Shake128, U32>, U10, U1>;

/// RFC 8391 `XMSS-SHAKE_16_256` parameter set.
pub type XmssShake_16_256 = Generic<XofFixedWrapper<shake::Shake128, U32>, U16, U1>;

/// RFC 8391 `XMSS-SHAKE_20_256` parameter set.
pub type XmssShake_20_256 = Generic<XofFixedWrapper<shake::Shake128, U32>, U20, U1>;

/// RFC 8391 `XMSS-SHAKE_10_512` parameter set.
pub type XmssShake_10_512 = Generic<XofFixedWrapper<shake::Shake256, U64>, U10, U1>;

/// RFC 8391 `XMSS-SHAKE_16_512` parameter set.
pub type XmssShake_16_512 = Generic<XofFixedWrapper<shake::Shake256, U64>, U16, U1>;

/// RFC 8391 `XMSS-SHAKE_20_512` parameter set.
pub type XmssShake_20_512 = Generic<XofFixedWrapper<shake::Shake256, U64>, U20, U1>;

/// RFC 8391 `XMSSMT-SHA2_20/2_256` parameter set.
pub type XmssMtSha2_20_2_256 = Generic<sha2::Sha256, U10, U2>;

/// RFC 8391 `XMSSMT-SHA2_20/4_256` parameter set.
pub type XmssMtSha2_20_4_256 = Generic<sha2::Sha256, U5, U4>;

/// RFC 8391 `XMSSMT-SHA2_40/2_256` parameter set.
pub type XmssMtSha2_40_2_256 = Generic<sha2::Sha256, U20, U2>;

/// RFC 8391 `XMSSMT-SHA2_40/4_256` parameter set.
pub type XmssMtSha2_40_4_256 = Generic<sha2::Sha256, U10, U4>;

/// RFC 8391 `XMSSMT-SHA2_40/8_256` parameter set.
pub type XmssMtSha2_40_8_256 = Generic<sha2::Sha256, U5, U8>;

/// RFC 8391 `XMSSMT-SHA2_60/3_256` parameter set.
pub type XmssMtSha2_60_3_256 = Generic<sha2::Sha256, U20, U3>;

/// RFC 8391 `XMSSMT-SHA2_60/6_256` parameter set.
pub type XmssMtSha2_60_6_256 = Generic<sha2::Sha256, U10, U6>;

/// RFC 8391 `XMSSMT-SHA2_60/12_256` parameter set.
pub type XmssMtSha2_60_12_256 = Generic<sha2::Sha256, U5, U12>;

/// RFC 8391 `XMSSMT-SHA2_20/2_512` parameter set.
pub type XmssMtSha2_20_2_512 = Generic<sha2::Sha512, U10, U2>;

/// RFC 8391 `XMSSMT-SHA2_20/4_512` parameter set.
pub type XmssMtSha2_20_4_512 = Generic<sha2::Sha512, U5, U4>;

/// RFC 8391 `XMSSMT-SHA2_40/2_512` parameter set.
pub type XmssMtSha2_40_2_512 = Generic<sha2::Sha512, U20, U2>;

/// RFC 8391 `XMSSMT-SHA2_40/4_512` parameter set.
pub type XmssMtSha2_40_4_512 = Generic<sha2::Sha512, U10, U4>;

/// RFC 8391 `XMSSMT-SHA2_40/8_512` parameter set.
pub type XmssMtSha2_40_8_512 = Generic<sha2::Sha512, U5, U8>;

/// RFC 8391 `XMSSMT-SHA2_60/3_512` parameter set.
pub type XmssMtSha2_60_3_512 = Generic<sha2::Sha512, U20, U3>;

/// RFC 8391 `XMSSMT-SHA2_60/6_512` parameter set.
pub type XmssMtSha2_60_6_512 = Generic<sha2::Sha512, U10, U6>;

/// RFC 8391 `XMSSMT-SHA2_60/12_512` parameter set.
pub type XmssMtSha2_60_12_512 = Generic<sha2::Sha512, U5, U12>;

/// RFC 8391 `XMSSMT-SHAKE_20/2_256` parameter set.
pub type XmssMtShake_20_2_256 = Generic<XofFixedWrapper<shake::Shake128, U32>, U10, U2>;

/// RFC 8391 `XMSSMT-SHAKE_20/4_256` parameter set.
pub type XmssMtShake_20_4_256 = Generic<XofFixedWrapper<shake::Shake128, U32>, U5, U4>;

/// RFC 8391 `XMSSMT-SHAKE_40/2_256` parameter set.
pub type XmssMtShake_40_2_256 = Generic<XofFixedWrapper<shake::Shake128, U32>, U20, U2>;

/// RFC 8391 `XMSSMT-SHAKE_40/4_256` parameter set.
pub type XmssMtShake_40_4_256 = Generic<XofFixedWrapper<shake::Shake128, U32>, U10, U4>;

/// RFC 8391 `XMSSMT-SHAKE_40/8_256` parameter set.
pub type XmssMtShake_40_8_256 = Generic<XofFixedWrapper<shake::Shake128, U32>, U5, U8>;

/// RFC 8391 `XMSSMT-SHAKE_60/3_256` parameter set.
pub type XmssMtShake_60_3_256 = Generic<XofFixedWrapper<shake::Shake128, U32>, U20, U3>;

/// RFC 8391 `XMSSMT-SHAKE_60/6_256` parameter set.
pub type XmssMtShake_60_6_256 = Generic<XofFixedWrapper<shake::Shake128, U32>, U10, U6>;

/// RFC 8391 `XMSSMT-SHAKE_60/12_256` parameter set.
pub type XmssMtShake_60_12_256 = Generic<XofFixedWrapper<shake::Shake128, U32>, U5, U12>;

/// RFC 8391 `XMSSMT-SHAKE_20/2_512` parameter set.
pub type XmssMtShake_20_2_512 = Generic<XofFixedWrapper<shake::Shake256, U64>, U10, U2>;

/// RFC 8391 `XMSSMT-SHAKE_20/4_512` parameter set.
pub type XmssMtShake_20_4_512 = Generic<XofFixedWrapper<shake::Shake256, U64>, U5, U4>;

/// RFC 8391 `XMSSMT-SHAKE_40/2_512` parameter set.
pub type XmssMtShake_40_2_512 = Generic<XofFixedWrapper<shake::Shake256, U64>, U20, U2>;

/// RFC 8391 `XMSSMT-SHAKE_40/4_512` parameter set.
pub type XmssMtShake_40_4_512 = Generic<XofFixedWrapper<shake::Shake256, U64>, U10, U4>;

/// RFC 8391 `XMSSMT-SHAKE_40/8_512` parameter set.
pub type XmssMtShake_40_8_512 = Generic<XofFixedWrapper<shake::Shake256, U64>, U5, U8>;

/// RFC 8391 `XMSSMT-SHAKE_60/3_512` parameter set.
pub type XmssMtShake_60_3_512 = Generic<XofFixedWrapper<shake::Shake256, U64>, U20, U3>;

/// RFC 8391 `XMSSMT-SHAKE_60/6_512` parameter set.
pub type XmssMtShake_60_6_512 = Generic<XofFixedWrapper<shake::Shake256, U64>, U10, U6>;

/// RFC 8391 `XMSSMT-SHAKE_60/12_512` parameter set.
pub type XmssMtShake_60_12_512 = Generic<XofFixedWrapper<shake::Shake256, U64>, U5, U12>;
