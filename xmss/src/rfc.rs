//! RFC 8391 implementation.
#![allow(non_camel_case_types)]

use crate::IndexSize;
use core::{
    marker::PhantomData,
    ops::{Add, Div, Mul},
};
use hbss::{
    merkle,
    winternitz::{self, Element},
};
use sha2::digest::{
    Digest, Output, OutputSizeUser, XofFixedWrapper,
    array::{Array, ArraySize},
    common::{InnerIvInit, InnerUser, Iv, IvSizeUser},
    const_oid::{AssociatedOid, ObjectIdentifier},
    consts::{U0, U1, U2, U3, U4, U5, U7, U8, U10, U11, U16, U20, U32, U64},
    typenum::{
        Eq as TypeEq, IsEqual, IsLessOrEqual, IsNotEqual, Len, Length, NonZero, NotEq, Prod, Quot,
        Sum, True, Unsigned,
    },
};

/// RFC 8391 implementation with digest `Hash`, per-tree height `H`, and hypertree depth `D`.
///
/// Depth is zero for single-tree XMSS. An XMSS^MT scheme has `D + 1` layers.
/// See the type aliases in this module for RFC 8391 parameter sets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Rfc<Hash: OutputSizeUser, H, D> {
    /// The full signature index, shared by all hypertree layers.
    pub index: u64,
    /// The current hypertree layer, numbered from zero.
    pub layer: u8,
    digest: Hash,
    parameters: PhantomData<(H, D)>,
}

pub(crate) const fn prefix_len(output_len: usize) -> usize {
    // SP 800-208's 192-bit parameter sets use four-byte domain prefixes.
    if output_len == 24 { 4 } else { output_len }
}

impl<Hash: Digest, H, D> From<&Output<Hash>> for Rfc<Hash, H, D> {
    fn from(seed: &Output<Hash>) -> Self {
        Self::inner_iv_init(Hash::new(), seed)
    }
}

impl<Hash: OutputSizeUser, H, D> InnerUser for Rfc<Hash, H, D> {
    type Inner = Hash;
}

impl<Hash: OutputSizeUser, H, D> IvSizeUser for Rfc<Hash, H, D> {
    type IvSize = Hash::OutputSize;
}

impl<Hash: Digest, H, D> InnerIvInit for Rfc<Hash, H, D> {
    // RFC 8391, Section 5.1 (PRF initialization).
    fn inner_iv_init(mut digest: Hash, seed: &Iv<Self>) -> Self {
        let mut prefix = Output::<Hash>::default();
        prefix[Hash::OutputSize::USIZE - 1] = 3;
        digest.update(&prefix[Hash::OutputSize::USIZE - prefix_len(Hash::OutputSize::USIZE)..]);
        digest.update(seed);
        Self {
            index: 0,
            layer: 0,
            digest,
            parameters: PhantomData,
        }
    }
}

impl<Hash: Digest + Clone, H: Unsigned, D> Rfc<Hash, H, D> {
    // RFC 8391, Sections 2.5 and 5.1 (addressed PRF).
    fn prf(&self, kind: u8, high_index: u32, low_index: u32, bit_mask: u8) -> Output<Hash> {
        let index = self.index >> (usize::from(self.layer) * H::USIZE);
        let tree = index >> H::USIZE;
        // H::USIZE is guaranteed to be <= 32, so this cast is safe.
        #[allow(clippy::cast_possible_truncation)]
        let address = (index & ((1u64 << H::USIZE) - 1)) as u32;
        let mut digest = self.digest.clone();
        digest.update(u32::from(self.layer).to_be_bytes());
        digest.update(tree.to_be_bytes());
        digest.update([0; 3]);
        digest.update([kind]);
        // Hash tree addresses have a zero padding word instead of a leaf address.
        digest.update(if kind == 2 { 0 } else { address }.to_be_bytes());
        digest.update(high_index.to_be_bytes());
        digest.update(low_index.to_be_bytes());
        digest.update([0; 3]);
        digest.update([bit_mask]);
        digest.finalize()
    }
}

impl<Hash: Digest + Clone, H, D> merkle::Scheme for Rfc<Hash, H, D>
where
    Hash::OutputSize: Mul<U2, Output: Add<U3, Output: ArraySize>>,
    Sum<Prod<Hash::OutputSize, U2>, U3>: Len<Output: ArraySize>,
    H: ArraySize + NonZero + IsLessOrEqual<U32, Output = True>,
    D: ArraySize + Add<U1, Output: ArraySize + Mul<H, Output: IsLessOrEqual<U64, Output = True>>>,
{
    type Height = H;
    type Depth = D;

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
    fn index(&mut self, index: u64) {
        self.index = index;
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

impl<Hash: Digest + Clone, H: Unsigned, D> Rfc<Hash, H, D> {
    // RFC 8391, Section 4.1.4, Algorithm 7 (RAND_HASH).
    // Uses D-tree (kind 1) and hash tree (kind 2) addresses.
    fn rand_hash(
        &self,
        kind: u8,
        height: u32,
        index: u32,
        left: &Output<Hash>,
        right: &Output<Hash>,
    ) -> Output<Hash> {
        let key = self.prf(kind, height, index, 0);
        let bm_0 = self.prf(kind, height, index, 1);
        let bm_1 = self.prf(kind, height, index, 2);

        let mut h = Hash::new();
        let mut index = 0;
        let mut prefix = Output::<Hash>::default();
        prefix[Hash::OutputSize::USIZE - 1] = 1;
        h.update(&prefix[Hash::OutputSize::USIZE - prefix_len(Hash::OutputSize::USIZE)..]);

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

impl<Hash: Digest + Clone, H: Unsigned, D> winternitz::Scheme for Rfc<Hash, H, D>
where
    Hash::OutputSize: Mul<U2, Output: Add<U3, Output: ArraySize>>,
    Sum<Prod<Hash::OutputSize, U2>, U3>: Len<Output: ArraySize>,
{
    const W: u8 = 4;
    type SignatureLength = Sum<Prod<Hash::OutputSize, U2>, U3>;

    // RFC 8391, Section 3.1.2, Algorithm 2 (single chain step).
    fn chain(&self, chain_index: u16, hash_index: u8, element: &Element<Self>) -> Element<Self> {
        let chain_index = u32::from(chain_index);
        let hash_index = u32::from(hash_index);
        let key = self.prf(0, chain_index, hash_index, 0);
        let bm = self.prf(0, chain_index, hash_index, 1);
        let mut index = 0;

        let mut digest = Hash::new();
        let prefix = Output::<Hash>::default();
        digest.update(&prefix[Hash::OutputSize::USIZE - prefix_len(Hash::OutputSize::USIZE)..]);

        digest.update(&key);
        digest.update(bm.map(|x| {
            let byte = x ^ element[index];
            index += 1;
            byte
        }));
        digest.finalize()
    }

    // RFC 8391, Sections 2.6 and 3.1.5 (digits and checksum).
    fn encode(message: &Element<Self>) -> impl Iterator<Item = u8> {
        winternitz::encode_with_checksum::<4>(message, 3)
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
            let mut digest = Hash::new();
            digest.update(&{
                let mut prefix = Output::<Hash>::default();
                prefix[Hash::OutputSize::USIZE - 1] = 3;
                prefix
            });
            digest.update(key);
            digest.update([0; 28]);
            digest.update(i.to_be_bytes());
            digest.finalize()
        })
    }
}

// RFC 8391, Sections 4.1.9, 4.2.4 and 5.1 (H_msg).
// Algorithms 12 and 16 hash R || root || toByte(index, n) || M.
pub(crate) fn message_digest<D: Digest>(
    index: u64,
    randomizer: &Output<D>,
    root: &Output<D>,
    message: &[&[u8]],
) -> Output<D> {
    let mut digest = D::new();
    let mut prefix = Output::<D>::default();
    let n = prefix.len();
    prefix[n - 1] = 2;
    digest.update(&prefix[n - prefix_len(n)..]);
    digest.update(randomizer);
    digest.update(root);

    let mut encoded_index = Output::<D>::default();
    let index = index.to_be_bytes();
    encoded_index[n - index.len()..].copy_from_slice(&index);
    digest.update(encoded_index);
    for part in message {
        digest.update(part);
    }
    digest.finalize()
}

impl<Hash: OutputSizeUser, H, D: Unsigned> AssociatedOid for Rfc<Hash, H, D> {
    const OID: ObjectIdentifier = if D::USIZE == 0 {
        ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.6.34")
    } else {
        ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.6.35")
    };
}

// The equality bits select the fixed XMSS width or the rounded-up XMSSMT width.
type XmssMtIndexSize<H, D> = Prod<Quot<Sum<Prod<H, Sum<D, U1>>, U7>, U8>, NotEq<D, U0>>;

impl<Hash: OutputSizeUser, H, D> IndexSize for Rfc<Hash, H, D>
where
    D: ArraySize + Add<U1> + IsEqual<U0> + IsNotEqual<U0>,
    H: ArraySize + Mul<Sum<D, U1>, Output: Add<U7, Output: Div<U8, Output: Mul<NotEq<D, U0>>>>>,
    U4: Mul<TypeEq<D, U0>, Output: Add<XmssMtIndexSize<H, D>, Output: ArraySize>>,
{
    type Size = Sum<Prod<U4, TypeEq<D, U0>>, XmssMtIndexSize<H, D>>;
}

/// RFC 8391 `XMSS-SHA2_10_256` parameter set.
pub type XmssSha2_10_256 = Rfc<sha2::Sha256, U10, U0>;

/// RFC 8391 `XMSS-SHA2_16_256` parameter set.
pub type XmssSha2_16_256 = Rfc<sha2::Sha256, U16, U0>;

/// RFC 8391 `XMSS-SHA2_20_256` parameter set.
pub type XmssSha2_20_256 = Rfc<sha2::Sha256, U20, U0>;

/// RFC 8391 `XMSS-SHA2_10_512` parameter set.
pub type XmssSha2_10_512 = Rfc<sha2::Sha512, U10, U0>;

/// RFC 8391 `XMSS-SHA2_16_512` parameter set.
pub type XmssSha2_16_512 = Rfc<sha2::Sha512, U16, U0>;

/// RFC 8391 `XMSS-SHA2_20_512` parameter set.
pub type XmssSha2_20_512 = Rfc<sha2::Sha512, U20, U0>;

/// RFC 8391 `XMSS-SHAKE_10_256` parameter set.
pub type XmssShake_10_256 = Rfc<XofFixedWrapper<shake::Shake128, U32>, U10, U0>;

/// RFC 8391 `XMSS-SHAKE_16_256` parameter set.
pub type XmssShake_16_256 = Rfc<XofFixedWrapper<shake::Shake128, U32>, U16, U0>;

/// RFC 8391 `XMSS-SHAKE_20_256` parameter set.
pub type XmssShake_20_256 = Rfc<XofFixedWrapper<shake::Shake128, U32>, U20, U0>;

/// RFC 8391 `XMSS-SHAKE_10_512` parameter set.
pub type XmssShake_10_512 = Rfc<XofFixedWrapper<shake::Shake256, U64>, U10, U0>;

/// RFC 8391 `XMSS-SHAKE_16_512` parameter set.
pub type XmssShake_16_512 = Rfc<XofFixedWrapper<shake::Shake256, U64>, U16, U0>;

/// RFC 8391 `XMSS-SHAKE_20_512` parameter set.
pub type XmssShake_20_512 = Rfc<XofFixedWrapper<shake::Shake256, U64>, U20, U0>;

/// RFC 8391 `XMSSMT-SHA2_20/2_256` parameter set.
pub type XmssMtSha2_20_2_256 = Rfc<sha2::Sha256, U10, U1>;

/// RFC 8391 `XMSSMT-SHA2_20/4_256` parameter set.
pub type XmssMtSha2_20_4_256 = Rfc<sha2::Sha256, U5, U3>;

/// RFC 8391 `XMSSMT-SHA2_40/2_256` parameter set.
pub type XmssMtSha2_40_2_256 = Rfc<sha2::Sha256, U20, U1>;

/// RFC 8391 `XMSSMT-SHA2_40/4_256` parameter set.
pub type XmssMtSha2_40_4_256 = Rfc<sha2::Sha256, U10, U3>;

/// RFC 8391 `XMSSMT-SHA2_40/8_256` parameter set.
pub type XmssMtSha2_40_8_256 = Rfc<sha2::Sha256, U5, U7>;

/// RFC 8391 `XMSSMT-SHA2_60/3_256` parameter set.
pub type XmssMtSha2_60_3_256 = Rfc<sha2::Sha256, U20, U2>;

/// RFC 8391 `XMSSMT-SHA2_60/6_256` parameter set.
pub type XmssMtSha2_60_6_256 = Rfc<sha2::Sha256, U10, U5>;

/// RFC 8391 `XMSSMT-SHA2_60/12_256` parameter set.
pub type XmssMtSha2_60_12_256 = Rfc<sha2::Sha256, U5, U11>;

/// RFC 8391 `XMSSMT-SHA2_20/2_512` parameter set.
pub type XmssMtSha2_20_2_512 = Rfc<sha2::Sha512, U10, U1>;

/// RFC 8391 `XMSSMT-SHA2_20/4_512` parameter set.
pub type XmssMtSha2_20_4_512 = Rfc<sha2::Sha512, U5, U3>;

/// RFC 8391 `XMSSMT-SHA2_40/2_512` parameter set.
pub type XmssMtSha2_40_2_512 = Rfc<sha2::Sha512, U20, U1>;

/// RFC 8391 `XMSSMT-SHA2_40/4_512` parameter set.
pub type XmssMtSha2_40_4_512 = Rfc<sha2::Sha512, U10, U3>;

/// RFC 8391 `XMSSMT-SHA2_40/8_512` parameter set.
pub type XmssMtSha2_40_8_512 = Rfc<sha2::Sha512, U5, U7>;

/// RFC 8391 `XMSSMT-SHA2_60/3_512` parameter set.
pub type XmssMtSha2_60_3_512 = Rfc<sha2::Sha512, U20, U2>;

/// RFC 8391 `XMSSMT-SHA2_60/6_512` parameter set.
pub type XmssMtSha2_60_6_512 = Rfc<sha2::Sha512, U10, U5>;

/// RFC 8391 `XMSSMT-SHA2_60/12_512` parameter set.
pub type XmssMtSha2_60_12_512 = Rfc<sha2::Sha512, U5, U11>;

/// RFC 8391 `XMSSMT-SHAKE_20/2_256` parameter set.
pub type XmssMtShake_20_2_256 = Rfc<XofFixedWrapper<shake::Shake128, U32>, U10, U1>;

/// RFC 8391 `XMSSMT-SHAKE_20/4_256` parameter set.
pub type XmssMtShake_20_4_256 = Rfc<XofFixedWrapper<shake::Shake128, U32>, U5, U3>;

/// RFC 8391 `XMSSMT-SHAKE_40/2_256` parameter set.
pub type XmssMtShake_40_2_256 = Rfc<XofFixedWrapper<shake::Shake128, U32>, U20, U1>;

/// RFC 8391 `XMSSMT-SHAKE_40/4_256` parameter set.
pub type XmssMtShake_40_4_256 = Rfc<XofFixedWrapper<shake::Shake128, U32>, U10, U3>;

/// RFC 8391 `XMSSMT-SHAKE_40/8_256` parameter set.
pub type XmssMtShake_40_8_256 = Rfc<XofFixedWrapper<shake::Shake128, U32>, U5, U7>;

/// RFC 8391 `XMSSMT-SHAKE_60/3_256` parameter set.
pub type XmssMtShake_60_3_256 = Rfc<XofFixedWrapper<shake::Shake128, U32>, U20, U2>;

/// RFC 8391 `XMSSMT-SHAKE_60/6_256` parameter set.
pub type XmssMtShake_60_6_256 = Rfc<XofFixedWrapper<shake::Shake128, U32>, U10, U5>;

/// RFC 8391 `XMSSMT-SHAKE_60/12_256` parameter set.
pub type XmssMtShake_60_12_256 = Rfc<XofFixedWrapper<shake::Shake128, U32>, U5, U11>;

/// RFC 8391 `XMSSMT-SHAKE_20/2_512` parameter set.
pub type XmssMtShake_20_2_512 = Rfc<XofFixedWrapper<shake::Shake256, U64>, U10, U1>;

/// RFC 8391 `XMSSMT-SHAKE_20/4_512` parameter set.
pub type XmssMtShake_20_4_512 = Rfc<XofFixedWrapper<shake::Shake256, U64>, U5, U3>;

/// RFC 8391 `XMSSMT-SHAKE_40/2_512` parameter set.
pub type XmssMtShake_40_2_512 = Rfc<XofFixedWrapper<shake::Shake256, U64>, U20, U1>;

/// RFC 8391 `XMSSMT-SHAKE_40/4_512` parameter set.
pub type XmssMtShake_40_4_512 = Rfc<XofFixedWrapper<shake::Shake256, U64>, U10, U3>;

/// RFC 8391 `XMSSMT-SHAKE_40/8_512` parameter set.
pub type XmssMtShake_40_8_512 = Rfc<XofFixedWrapper<shake::Shake256, U64>, U5, U7>;

/// RFC 8391 `XMSSMT-SHAKE_60/3_512` parameter set.
pub type XmssMtShake_60_3_512 = Rfc<XofFixedWrapper<shake::Shake256, U64>, U20, U2>;

/// RFC 8391 `XMSSMT-SHAKE_60/6_512` parameter set.
pub type XmssMtShake_60_6_512 = Rfc<XofFixedWrapper<shake::Shake256, U64>, U10, U5>;

/// RFC 8391 `XMSSMT-SHAKE_60/12_512` parameter set.
pub type XmssMtShake_60_12_512 = Rfc<XofFixedWrapper<shake::Shake256, U64>, U5, U11>;

#[cfg(test)]
mod tests {
    use super::XmssSha2_10_256;
    use crate::tests::{hex, reference_vector};

    #[test]
    fn reference() {
        // XMSS-SHA2_10_256: expand_seed in the C reference was changed to
        // RFC 8391 Section 3.1.7: PRF(SK_SEED, toByte(i, 32)) for each chain i.
        const PUBLIC_KEY: &[u8] = &hex::<64>(concat!(
            "e68570fbe70a2c2c025dc36cb5f3fc2a6ceeb0771348619e6996694747fb5022",
            "2424242424242424242424242424242424242424242424242424242424242424",
        ));
        const SIGNATURE: &[u8] = &hex::<2500>(concat!(
            "00000000c1bdfabaaccba6cd9e2a6fed1f897c9627ff6205dbc06425f856ef97",
            "02f32abf1dc9c37e858b4724727b20a1642af09d9db4557f3fb8776844ea585c",
            "1ad08823ad92b281c912e7b568ac74a35ad202dca72511e3a75b1d15893bf782",
            "9db756b20f1259c7ae0cfd46e70a668668ce8e3b989d25cd5466b21e1b9f8e7a",
            "eb63b7c9c74a403aed85df6c99c98121cf9d8df7c5bdecf11a2b43a5771fdbd3",
            "839910dd2de1fcb5473d62bf5b8acf613fe4e8c3d7d40426d5666d75ce926179",
            "1fd29d0d080b6a0ca61bb7ab91ae2264bc11cedfdf2b32dce8fc08b908732567",
            "6fa1ee593ce0bf9220f103b9ee0ae7bbfbc1a0f3d352b8654b55972fedef89af",
            "843db897cf8689a801f48c2dce05711a3b1d3620221f5a5bcb2d91366e0c046f",
            "af2f5b8081fe8fb21cf069da8999bfca031089d62cfb9e812db79bcdf32c2dd5",
            "c6bcd164d96d88df0bd20b2669ec2c7bccf401e0c6bb5e995e85feca48806457",
            "30c2382bcf53d787e5c385eb311224a7819bfa09aea6da310b23eee8551bebf7",
            "fa131bd006e9989028f2f40970b9c793e30b838e1d2032513ab3acc8cff77242",
            "aa3d3ba80306f933ee3633655080b11724687720536a81ce9a2a7ed155b318c4",
            "5df84c919d3f55362eee95819fde75c75cc24260bf060f43facc8f6bdb9697c6",
            "6e0fe45136115123d7c50654f7813f932b0406836d8829cf69964f94c3cc90e9",
            "ed1c456c5c8e0306d4cd3c51e3eb0d7ea6f9589dc97b9ff62f7a77276cb2cac5",
            "1fea3f536ff16b42e56aa24b194c0028a84766e89518e3aedb05532f53e441cf",
            "f3bc8107a45ea43ea71cf9b9f4b27b4a1e54a3f6420fabbd7dcb0dd13769f3d7",
            "62e6f08f759a2332614dd08fedb8c2c31b265bae42c8839975cad5e10adf6868",
            "88588f97f8b2ed6d1ec2e131165d66cd2ce158e92d0f5f50e8ebb5ce9c027ca8",
            "df170b16b6c1700308b9bc8762f2039a3e3c7b1f2556a841c95ba8ad3ebdcad2",
            "d4589c1c369d62aee96c32d450616acde39c880dc67996a4999568fdb16412f7",
            "d89370306172ea23b58f1b03771c048017e3de3a7d4470daf3d7432fd6fe2ef9",
            "21653074cb4113a6ca00abb23a426d24838713c3b3c604b71761ad92070f4489",
            "6247b824f9f5e05ea2c5dda121f73a4d8b225c550154801411ab37a6cc098108",
            "95508f5279ca0876abe33ffac906a34014070fd7460bb1ea6d3643789079f776",
            "da20a74a62143236ec4ac1931994eef1a0fe1ca799f477ecf5dba1223a9b80ec",
            "3242c2dfc618657bf19ecec6e9d8423ee90567be020b1b2349ce437b95cfee24",
            "c242a3029f141cd694defde876685f142e0ecf8140520d1fa6c12e67bfac224b",
            "70984706dfb4e09456e5f1452bb407be9e836617bf738e7c7f2824c49a86a03e",
            "c5057fcf89c38793297e9b4883081ba455ae424d3ccab0c16fe170beda2e7c94",
            "deb0d65fde9188958a2de6d6a48e25e04da51aed7e1ac54898b7bcec3b11228d",
            "e5880ac6eb31017ceb0facc56f2f8ae5132bfb275694f8d7ce21ebfad3384d74",
            "a835a94ec30a9b1e13a019102df3804d33d05ba8032962a5f44ff7c901ee1b88",
            "5ed1cf1860cb3896737fcce686d72c14c2d03c67996f78a87619a43db1c15c28",
            "9905e64215059a9672f0e5998c371f7b259b5c49d5d525c04e4445ca7355b833",
            "f56e4435bbd7c3ffff90cff8ae98e4ea0cacd5b9a9d7d358d8d409dac93124ed",
            "36989b160a914de7d6823b1a3244b57df06c7b66765f801a5e0dc60315bebac7",
            "03c646d262423e592a3f2bc31e712b06760e3c1a383970db843029cd42d21936",
            "f8eb001acee6287e40fd1b05fef68a9e61d00c6d83ff9dfceacc21d348127d39",
            "84d010a8e0ba2583dcb8c1d2d21748a50d248295b9d4ab19ba86a4e7f195b3ff",
            "9e59277e1417bc79723cfbc6b8d6ed6fdc8dce83b1650b553c7dd72ce7adcfd4",
            "2deb74b7e0635aeb4b771972c73bad5a8951181a689fc09c954fe6472dc83267",
            "396188c6a61a00be7a16d943688cfd21b09c71661aea8264dc3170d853fa53aa",
            "bec8cb2c13191a49d83cc3bbf5e879a2e361da1a63a29d7a3a2a72af43edf51a",
            "0718dbf3d52c7d31de1484a03bacab503e7ae38b7c9253c189c9397fb780c093",
            "61071a4ffaddb9a69ec991b577857a72057a7cb7b41021a4b93251619c9d4b7a",
            "9535c913d2ea363a1478ba84bf9ca32cd09f435db6f1a55938928fe0e4b2d135",
            "44aee8e2f174a156c7d0ab088b46afc13c8464a1eaa4bcf9afc8c31599634e3e",
            "70db55511a400a9bc2e6a9e2ee1f5344f17528d73fabc894a2a2130885cb44a8",
            "d28bc34476bc391b35e08faa4e08f66eaf25ca7d1410eb31f100f4ebec87f8ee",
            "1402ee721990929459ae5f7bfb763d12706387516ed2fd6f1a6cc01ccff689d0",
            "52b7907802bbfa5d31cbcba82847a90ad9977d894071f595edbb6b8ac2c0a1b1",
            "85c17ff009ff750b94b632ce3d611311bb780fde869986dad6328cc0ae20671a",
            "2453368b414de39eb4300a45b0cf907d49ae59fa07130d93523789ef03260e73",
            "53e2541ddcab8e73567cf0417b0ada7e2dda3f902c5bc1927b64f1faeb871cf6",
            "3523e3a35246776f9246881dda15ddc9e66dbab6b0bec48d47e833df6520ad09",
            "7b43eea47c7aa154a8ace8fe6b71e6b4b1061d9004bf346f2bf7521f2f1c5442",
            "771c4950484b3e1c4fd6ad77b55ea9c23dae5bc5905824ade7d97ef75478a09c",
            "2166a0d0ef7644e5432421efe0281f71f1a9ae43efaa3919f897ec1b1fa6765a",
            "78d3714bb49e70e9dcfb0e5069d5458f7a97d3ca9ab5dba64693cfb5e9c4477f",
            "afa6db3924363b38f86df0b79a7b6020f7e812d59eff2c968a0e5cc7d8ff277f",
            "302d9adef930ab4085316d39050017812ab7a935222b76dc2c2cd7c7d70887d2",
            "b2dea55d69cdf9b4fd55931ca2aed432e373240aba86ae0232ae42e480aba918",
            "04b9ccc1db410fe9044126aeecdd1bd1027c11104b54e27327e618daccdef22b",
            "f2b0bc268ac7eb55a26e4884c3b9c9e6a912b23c54cb900ea8cddcae7e5b00a9",
            "1b14a980e8cf422449a5dea4ca99de1122e0f4586838b1d43a026cf86a026d8b",
            "a8354b1af8eeebe76da674f7ca0a9f883cde3f53509e7651a38b58fbc66b0f52",
            "97674f5fbba7d8b8823ea98741207341eb7fb33846ebb67976f1e8c33e769f02",
            "76ca9db37fa80c7c1ffa83fc88ad4ddc03848a6f581afe9b3cdf5f500b78d014",
            "3fc38cf19c89c6c8288b6a36ed834ec4f5f969373f57ec8910528cd8252a87d6",
            "65e979454e4f329a612a80dfbf1216b3c85a74fcee9258c4df32d2a03aa38541",
            "cbb8f7c73f9e9bf536e28e27fabca64fc3a0ae60f295801d016df48b93576b3c",
            "e543258419a99961c943e9036c270d02e6b91a5d639dbd87ba36dd94a041d796",
            "baf1a2f0ad3b50b0e7d2cf8fb8cadaf79d7cbdd42a4fbc51ea4bd3a4fea03c04",
            "12b64d58bca05c25c9069e95311680c7488842099a9d85cca5461b290c7456a4",
            "e1194aaeeb8a0477a64ad7e20d252fa589ba1cd1fde4164942b765a8630f9e3c",
            "1971b58f",
        ));
        reference_vector::<XmssSha2_10_256>(PUBLIC_KEY, SIGNATURE);
    }
}
