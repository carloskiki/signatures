#![allow(non_camel_case_types)]

//! SP 800-208 XMSS and XMSSMT implementations.

use crate::{IndexSize, rfc::Rfc};
use hbss::{
    TruncateWrapper,
    wots::{Element, MerkleScheme, MessageDigest, Scheme},
};
use sha2::{
    Sha256,
    digest::{
        Digest, Output, OutputSizeUser, XofFixedWrapper,
        common::{InnerIvInit, InnerUser, Iv, IvSizeUser},
        consts::{U1, U2, U3, U4, U5, U6, U8, U10, U12, U16, U20, U24, U32},
        typenum::Unsigned,
    },
};

/// SHA-256 with its output truncated to 192 bits.
pub type Sha256_192 = TruncateWrapper<Sha256, U24>;

/// XMSS with the seed-dependent WOTS+ key generation specified by SP 800-208.
#[derive(Debug)]
pub struct Nist<Hash: OutputSizeUser, H, L>(
    /// The RFC 8391 scheme state.
    pub Rfc<Hash, H, L>,
    Output<Hash>,
);

impl<Hash: Digest, H, L> From<&Output<Hash>> for Nist<Hash, H, L> {
    fn from(seed: &Output<Hash>) -> Self {
        Self::inner_iv_init(Hash::new(), seed)
    }
}

impl<Hash: OutputSizeUser, H, L> InnerUser for Nist<Hash, H, L> {
    type Inner = Hash;
}

impl<Hash: OutputSizeUser, H, L> IvSizeUser for Nist<Hash, H, L> {
    type IvSize = Hash::OutputSize;
}

impl<Hash: Digest, H, L> InnerIvInit for Nist<Hash, H, L> {
    fn inner_iv_init(digest: Hash, seed: &Iv<Self>) -> Self {
        Self(Rfc::inner_iv_init(digest, seed), seed.clone())
    }
}

impl<Hash: Digest + Clone, H: Unsigned, L> Scheme for Nist<Hash, H, L>
where
    Rfc<Hash, H, L>: Scheme<Inner = Hash>,
{
    const W: u8 = <Rfc<Hash, H, L> as Scheme>::W;
    type SignatureLength = <Rfc<Hash, H, L> as Scheme>::SignatureLength;

    fn chain(&self, chain_index: u16, hash_index: u8, element: &Element<Self>) -> Element<Self> {
        self.0.chain(chain_index, hash_index, element)
    }

    fn encode(message: &Element<Self>) -> impl Iterator<Item = u8> {
        Rfc::<Hash, H, L>::encode(message)
    }

    fn compress(&self, elements: impl IntoIterator<Item = Element<Self>>) -> Element<Self> {
        self.0.compress(elements)
    }

    // SP 800-208, Sections 5, 6.2 and 7.2.1 (PRFkeygen).
    #[allow(clippy::cast_possible_truncation)]
    fn generate(&self, key: &Element<Self>) -> impl Iterator<Item = Element<Self>> {
        let index = self.0.index >> (usize::from(self.0.layer) * H::USIZE);
        let tree = index >> H::USIZE;
        let address = (index & ((1u64 << H::USIZE) - 1)) as u32;

        (0..Self::SignatureLength::U32).map(move |chain_index| {
            let mut digest = Hash::new();
            let mut prefix = Output::<Hash>::default();
            prefix[Hash::OutputSize::USIZE - 1] = 4;
            digest.update(&prefix[Hash::OutputSize::USIZE - Rfc::<Hash, H, L>::PREFIX_LEN..]);
            digest.update(key);
            digest.update(&self.1);
            digest.update(u32::from(self.0.layer).to_be_bytes());
            digest.update(tree.to_be_bytes());
            digest.update(0_u32.to_be_bytes());
            digest.update(address.to_be_bytes());
            digest.update(chain_index.to_be_bytes());
            digest.update([0_u8; 8]);
            digest.finalize()
        })
    }
}

impl<Hash: Digest + Clone, H: Unsigned, L> MerkleScheme for Nist<Hash, H, L>
where
    Rfc<Hash, H, L>: MerkleScheme<Inner = Hash>,
{
    type Height = <Rfc<Hash, H, L> as MerkleScheme>::Height;
    type Layers = <Rfc<Hash, H, L> as MerkleScheme>::Layers;

    fn layer(&mut self, layer: u8) {
        self.0.layer(layer);
    }

    fn leaf(&mut self, leaf: u32) {
        self.0.leaf(leaf);
    }

    fn index(&mut self, index: u64) {
        self.0.index(index);
    }

    fn parent(
        &self,
        height: u8,
        index: u32,
        node: &Element<Self>,
        sibling: &Element<Self>,
    ) -> (Element<Self>, u32) {
        self.0.parent(height, index, node, sibling)
    }
}

impl<Hash: Digest + Clone, H: Unsigned, L> MessageDigest for Nist<Hash, H, L>
where
    Rfc<Hash, H, L>: MessageDigest<Inner = Hash>,
{
    fn message_digest(
        &self,
        message: &[&[u8]],
        randomizer: &Element<Self>,
        root: &Element<Self>,
    ) -> Element<Self> {
        self.0.message_digest(message, randomizer, root)
    }
}

impl<Hash: OutputSizeUser, H, L> IndexSize for Nist<Hash, H, L>
where
    Rfc<Hash, H, L>: IndexSize,
{
    type Size = <Rfc<Hash, H, L> as IndexSize>::Size;
}

/// SP 800-208 `XMSS-SHA2_10_256` parameter set.
pub type XmssSha2_10_256 = Nist<Sha256, U10, U1>;

/// SP 800-208 `XMSS-SHA2_16_256` parameter set.
pub type XmssSha2_16_256 = Nist<Sha256, U16, U1>;

/// SP 800-208 `XMSS-SHA2_20_256` parameter set.
pub type XmssSha2_20_256 = Nist<Sha256, U20, U1>;

/// SP 800-208 `XMSS-SHA2_10_192` parameter set.
pub type XmssSha2_10_192 = Nist<Sha256_192, U10, U1>;

/// SP 800-208 `XMSS-SHA2_16_192` parameter set.
pub type XmssSha2_16_192 = Nist<Sha256_192, U16, U1>;

/// SP 800-208 `XMSS-SHA2_20_192` parameter set.
pub type XmssSha2_20_192 = Nist<Sha256_192, U20, U1>;

/// SP 800-208 `XMSS-SHAKE256_10_256` parameter set.
pub type XmssShake256_10_256 = Nist<XofFixedWrapper<shake::Shake256, U32>, U10, U1>;

/// SP 800-208 `XMSS-SHAKE256_16_256` parameter set.
pub type XmssShake256_16_256 = Nist<XofFixedWrapper<shake::Shake256, U32>, U16, U1>;

/// SP 800-208 `XMSS-SHAKE256_20_256` parameter set.
pub type XmssShake256_20_256 = Nist<XofFixedWrapper<shake::Shake256, U32>, U20, U1>;

/// SP 800-208 `XMSS-SHAKE256_10_192` parameter set.
pub type XmssShake256_10_192 = Nist<XofFixedWrapper<shake::Shake256, U24>, U10, U1>;

/// SP 800-208 `XMSS-SHAKE256_16_192` parameter set.
pub type XmssShake256_16_192 = Nist<XofFixedWrapper<shake::Shake256, U24>, U16, U1>;

/// SP 800-208 `XMSS-SHAKE256_20_192` parameter set.
pub type XmssShake256_20_192 = Nist<XofFixedWrapper<shake::Shake256, U24>, U20, U1>;

/// SP 800-208 `XMSSMT-SHA2_20/2_256` parameter set.
pub type XmssMtSha2_20_2_256 = Nist<Sha256, U10, U2>;

/// SP 800-208 `XMSSMT-SHA2_20/4_256` parameter set.
pub type XmssMtSha2_20_4_256 = Nist<Sha256, U5, U4>;

/// SP 800-208 `XMSSMT-SHA2_40/2_256` parameter set.
pub type XmssMtSha2_40_2_256 = Nist<Sha256, U20, U2>;

/// SP 800-208 `XMSSMT-SHA2_40/4_256` parameter set.
pub type XmssMtSha2_40_4_256 = Nist<Sha256, U10, U4>;

/// SP 800-208 `XMSSMT-SHA2_40/8_256` parameter set.
pub type XmssMtSha2_40_8_256 = Nist<Sha256, U5, U8>;

/// SP 800-208 `XMSSMT-SHA2_60/3_256` parameter set.
pub type XmssMtSha2_60_3_256 = Nist<Sha256, U20, U3>;

/// SP 800-208 `XMSSMT-SHA2_60/6_256` parameter set.
pub type XmssMtSha2_60_6_256 = Nist<Sha256, U10, U6>;

/// SP 800-208 `XMSSMT-SHA2_60/12_256` parameter set.
pub type XmssMtSha2_60_12_256 = Nist<Sha256, U5, U12>;

/// SP 800-208 `XMSSMT-SHA2_20/2_192` parameter set.
pub type XmssMtSha2_20_2_192 = Nist<Sha256_192, U10, U2>;

/// SP 800-208 `XMSSMT-SHA2_20/4_192` parameter set.
pub type XmssMtSha2_20_4_192 = Nist<Sha256_192, U5, U4>;

/// SP 800-208 `XMSSMT-SHA2_40/2_192` parameter set.
pub type XmssMtSha2_40_2_192 = Nist<Sha256_192, U20, U2>;

/// SP 800-208 `XMSSMT-SHA2_40/4_192` parameter set.
pub type XmssMtSha2_40_4_192 = Nist<Sha256_192, U10, U4>;

/// SP 800-208 `XMSSMT-SHA2_40/8_192` parameter set.
pub type XmssMtSha2_40_8_192 = Nist<Sha256_192, U5, U8>;

/// SP 800-208 `XMSSMT-SHA2_60/3_192` parameter set.
pub type XmssMtSha2_60_3_192 = Nist<Sha256_192, U20, U3>;

/// SP 800-208 `XMSSMT-SHA2_60/6_192` parameter set.
pub type XmssMtSha2_60_6_192 = Nist<Sha256_192, U10, U6>;

/// SP 800-208 `XMSSMT-SHA2_60/12_192` parameter set.
pub type XmssMtSha2_60_12_192 = Nist<Sha256_192, U5, U12>;

/// SP 800-208 `XMSSMT-SHAKE256_20/2_256` parameter set.
pub type XmssMtShake256_20_2_256 = Nist<XofFixedWrapper<shake::Shake256, U32>, U10, U2>;

/// SP 800-208 `XMSSMT-SHAKE256_20/4_256` parameter set.
pub type XmssMtShake256_20_4_256 = Nist<XofFixedWrapper<shake::Shake256, U32>, U5, U4>;

/// SP 800-208 `XMSSMT-SHAKE256_40/2_256` parameter set.
pub type XmssMtShake256_40_2_256 = Nist<XofFixedWrapper<shake::Shake256, U32>, U20, U2>;

/// SP 800-208 `XMSSMT-SHAKE256_40/4_256` parameter set.
pub type XmssMtShake256_40_4_256 = Nist<XofFixedWrapper<shake::Shake256, U32>, U10, U4>;

/// SP 800-208 `XMSSMT-SHAKE256_40/8_256` parameter set.
pub type XmssMtShake256_40_8_256 = Nist<XofFixedWrapper<shake::Shake256, U32>, U5, U8>;

/// SP 800-208 `XMSSMT-SHAKE256_60/3_256` parameter set.
pub type XmssMtShake256_60_3_256 = Nist<XofFixedWrapper<shake::Shake256, U32>, U20, U3>;

/// SP 800-208 `XMSSMT-SHAKE256_60/6_256` parameter set.
pub type XmssMtShake256_60_6_256 = Nist<XofFixedWrapper<shake::Shake256, U32>, U10, U6>;

/// SP 800-208 `XMSSMT-SHAKE256_60/12_256` parameter set.
pub type XmssMtShake256_60_12_256 = Nist<XofFixedWrapper<shake::Shake256, U32>, U5, U12>;

/// SP 800-208 `XMSSMT-SHAKE256_20/2_192` parameter set.
pub type XmssMtShake256_20_2_192 = Nist<XofFixedWrapper<shake::Shake256, U24>, U10, U2>;

/// SP 800-208 `XMSSMT-SHAKE256_20/4_192` parameter set.
pub type XmssMtShake256_20_4_192 = Nist<XofFixedWrapper<shake::Shake256, U24>, U5, U4>;

/// SP 800-208 `XMSSMT-SHAKE256_40/2_192` parameter set.
pub type XmssMtShake256_40_2_192 = Nist<XofFixedWrapper<shake::Shake256, U24>, U20, U2>;

/// SP 800-208 `XMSSMT-SHAKE256_40/4_192` parameter set.
pub type XmssMtShake256_40_4_192 = Nist<XofFixedWrapper<shake::Shake256, U24>, U10, U4>;

/// SP 800-208 `XMSSMT-SHAKE256_40/8_192` parameter set.
pub type XmssMtShake256_40_8_192 = Nist<XofFixedWrapper<shake::Shake256, U24>, U5, U8>;

/// SP 800-208 `XMSSMT-SHAKE256_60/3_192` parameter set.
pub type XmssMtShake256_60_3_192 = Nist<XofFixedWrapper<shake::Shake256, U24>, U20, U3>;

/// SP 800-208 `XMSSMT-SHAKE256_60/6_192` parameter set.
pub type XmssMtShake256_60_6_192 = Nist<XofFixedWrapper<shake::Shake256, U24>, U10, U6>;

/// SP 800-208 `XMSSMT-SHAKE256_60/12_192` parameter set.
pub type XmssMtShake256_60_12_192 = Nist<XofFixedWrapper<shake::Shake256, U24>, U5, U12>;
