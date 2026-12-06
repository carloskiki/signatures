#![allow(non_camel_case_types)]

//! SP 800-208 implementation.

use crate::{
    IndexSize,
    rfc::{Rfc, prefix_len},
};
use hbss::{
    TruncateWrapper, merkle,
    winternitz::{self, Element},
};
use sha2::{
    Sha256,
    digest::{
        Digest, Output, OutputSizeUser, XofFixedWrapper,
        common::{InnerIvInit, InnerUser, Iv, IvSizeUser},
        consts::{U0, U1, U2, U3, U5, U7, U10, U11, U16, U20, U24, U32},
        typenum::Unsigned,
    },
};

/// SHA-256 with its output truncated to 192 bits.
pub type Sha256_192 = TruncateWrapper<Sha256, U24>;

/// XMSS with the seed-dependent WOTS+ key generation specified by SP 800-208.
///
/// The per-tree height is `H` and the hypertree order is `O`. A single tree has order zero.
#[derive(Debug)]
pub struct Nist<Hash: OutputSizeUser, H, O>(
    /// The RFC 8391 scheme state.
    pub Rfc<Hash, H, O>,
    Output<Hash>,
);

impl<Hash: Digest, H, O> From<&Output<Hash>> for Nist<Hash, H, O> {
    fn from(seed: &Output<Hash>) -> Self {
        Self::inner_iv_init(Hash::new(), seed)
    }
}

impl<Hash: OutputSizeUser, H, O> InnerUser for Nist<Hash, H, O> {
    type Inner = Hash;
}

impl<Hash: OutputSizeUser, H, O> IvSizeUser for Nist<Hash, H, O> {
    type IvSize = Hash::OutputSize;
}

impl<Hash: Digest, H, O> InnerIvInit for Nist<Hash, H, O> {
    fn inner_iv_init(digest: Hash, seed: &Iv<Self>) -> Self {
        Self(Rfc::inner_iv_init(digest, seed), seed.clone())
    }
}

impl<Hash: Digest + Clone, H: Unsigned, O> winternitz::Scheme for Nist<Hash, H, O>
where
    Rfc<Hash, H, O>: winternitz::Scheme<Inner = Hash>,
{
    const W: u8 = <Rfc<Hash, H, O> as winternitz::Scheme>::W;
    type SignatureLength = <Rfc<Hash, H, O> as winternitz::Scheme>::SignatureLength;

    fn chain(&self, chain_index: u16, hash_index: u8, element: &Element<Self>) -> Element<Self> {
        self.0.chain(chain_index, hash_index, element)
    }

    fn encode(message: &Element<Self>) -> impl Iterator<Item = u8> {
        Rfc::<Hash, H, O>::encode(message)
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
            digest.update(&prefix[Hash::OutputSize::USIZE - prefix_len(Hash::OutputSize::USIZE)..]);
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

impl<Hash: Digest + Clone, H: Unsigned, O> merkle::Scheme for Nist<Hash, H, O>
where
    Rfc<Hash, H, O>: merkle::Scheme<Inner = Hash>,
{
    type Height = <Rfc<Hash, H, O> as merkle::Scheme>::Height;
    type Order = <Rfc<Hash, H, O> as merkle::Scheme>::Order;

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

impl<Hash: OutputSizeUser, H, O> IndexSize for Nist<Hash, H, O>
where
    Rfc<Hash, H, O>: IndexSize,
{
    type Size = <Rfc<Hash, H, O> as IndexSize>::Size;
}

/// SP 800-208 `XMSS-SHA2_10_256` parameter set.
pub type XmssSha2_10_256 = Nist<Sha256, U10, U0>;

/// SP 800-208 `XMSS-SHA2_16_256` parameter set.
pub type XmssSha2_16_256 = Nist<Sha256, U16, U0>;

/// SP 800-208 `XMSS-SHA2_20_256` parameter set.
pub type XmssSha2_20_256 = Nist<Sha256, U20, U0>;

/// SP 800-208 `XMSS-SHA2_10_192` parameter set.
pub type XmssSha2_10_192 = Nist<Sha256_192, U10, U0>;

/// SP 800-208 `XMSS-SHA2_16_192` parameter set.
pub type XmssSha2_16_192 = Nist<Sha256_192, U16, U0>;

/// SP 800-208 `XMSS-SHA2_20_192` parameter set.
pub type XmssSha2_20_192 = Nist<Sha256_192, U20, U0>;

/// SP 800-208 `XMSS-SHAKE256_10_256` parameter set.
pub type XmssShake256_10_256 = Nist<XofFixedWrapper<shake::Shake256, U32>, U10, U0>;

/// SP 800-208 `XMSS-SHAKE256_16_256` parameter set.
pub type XmssShake256_16_256 = Nist<XofFixedWrapper<shake::Shake256, U32>, U16, U0>;

/// SP 800-208 `XMSS-SHAKE256_20_256` parameter set.
pub type XmssShake256_20_256 = Nist<XofFixedWrapper<shake::Shake256, U32>, U20, U0>;

/// SP 800-208 `XMSS-SHAKE256_10_192` parameter set.
pub type XmssShake256_10_192 = Nist<XofFixedWrapper<shake::Shake256, U24>, U10, U0>;

/// SP 800-208 `XMSS-SHAKE256_16_192` parameter set.
pub type XmssShake256_16_192 = Nist<XofFixedWrapper<shake::Shake256, U24>, U16, U0>;

/// SP 800-208 `XMSS-SHAKE256_20_192` parameter set.
pub type XmssShake256_20_192 = Nist<XofFixedWrapper<shake::Shake256, U24>, U20, U0>;

/// SP 800-208 `XMSSMT-SHA2_20/2_256` parameter set.
pub type XmssMtSha2_20_2_256 = Nist<Sha256, U10, U1>;

/// SP 800-208 `XMSSMT-SHA2_20/4_256` parameter set.
pub type XmssMtSha2_20_4_256 = Nist<Sha256, U5, U3>;

/// SP 800-208 `XMSSMT-SHA2_40/2_256` parameter set.
pub type XmssMtSha2_40_2_256 = Nist<Sha256, U20, U1>;

/// SP 800-208 `XMSSMT-SHA2_40/4_256` parameter set.
pub type XmssMtSha2_40_4_256 = Nist<Sha256, U10, U3>;

/// SP 800-208 `XMSSMT-SHA2_40/8_256` parameter set.
pub type XmssMtSha2_40_8_256 = Nist<Sha256, U5, U7>;

/// SP 800-208 `XMSSMT-SHA2_60/3_256` parameter set.
pub type XmssMtSha2_60_3_256 = Nist<Sha256, U20, U2>;

/// SP 800-208 `XMSSMT-SHA2_60/6_256` parameter set.
pub type XmssMtSha2_60_6_256 = Nist<Sha256, U10, U5>;

/// SP 800-208 `XMSSMT-SHA2_60/12_256` parameter set.
pub type XmssMtSha2_60_12_256 = Nist<Sha256, U5, U11>;

/// SP 800-208 `XMSSMT-SHA2_20/2_192` parameter set.
pub type XmssMtSha2_20_2_192 = Nist<Sha256_192, U10, U1>;

/// SP 800-208 `XMSSMT-SHA2_20/4_192` parameter set.
pub type XmssMtSha2_20_4_192 = Nist<Sha256_192, U5, U3>;

/// SP 800-208 `XMSSMT-SHA2_40/2_192` parameter set.
pub type XmssMtSha2_40_2_192 = Nist<Sha256_192, U20, U1>;

/// SP 800-208 `XMSSMT-SHA2_40/4_192` parameter set.
pub type XmssMtSha2_40_4_192 = Nist<Sha256_192, U10, U3>;

/// SP 800-208 `XMSSMT-SHA2_40/8_192` parameter set.
pub type XmssMtSha2_40_8_192 = Nist<Sha256_192, U5, U7>;

/// SP 800-208 `XMSSMT-SHA2_60/3_192` parameter set.
pub type XmssMtSha2_60_3_192 = Nist<Sha256_192, U20, U2>;

/// SP 800-208 `XMSSMT-SHA2_60/6_192` parameter set.
pub type XmssMtSha2_60_6_192 = Nist<Sha256_192, U10, U5>;

/// SP 800-208 `XMSSMT-SHA2_60/12_192` parameter set.
pub type XmssMtSha2_60_12_192 = Nist<Sha256_192, U5, U11>;

/// SP 800-208 `XMSSMT-SHAKE256_20/2_256` parameter set.
pub type XmssMtShake256_20_2_256 = Nist<XofFixedWrapper<shake::Shake256, U32>, U10, U1>;

/// SP 800-208 `XMSSMT-SHAKE256_20/4_256` parameter set.
pub type XmssMtShake256_20_4_256 = Nist<XofFixedWrapper<shake::Shake256, U32>, U5, U3>;

/// SP 800-208 `XMSSMT-SHAKE256_40/2_256` parameter set.
pub type XmssMtShake256_40_2_256 = Nist<XofFixedWrapper<shake::Shake256, U32>, U20, U1>;

/// SP 800-208 `XMSSMT-SHAKE256_40/4_256` parameter set.
pub type XmssMtShake256_40_4_256 = Nist<XofFixedWrapper<shake::Shake256, U32>, U10, U3>;

/// SP 800-208 `XMSSMT-SHAKE256_40/8_256` parameter set.
pub type XmssMtShake256_40_8_256 = Nist<XofFixedWrapper<shake::Shake256, U32>, U5, U7>;

/// SP 800-208 `XMSSMT-SHAKE256_60/3_256` parameter set.
pub type XmssMtShake256_60_3_256 = Nist<XofFixedWrapper<shake::Shake256, U32>, U20, U2>;

/// SP 800-208 `XMSSMT-SHAKE256_60/6_256` parameter set.
pub type XmssMtShake256_60_6_256 = Nist<XofFixedWrapper<shake::Shake256, U32>, U10, U5>;

/// SP 800-208 `XMSSMT-SHAKE256_60/12_256` parameter set.
pub type XmssMtShake256_60_12_256 = Nist<XofFixedWrapper<shake::Shake256, U32>, U5, U11>;

/// SP 800-208 `XMSSMT-SHAKE256_20/2_192` parameter set.
pub type XmssMtShake256_20_2_192 = Nist<XofFixedWrapper<shake::Shake256, U24>, U10, U1>;

/// SP 800-208 `XMSSMT-SHAKE256_20/4_192` parameter set.
pub type XmssMtShake256_20_4_192 = Nist<XofFixedWrapper<shake::Shake256, U24>, U5, U3>;

/// SP 800-208 `XMSSMT-SHAKE256_40/2_192` parameter set.
pub type XmssMtShake256_40_2_192 = Nist<XofFixedWrapper<shake::Shake256, U24>, U20, U1>;

/// SP 800-208 `XMSSMT-SHAKE256_40/4_192` parameter set.
pub type XmssMtShake256_40_4_192 = Nist<XofFixedWrapper<shake::Shake256, U24>, U10, U3>;

/// SP 800-208 `XMSSMT-SHAKE256_40/8_192` parameter set.
pub type XmssMtShake256_40_8_192 = Nist<XofFixedWrapper<shake::Shake256, U24>, U5, U7>;

/// SP 800-208 `XMSSMT-SHAKE256_60/3_192` parameter set.
pub type XmssMtShake256_60_3_192 = Nist<XofFixedWrapper<shake::Shake256, U24>, U20, U2>;

/// SP 800-208 `XMSSMT-SHAKE256_60/6_192` parameter set.
pub type XmssMtShake256_60_6_192 = Nist<XofFixedWrapper<shake::Shake256, U24>, U10, U5>;

/// SP 800-208 `XMSSMT-SHAKE256_60/12_192` parameter set.
pub type XmssMtShake256_60_12_192 = Nist<XofFixedWrapper<shake::Shake256, U24>, U5, U11>;

#[cfg(test)]
mod tests {
    use super::XmssSha2_10_192;
    use crate::tests::{hex, reference_vector};

    #[test]
    fn reference() {
        // XMSS-SHA2_10_192: unmodified C reference, using SP 800-208 PRFkeygen.
        const PUBLIC_KEY: &[u8] = &hex::<48>(concat!(
            "414a7ddb55551fd130e43c95d3a019df98bfe9695b3468b02424242424242424",
            "24242424242424242424242424242424",
        ));
        const SIGNATURE: &[u8] = &hex::<1492>(concat!(
            "00000000e8f8900b498c3279ad4f7cf5c78eaeffa1f276e412df661118b3076a",
            "ec7d4ff3f7e1c22143c7c84a3b13f7ad2d22d4dbbc9cd1618c7a84ff4482c903",
            "341364624341f263c89c67eb92b45768dee56f3ad728b7dfae8730031b8b857a",
            "470bed162a6a75d9b2ba1bef9b991d5f2f6cabcf5e3cf988b55e63d2e0a0fd75",
            "22608eff740235183221bfba8ad2e544044b6c2face58dc34de6f1def3bb47f3",
            "a7ae9934120fbca4dce545bfd1a03ead9af5a19a815da3577023a8e79aaafacb",
            "4f0779fa5a6024c53ee2e4b76d42c7340bcfe4a39b4d665bbb232a01793d8469",
            "86d3745b1ffb5af3f2390df98b01d6c745c656b05fae9aefc04668e2ef6244b9",
            "722711237b5bf500f6616ab7ec0cab54daaeadecfaef7cef5ae27fcf8e6c06ba",
            "77da39e0f3e31d5598ff9a5b689ccf0155fd2f6030848f2e43f4ebf48db9ed72",
            "bc62bb8278f01b66d9e190d813a33378aa1c1657bc39d93691b5f3113993a97f",
            "e59533f16959bb24d342a8d99ffd31254288f9636be4fe0f5fab81d28f7de96e",
            "0b2d272226a79cd2788503e41daf9de5c62794ea407dae56d77e0d57969acf8e",
            "217a47b7ffa5ceea984128b37a252e6404f36dc952403795af7371f87427bfed",
            "a7f363f4348a27ecf3a19eca842fe5f734010355678b34bf8e4108de019d71fb",
            "423401d903cad979c7f68e2d9c052c41e10a038ec6c017280d8425cfbba2a4e4",
            "e08d5115f55e12a8c861678ee8577e3b207a704f7e02a612b910efb91a94aa72",
            "baccd1f1aa6400680bbfec98dc4fd4ed9cc8395461d09c1ed1144c8ac7d048ac",
            "49a6df01db3341e482972fd5b1c0a24710ea172db9647046cc14f7ddb37ed6ad",
            "2323b0e52a716cf238e9fbafbae0a2f44f79ac080b7bc3007e0a8054fedb737a",
            "9b3e1a85d1fc6c3d7a84d69fa92844fb4d9d2dafaf1bc2186a5ec871e65071f0",
            "73cdfa1ae1169d6345e563c6757c6155783deef778dbf687f7b96393a95ffbf2",
            "1c745a6487bb9505bbc5d0bc3a44c5b5c36b26d0d1f06d90dd3e16c741278f51",
            "0ae77ff3c8ee56d7b310ad8973fb26c1044d5668cafd5391a17b29d44a1b6fbe",
            "462f355c917bcfba24a5e88550ffd172185afaacfff9f9592013b72b642237f2",
            "ad04c11dc1ee6f188bd29199fe5bec3b725865fee3edac1d02d1cb08c16d5b49",
            "95dc7c91c289f4d7883eb385d37c1d31c3f589b116fbafb833d8444c8f86b7f3",
            "9f27258dffc8167d29b1f0a1b07957ee3af06902058d034baa81b4d92ac2dda2",
            "8cb7046bd53a8e6782377a7205ae12aabd40843afbf81690fdab918741fc9c5e",
            "1f13bdd2e3f88a8c3bc50d09e60018a848acd6c651536695b9c09d4d2f679914",
            "4bb225cf5ff1a54a1bccf975e95f538cd7f6078863c0d4a8d4981ee24e7636a5",
            "33060f8218695ac5f5f991d3274ea54873db35c2bfcdd13af009a281cc14340b",
            "4ce8ec15c8e253ffdcdddc618f0ba8e72d59df85ca2120440d219c1b7ed3745d",
            "638659f8f615cc5f7db45a3d72ceeedb6f2488b9fa5cdecf172534a05d0143f2",
            "98b7292ca99d9f29641d116ab099bad20ef000b170575ec7b15f5109622f0ed1",
            "19bb942f381b874f9e420fbf26bbc5ead865cc972ae5a60399fa5fc01bbf3885",
            "8f9df5f7fe7579573220156070b76f130abb10eb743e03cafedec5b4ae1ab022",
            "1ca7a2b708fab7bee24d3fe3c55797e08ceb66153f08df2e3babc2d7cee23f59",
            "7a71b82f10cd6f7b761fa16faa317e6d53bf6a6c70bc86722e48844203b18d20",
            "d55c2d17dc529243105e405d74c46984d6b4f0104a2c7f0706f44933b20e2efb",
            "f75c85f71629e509cfe9c2cac50fc83efb5b470ce98f0373c5ff69fd6960eb86",
            "22971e8bec1f0ffaa2aae2576682afcb0b7f34aa9f10369a038cdf702fdfb51b",
            "20e23d40afa21524ec9288edafbf99d0e77d30f769509ccbf7440407f0ff6354",
            "f8c0d7dcbf216d8621db0075c11d458a67773d3582abbb0aa55e369688ab85be",
            "505ce6e40a3af95ab9ae356fc692f667aef223455e77cb88c229d7f46e4954a5",
            "f64376f21d276781a6d961ee08c48b811c8467bf7553beacad296a9ad9cbd449",
            "e6bb127baf53bf7ca664cfec45a3193488176274",
        ));
        reference_vector::<XmssSha2_10_192>(PUBLIC_KEY, SIGNATURE);
    }
}
