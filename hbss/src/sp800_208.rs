use crate::{
    TruncateWrapper,
    rfc8391::Generic,
    wots::{Element, MerkleScheme, MultiTreeScheme, Scheme},
};
use core::ops::{Add, Mul};
use digest::{
    OutputSizeUser, XofFixedWrapper,
    array::ArraySize,
    consts::{U2, U3, U24, U32},
    typenum::{IsLessOrEqual, Prod, Sum, True, Unsigned},
};
use sha2::Sha256;

#[cfg(test)]
mod tests;

pub type Sha256_192 = TruncateWrapper<Sha256, U24>;

// PRFkeygen hashes the public seed after the secret key, so it needs the seed
// bytes as well as Generic's prepared PRF state.
pub struct Nist<Hash: OutputSizeUser, H, D>(pub Generic<Hash, H, D>, digest::Output<Hash>);

impl<Hash: digest::Digest, H, D> From<&digest::Output<Hash>> for Nist<Hash, H, D> {
    fn from(seed: &digest::Output<Hash>) -> Self {
        Self(Generic::from(seed), seed.clone())
    }
}

impl<Hash: digest::Digest + Clone, H, D> Scheme for Nist<Hash, H, D>
where
    Hash::OutputSize: Mul<U2, Output: Add<U3, Output: ArraySize>>,
{
    type Digest = Hash;
    type Seed = digest::Output<Hash>;

    const W: u32 = 4;
    type SignatureLength = Sum<Prod<Hash::OutputSize, U2>, U3>;

    fn chain(&self, chain_index: u32, hash_index: u32, element: &Element<Self>) -> Element<Self> {
        self.0.chain(chain_index, hash_index, element)
    }

    fn encode(message: &Element<Self>) -> impl Iterator<Item = u32> {
        Generic::<Hash, H, D>::encode(message)
    }

    fn compress(&self, elements: impl IntoIterator<Item = Element<Self>>) -> Element<Self> {
        self.0.compress(elements)
    }

    fn generate(&self, key: &Element<Self>) -> impl Iterator<Item = Element<Self>> {
        const {
            assert!(
                matches!(Hash::OutputSize::USIZE, 24 | 32),
                "SP 800-208 defines WOTS+ only for n = 24 or n = 32"
            )
        }

        (0..Self::SignatureLength::USIZE).map(move |chain_index| {
            let mut digest = Hash::new();

            // PRFkeygen uses toByte(4, 4) for the 192-bit parameter sets and
            // toByte(4, 32) for the 256-bit parameter sets.
            if Hash::OutputSize::USIZE == 24 {
                digest::Digest::update(&mut digest, 4_u32.to_be_bytes());
            } else {
                let mut prefix = digest::Output::<Hash>::default();
                prefix[Hash::OutputSize::USIZE - 1] = 4;
                digest::Digest::update(&mut digest, prefix);
            }

            digest::Digest::update(&mut digest, key);
            digest::Digest::update(&mut digest, &self.1);
            digest::Digest::update(&mut digest, self.0.layer.to_be_bytes());
            digest::Digest::update(&mut digest, self.0.tree.to_be_bytes());
            digest::Digest::update(&mut digest, 0_u32.to_be_bytes());
            digest::Digest::update(&mut digest, self.0.address.to_be_bytes());
            digest::Digest::update(&mut digest, (chain_index as u32).to_be_bytes());
            digest::Digest::update(&mut digest, [0_u8; 8]);

            digest::Digest::finalize(digest)
        })
    }
}

impl<Hash: digest::Digest + Clone, H, D> MerkleScheme for Nist<Hash, H, D>
where
    Hash::OutputSize: Mul<U2, Output: Add<U3, Output: ArraySize>>,
    H: Unsigned + IsLessOrEqual<U32, Output = True>,
{
    type Height = H;

    fn parent(
        &self,
        height: u8,
        index: u32,
        node: &Element<Self>,
        sibling: &Element<Self>,
    ) -> (Element<Self>, u32) {
        self.0.parent(height, index, node, sibling)
    }

    fn leaf(&mut self, index: u32) {
        self.0.leaf(index);
    }
}

impl<Hash: digest::Digest + Clone, H, D> MultiTreeScheme for Nist<Hash, H, D>
where
    Hash::OutputSize: Mul<U2, Output: Add<U3, Output: ArraySize>>,
    H: Unsigned + IsLessOrEqual<U32, Output = True>,
    D: ArraySize,
{
    type Degree = D;

    fn tree(&mut self, layer: u8, index: u64) {
        self.0.tree(layer, index);
    }
}

pub type Sha2_192<H, D> = Nist<Sha256_192, H, D>;
pub type Sha2_256<H, D> = Nist<Sha256, H, D>;
pub type Shake256_192<H, D> = Nist<XofFixedWrapper<shake::Shake256, U24>, H, D>;
pub type Shake256_256<H, D> = Nist<XofFixedWrapper<shake::Shake256, U32>, H, D>;
