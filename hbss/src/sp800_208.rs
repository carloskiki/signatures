use crate::{Element, Scheme, TruncateWrapper, rfc8391::Generic};
use digest::{
    OutputSizeUser, XofFixedWrapper,
    array::ArraySize,
    consts::{U2, U3, U24, U32},
    typenum::{Prod, Sum, Unsigned},
};
use sha2::Sha256;
use std::ops::{Add, Mul};

#[cfg(test)]
mod tests;

pub type Sha256_192 = TruncateWrapper<Sha256, U24>;

pub struct Nist<'a, D: OutputSizeUser>(pub Generic<'a, D>);

impl<'a, D: OutputSizeUser> From<&'a digest::Output<D>> for Nist<'a, D> {
    fn from(seed: &'a digest::Output<D>) -> Self {
        Self(Generic::from(seed))
    }
}

impl<D: digest::Digest + OutputSizeUser> Scheme for Nist<'_, D>
where
    D::OutputSize: Mul<U2, Output: Add<U3, Output: ArraySize>>,
{
    type Digest = D;

    const W: u32 = 4;
    type SignatureLength = Sum<Prod<D::OutputSize, U2>, U3>;

    fn chain(&self, chain_index: u32, hash_index: u32, element: &Element<Self>) -> Element<Self> {
        self.0.chain(chain_index, hash_index, element)
    }

    fn encode(message: &Element<Self>) -> impl Iterator<Item = u32> {
        Generic::<D>::encode(message)
    }

    fn compress(&self, elements: impl IntoIterator<Item = Element<Self>>) -> Element<Self> {
        self.0.compress(elements)
    }

    fn generate(&self, key: &Element<Self>) -> impl Iterator<Item = Element<Self>> {
        const {
            assert!(
                matches!(D::OutputSize::USIZE, 24 | 32),
                "SP 800-208 defines WOTS+ only for n = 24 or n = 32"
            )
        }

        (0..Self::SignatureLength::USIZE).map(move |chain_index| {
            let mut digest = D::new();

            // PRFkeygen uses toByte(4, 4) for the 192-bit parameter sets and
            // toByte(4, 32) for the 256-bit parameter sets.
            if D::OutputSize::USIZE == 24 {
                digest::Digest::update(&mut digest, 4_u32.to_be_bytes());
            } else {
                let mut prefix = digest::Output::<D>::default();
                prefix[D::OutputSize::USIZE - 1] = 4;
                digest::Digest::update(&mut digest, prefix);
            }

            digest::Digest::update(&mut digest, key);
            digest::Digest::update(&mut digest, self.0.seed);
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

pub type Sha2_192<'a> = Nist<'a, Sha256_192>;
pub type Sha2_256<'a> = Nist<'a, Sha256>;
pub type Shake256_192<'a> = Nist<'a, XofFixedWrapper<shake::Shake256, U24>>;
pub type Shake256_256<'a> = Nist<'a, XofFixedWrapper<shake::Shake256, U32>>;
