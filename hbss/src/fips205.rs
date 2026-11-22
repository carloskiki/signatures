use crate::{
    TruncateWrapper,
    wots::{Element, MerkleScheme, MultiTreeScheme, Scheme},
};
use core::{
    marker::PhantomData,
    ops::{Add, Mul},
};
use digest::{
    Digest, ExtendableOutput, XofFixedWrapper,
    array::ArraySize,
    consts::{U2, U3, U32},
    typenum::{Const, IsLessOrEqual, Prod, Sum, ToUInt, True, U, Unsigned},
};
use sha2::{Sha256, Sha512};

#[cfg(test)]
mod tests;

const WOTS_HASH: u8 = 0;
const WOTS_PK: u8 = 1;
const TREE: u8 = 2;
const WOTS_PRF: u8 = 5;

#[derive(Clone)]
pub struct Shake<const N: usize, H, D> {
    pub layer: u32,
    pub tree: u64,
    pub address: u32,
    digest: shake::Shake256,
    parameters: PhantomData<(H, D)>,
}

impl<const N: usize, H, D> From<&[u8; N]> for Shake<N, H, D> {
    fn from(seed: &[u8; N]) -> Self {
        const { assert!(matches!(N, 16 | 24 | 32), "Invalid N parameter") };
        let mut digest = shake::Shake256::default();
        digest::Update::update(&mut digest, seed);
        Self {
            layer: 0,
            tree: 0,
            address: 0,
            digest,
            parameters: PhantomData,
        }
    }
}

impl<const N: usize, H, D> Shake<N, H, D> {
    fn digest_state(&self, kind: u8, chain_index: u32, hash_index: u32) -> shake::Shake256 {
        use digest::Update;
        let mut digest = self.digest.clone();
        digest.update(&self.layer.to_be_bytes());
        digest.update(&[0; 4]);
        digest.update(&self.tree.to_be_bytes());
        digest.update(&[0; 3]);
        digest.update(&[kind]);
        digest.update(&if kind == TREE { 0 } else { self.address }.to_be_bytes());
        digest.update(&chain_index.to_be_bytes());
        digest.update(&hash_index.to_be_bytes());
        digest
    }

    /// Computes F, or PRF when `kind = 5` and `hash_index = 0`.
    pub fn digest(&self, kind: u8, chain_index: u32, hash_index: u32, value: &[u8; N]) -> [u8; N] {
        self.compress_elements(kind, chain_index, hash_index, [value])
    }

    fn compress_elements(
        &self,
        kind: u8,
        chain_index: u32,
        hash_index: u32,
        elements: impl IntoIterator<Item = impl AsRef<[u8]>>,
    ) -> [u8; N] {
        let mut digest = self.digest_state(kind, chain_index, hash_index);
        for element in elements {
            digest::Update::update(&mut digest, element.as_ref());
        }
        let mut output = [0; N];
        digest.finalize_xof_into(&mut output);
        output
    }
}

#[derive(Clone)]
pub struct Sha2<const N: usize, H, D> {
    pub layer: u32,
    pub tree: u64,
    pub address: u32,
    seed: [u8; N],
    parameters: PhantomData<(H, D)>,
}

impl<const N: usize, H, D> From<&[u8; N]> for Sha2<N, H, D> {
    fn from(seed: &[u8; N]) -> Self {
        const { assert!(matches!(N, 16 | 24 | 32), "Invalid N parameter") };
        Self {
            layer: 0,
            tree: 0,
            address: 0,
            seed: *seed,
            parameters: PhantomData,
        }
    }
}

impl<const N: usize, H, D> Sha2<N, H, D> {
    fn update_address(
        &self,
        digest: &mut impl digest::Update,
        kind: u8,
        chain_index: u32,
        hash_index: u32,
    ) {
        digest.update(&[self.layer as u8]);
        digest.update(&self.tree.to_be_bytes());
        digest.update(&[kind]);
        digest.update(&if kind == TREE { 0 } else { self.address }.to_be_bytes());
        digest.update(&chain_index.to_be_bytes());
        digest.update(&hash_index.to_be_bytes());
    }

    fn digest_state(&self, kind: u8, chain_index: u32, hash_index: u32) -> Sha256 {
        let mut digest = Sha256::new();
        digest.update(self.seed);
        digest.update(&[0; 64][N..]);
        self.update_address(&mut digest, kind, chain_index, hash_index);
        digest
    }

    /// Computes F, or PRF when `kind = 5` and `hash_index = 0`.
    pub fn digest(&self, kind: u8, chain_index: u32, hash_index: u32, value: &[u8; N]) -> [u8; N] {
        let mut digest = self.digest_state(kind, chain_index, hash_index);
        digest.update(value);
        digest.finalize()[..N].try_into().unwrap()
    }

    fn compress_elements(
        &self,
        kind: u8,
        chain_index: u32,
        hash_index: u32,
        elements: impl IntoIterator<Item = impl AsRef<[u8]>>,
    ) -> [u8; N] {
        if N == 16 {
            let mut digest = self.digest_state(kind, chain_index, hash_index);
            for element in elements {
                digest.update(element.as_ref());
            }
            digest.finalize()[..N].try_into().unwrap()
        } else {
            let mut digest = Sha512::new();
            digest.update(self.seed);
            digest.update(&[0; 128][N..]);
            self.update_address(&mut digest, kind, chain_index, hash_index);
            for element in elements {
                digest.update(element.as_ref());
            }
            digest.finalize()[..N].try_into().unwrap()
        }
    }
}

macro_rules! impl_scheme {
    ($ty:ty, $digest:ty) => {
        impl<const N: usize, H, D> Scheme for $ty
        where
            Const<N>: ToUInt,
            U<N>: ArraySize<ArrayType<u8> = [u8; N]> + IsLessOrEqual<U32, Output = True>,
            U<N>: Mul<U2, Output: Add<U3, Output: ArraySize>>,
        {
            type Digest = $digest;
            type Seed = [u8; N];
            type SignatureLength = Sum<Prod<U<N>, U2>, U3>;
            const W: u8 = 4;

            fn chain(
                &self,
                chain_index: u16,
                hash_index: u8,
                element: &Element<Self>,
            ) -> Element<Self> {
                self.digest(
                    WOTS_HASH,
                    u32::from(chain_index),
                    u32::from(hash_index),
                    element.as_ref(),
                )
                .into()
            }

            fn encode(message: &Element<Self>) -> impl Iterator<Item = u8> {
                crate::wots::encode::<4>(message, 3)
            }

            fn compress(&self, elements: impl IntoIterator<Item = Element<Self>>) -> Element<Self> {
                self.compress_elements(WOTS_PK, 0, 0, elements).into()
            }

            fn generate(&self, key: &Element<Self>) -> impl Iterator<Item = Element<Self>> {
                (0..Self::SignatureLength::U32)
                    .map(move |index| self.digest(WOTS_PRF, index, 0, key.as_ref()).into())
            }
        }

        impl<const N: usize, H, D> MerkleScheme for $ty
        where
            Const<N>: ToUInt,
            U<N>: ArraySize<ArrayType<u8> = [u8; N]> + IsLessOrEqual<U32, Output = True>,
            U<N>: Mul<U2, Output: Add<U3, Output: ArraySize>>,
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
                let children = if index.is_multiple_of(2) {
                    [node, sibling]
                } else {
                    [sibling, node]
                };
                let index = index / 2;
                (
                    self.compress_elements(TREE, u32::from(height) + 1, index, children)
                        .into(),
                    index,
                )
            }

            fn leaf(&mut self, index: u32) {
                self.address = index;
            }
        }

        impl<const N: usize, H, D> MultiTreeScheme for $ty
        where
            Const<N>: ToUInt,
            U<N>: ArraySize<ArrayType<u8> = [u8; N]> + IsLessOrEqual<U32, Output = True>,
            U<N>: Mul<U2, Output: Add<U3, Output: ArraySize>>,
            H: Unsigned + IsLessOrEqual<U32, Output = True>,
            D: ArraySize,
        {
            type Degree = D;

            fn tree(&mut self, layer: u8, index: u64) {
                self.layer = u32::from(layer);
                self.tree = index;
            }
        }
    };
}

impl_scheme!(Shake<N, H, D>, XofFixedWrapper<shake::Shake256, U<N>>);
impl_scheme!(Sha2<N, H, D>, TruncateWrapper<Sha256, U<N>>);
