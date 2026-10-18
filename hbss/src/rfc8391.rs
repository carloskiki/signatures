use crate::{Element, MerkleScheme};
use digest::{
    Digest, Output, OutputSizeUser, XofFixedWrapper,
    array::ArraySize,
    block_api::{CoreProxy, UpdateCore},
    common::{Block, BlockSizeUser},
    consts::{U2, U3, U32, U64},
    typenum::{self, Prod, Sum, Unsigned},
};
use std::ops::{Add, Mul, Shl};

#[cfg(test)]
mod tests;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Generic<'a, D: OutputSizeUser> {
    pub layer: u32,
    pub tree: u64,
    pub address: u32,
    pub seed: &'a Output<D>,
}

impl<D: OutputSizeUser> Generic<'_, D> {
    // SP 800-208's 192-bit parameter sets use four-byte domain prefixes.
    const PREFIX_LEN: usize = if D::OutputSize::USIZE == 24 {
        4
    } else {
        D::OutputSize::USIZE
    };
}

impl<'a, D: OutputSizeUser> From<&'a Output<D>> for Generic<'a, D> {
    fn from(seed: &'a Output<D>) -> Self {
        Self {
            layer: 0,
            tree: 0,
            address: 0,
            seed,
        }
    }
}

impl<D: Digest> Generic<'_, D> {
    fn prf(&self, kind: u8, high_index: u32, low_index: u32, bit_mask: u8) -> Output<D> {
        let mut digest = D::new();
        let mut prefix = Output::<D>::default();
        prefix[D::OutputSize::USIZE - 1] = 3;
        digest.update(&prefix[D::OutputSize::USIZE - Generic::<D>::PREFIX_LEN..]);

        digest.update(self.seed);
        digest.update(self.layer.to_be_bytes());
        digest.update(self.tree.to_be_bytes());
        digest.update([0; 3]);
        digest.update([kind]);
        // Hash tree addresses have a zero padding word instead of a leaf address.
        digest.update(if kind == 2 { 0 } else { self.address }.to_be_bytes());
        digest.update(high_index.to_be_bytes());
        digest.update(low_index.to_be_bytes());
        digest.update([0; 3]);
        digest.update([bit_mask]);
        digest.finalize()
    }
}

pub struct CoreMemo<D: CoreProxy> {
    pub layer: u32,
    pub tree: u64,
    pub address: u32,
    prf: D::Core,
}

impl<D: Digest + CoreProxy<Core: Clone>> CoreMemo<D> {
    fn prf(&self, kind: u8, high_index: u32, low_index: u32, bit_mask: u8) -> Output<D> {
        let mut digest = D::compose(self.prf.clone(), Default::default());
        digest.update(self.layer.to_be_bytes());
        digest.update(self.tree.to_be_bytes());
        digest.update([0; 3]);
        digest.update([kind]);
        digest.update(if kind == 2 { 0 } else { self.address }.to_be_bytes());
        digest.update(high_index.to_be_bytes());
        digest.update(low_index.to_be_bytes());
        digest.update([0; 3]);
        digest.update([bit_mask]);
        digest.finalize()
    }
}

impl<D: OutputSizeUser + CoreProxy> From<&Output<D>> for CoreMemo<D>
where
    D::OutputSize: Shl<typenum::B1, Output: ArraySize>,
    D::Core: UpdateCore + Default + BlockSizeUser<BlockSize = typenum::Double<D::OutputSize>>,
{
    fn from(seed: &Output<D>) -> Self {
        let mut prf = D::Core::default();
        let mut block = Block::<D::Core>::default();
        block[D::OutputSize::USIZE - 1] = 3;
        block[D::OutputSize::USIZE..].copy_from_slice(seed);
        prf.update_blocks(&[block]);
        Self {
            layer: 0,
            tree: 0,
            address: 0,
            prf,
        }
    }
}

macro_rules! impl_scheme {
    ([$($bounds:tt)*] $ty:ty) => {
impl<$($bounds)*> MerkleScheme for $ty
where
    D::OutputSize: Mul<U2, Output: Add<U3, Output: ArraySize>>,
{
    fn parent(
        &self,
        height: u8,
        _: u8,
        index: u32,
        node: &Element<Self>,
        sibling: &Element<Self>,
    ) -> (u32, Element<Self>) {
        let (left, right) = if index.is_multiple_of(2) {
            (node, sibling)
        } else {
            (sibling, node)
        };
        let index = index / 2;
        (
            index,
            self.rand_hash(2, u32::from(height), index, left, right),
        )
    }

    fn leaf(&mut self, index: u32) {
        self.address = index;
    }
}

impl<$($bounds)*> $ty {
    // RFC 8391, Algorithm 7, for L-tree (kind 1) and hash tree (kind 2) addresses.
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
        h.update(&prefix[D::OutputSize::USIZE - Generic::<D>::PREFIX_LEN..]);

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

impl<$($bounds)*> crate::Scheme for $ty
where
    D::OutputSize: Mul<U2, Output: Add<U3, Output: ArraySize>>,
{
    type Digest = D;

    const W: u32 = 4;
    type SignatureLength = Sum<Prod<D::OutputSize, U2>, U3>;

    fn chain(
        &self,
        chain_index: u32,
        hash_index: u32,
        element: &Element<Self>,
    ) -> Element<Self> {
        let key = self.prf(0, chain_index, hash_index, 0);
        let bm = self.prf(0, chain_index, hash_index, 1);
        let mut index = 0;

        let mut digest = D::new();
        let prefix = Output::<D>::default();
        digest.update(&prefix[D::OutputSize::USIZE - Generic::<D>::PREFIX_LEN..]);

        digest.update(&key);
        digest.update(bm.map(|x| {
            let byte = x ^ element[index];
            index += 1;
            byte
        }));
        digest.finalize()
    }

    fn encode(message: &Element<Self>) -> impl Iterator<Item = u32> {
        crate::encode::<4>(message, 3)
    }

    fn compress(
        &self,
        elements: impl IntoIterator<Item = Element<Self>>,
    ) -> Element<Self> {
        let mut layers: [_; 8] = std::array::from_fn(|_| Element::<Self>::default());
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

        if len == 0 {
            panic!("elements iterator should not be empty");
        }

        let first_height = len.trailing_zeros() as usize;
        let mut root = std::mem::take(&mut layers[first_height]);
        let mut index = (len >> first_height) - 1;

        for (height, layer) in layers.into_iter().enumerate().skip(first_height + 1) {
            index /= 2;
            if len & (1 << height) != 0 {
                root = self.rand_hash(1, height as u32, index / 2, &layer, &root);
            }
        }

        root
    }

    fn generate(
        &self,
        key: &Element<Self>,
    ) -> impl Iterator<Item = Element<Self>> {
        (0..Self::SignatureLength::USIZE).map(move |i| {
            let mut digest = D::new();
            digest.update(&{
                let mut prefix = Output::<D>::default();
                prefix[D::OutputSize::USIZE - 1] = 3;
                prefix
            });
            digest.update(key);
            digest.update([0; 28]);
            digest.update((i as u32).to_be_bytes());
            digest.finalize()
        })
    }
}
};
}

impl_scheme!([D: Digest] Generic<'_, D>);
impl_scheme!([D: CoreProxy<Core: Clone> + Digest] CoreMemo<D>);

pub type Sha256 = CoreMemo<sha2::Sha256>;
pub type Sha512 = CoreMemo<sha2::Sha512>;
pub type Shake256<'a> = Generic<'a, XofFixedWrapper<shake::Shake128, U32>>;
pub type Shake512<'a> = Generic<'a, XofFixedWrapper<shake::Shake256, U64>>;
