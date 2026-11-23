use core::{
    cmp::{Eq, Ord, Ordering},
    hash::{Hash, Hasher},
};
use digest::{
    array::{Array, ArraySize},
    typenum::*,
};

use crate::wots::{Element, MerkleScheme};

/// A leaf-subtree cache and cache of every right node in the upper tree.
pub struct TraversalCache<W: MerkleScheme<Height: CacheCompatible>> {
    leaves: Array<Element<W>, <W::Height as CacheCompatible>::L>,
    // Right nodes are grouped by height; consumed slots hold left siblings.
    nodes: Array<Element<W>, <W::Height as CacheCompatible>::Q>,
}

// Height groups have lengths 2^(n - 1), 2^(n - 2), ... , 1.
fn level_offset(upper_height: usize, height: usize) -> usize {
    (1usize << upper_height) - (1usize << (upper_height - height))
}

impl<W: MerkleScheme<Height: CacheCompatible>> TraversalCache<W> {
    /// Initializes both caches while computing the current tree's public root.
    pub fn initialize(scheme: &mut W, key: &Element<W>) -> (Self, Element<W>) {
        let mut cache = Self {
            leaves: Array::default(),
            nodes: Array::default(),
        };
        let lower_height = cache.leaves.len().trailing_zeros() as usize;
        let upper_height = W::Height::USIZE - lower_height;
        let mut stack = Array::<Element<W>, W::Height>::default();
        let root = subtree_root_with(scheme, key, 0, &mut stack, &[], |height, index, node| {
            let height = usize::from(height);
            if height == 0 && (index as usize) < cache.leaves.len() {
                cache.leaves[index as usize] = node.clone();
            }
            if height >= lower_height && !index.is_multiple_of(2) {
                let level = height - lower_height;
                cache.nodes[level_offset(upper_height, level) + (index / 2) as usize] =
                    node.clone();
            }
        });
        (cache, root)
    }

    /// Returns the current tree's authentication path and advances the traversal cache.
    /// Leaf indices must start at zero and advance sequentially, using the tree and key
    /// passed to `initialize`.
    ///
    /// If the leaf index is out of bounds, returns `None` and leaves the cache unchanged.
    pub fn authentication_path(
        &mut self,
        scheme: &mut W,
        key: &Element<W>,
        leaf: u32,
    ) -> Option<Array<Element<W>, W::Height>> {
        if u64::from(leaf) >= (1u64 << W::Height::USIZE) {
            return None;
        }
        let chunk_size = self.leaves.len();
        let lower_height = chunk_size.trailing_zeros() as usize;
        let upper_height = W::Height::USIZE - lower_height;
        let chunk = leaf >> lower_height;
        let leaf_index = leaf as usize % chunk_size;
        let chunk_start = u64::from(leaf) - leaf_index as u64;
        let mut path = Array::<Element<W>, W::Height>::default();

        if leaf_index == 0 && leaf != 0 {
            let changed_height = chunk.trailing_zeros() as usize;
            let mut node = self.leaves[chunk_size - 1].clone();
            let mut node_index = chunk - 1;
            for height in 0..changed_height {
                (node, node_index) = scheme.parent(
                    (lower_height + height) as u8,
                    node_index,
                    &node,
                    &self.nodes[level_offset(upper_height, height) + (node_index / 2) as usize],
                );
            }
            // Its right sibling is no longer needed once traversal enters it.
            self.nodes[level_offset(upper_height, changed_height) + (node_index / 2) as usize] =
                node;
            // The last slot retained the old chunk root until the upper path
            // could consume it. All other slots already hold new leaves.
            scheme.leaf((chunk_start + chunk_size as u64 - 1) as u32);
            self.leaves[chunk_size - 1] = scheme.verifying_key(key);
        }

        // Finalize higher siblings first so lower path entries remain scratch.
        for height in (0..lower_height).rev() {
            let mask = 1usize << height;
            path[height] = if leaf_index & mask == 0 {
                let start = (leaf_index + 1).next_multiple_of(mask);
                subtree_root(
                    scheme,
                    key,
                    (chunk_start + start as u64) as u32,
                    &mut path[..height],
                    &self.leaves[start..start + mask],
                )
            } else {
                self.leaves[(leaf_index & !(mask - 1)) - 1].clone()
            };
        }
        for (height, node) in path[lower_height..].iter_mut().enumerate() {
            *node = self.nodes
                [level_offset(upper_height, height) + (chunk >> (height + 1)) as usize]
                .clone();
        }

        // Collapse the completed left siblings into this slot. Each consumed
        // sibling slot can immediately hold its leaf for the next chunk.
        let mut node_index = leaf;
        for height in 0..lower_height {
            let mask = 1usize << height;
            if leaf_index & mask == 0 {
                break;
            }
            (self.leaves[leaf_index], node_index) = scheme.parent(
                height as u8,
                node_index,
                &self.leaves[leaf_index],
                &path[height],
            );
            if chunk_start + (chunk_size as u64) < (1u64 << W::Height::USIZE) {
                let slot = leaf_index - mask;
                scheme.leaf((chunk_start + chunk_size as u64 + slot as u64) as u32);
                self.leaves[slot] = scheme.verifying_key(key);
            }
        }
        Some(path)
    }
}

impl<W: MerkleScheme<Height: CacheCompatible>> Clone for TraversalCache<W> {
    fn clone(&self) -> Self {
        Self {
            leaves: self.leaves.clone(),
            nodes: self.nodes.clone(),
        }
    }
}

impl<W> Copy for TraversalCache<W>
where
    W: MerkleScheme<Height: CacheCompatible>,
    Array<Element<W>, <W::Height as CacheCompatible>::L>: Copy,
    Array<Element<W>, <W::Height as CacheCompatible>::Q>: Copy,
{
}

impl<W: MerkleScheme<Height: CacheCompatible>> core::fmt::Debug for TraversalCache<W> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TraversalCache")
            .field("leaves", &self.leaves)
            .field("nodes", &self.nodes)
            .finish()
    }
}

impl<W: MerkleScheme<Height: CacheCompatible>> PartialEq for TraversalCache<W> {
    fn eq(&self, other: &Self) -> bool {
        self.leaves == other.leaves && self.nodes == other.nodes
    }
}

impl<W: MerkleScheme<Height: CacheCompatible>> Eq for TraversalCache<W> {}

impl<W: MerkleScheme<Height: CacheCompatible>> PartialOrd for TraversalCache<W> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<W: MerkleScheme<Height: CacheCompatible>> Ord for TraversalCache<W> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.leaves
            .cmp(&other.leaves)
            .then_with(|| self.nodes.cmp(&other.nodes))
    }
}

impl<W: MerkleScheme<Height: CacheCompatible>> Hash for TraversalCache<W> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.leaves.hash(state);
        self.nodes.hash(state);
    }
}

/// Computes the current tree's root and the authentication path for `leaf`.
/// Leaves the scheme at the last address used to compute a node.
pub fn root_and_path<W: MerkleScheme>(
    scheme: &mut W,
    key: &Element<W>,
    leaf: u32,
) -> (Element<W>, Array<Element<W>, W::Height>) {
    let mut path = Array::<Element<W>, W::Height>::default();
    let mut stack = Array::<Element<W>, W::Height>::default();
    let root = subtree_root_with(scheme, key, 0, &mut stack, &[], |height, index, node| {
        if usize::from(height) < W::Height::USIZE && index == ((leaf >> height) ^ 1) {
            path[usize::from(height)] = node.clone();
        }
    });
    (root, path)
}

/// Computes an aligned subtree whose height is `stack.len()`.
fn subtree_root<W: MerkleScheme>(
    scheme: &mut W,
    key: &Element<W>,
    start: u32,
    stack: &mut [Element<W>],
    leaf_cache: &[Element<W>],
) -> Element<W> {
    subtree_root_with(scheme, key, start, stack, leaf_cache, |_, _, _| {})
}

/// Computes an aligned subtree whose height is `stack.len()`.
///
/// The `visit` callback is called for every node in the subtree, starting with the leaves and
/// ending with the root.
fn subtree_root_with<W: MerkleScheme>(
    scheme: &mut W,
    key: &Element<W>,
    start: u32,
    stack: &mut [Element<W>],
    leaf_cache: &[Element<W>],
    mut visit: impl FnMut(u8, u32, &Element<W>),
) -> Element<W> {
    let subtree_height = stack.len() as u8;
    for base_index in (0..(1u64 << subtree_height)).map(|i| i as u32) {
        let mut index = base_index + start;
        let mut node = usize::try_from(base_index)
            .ok()
            .and_then(|index| leaf_cache.get(index).cloned())
            .unwrap_or_else(|| {
                scheme.leaf(index);
                scheme.verifying_key(key)
            });
        let mut height = 0u8;
        loop {
            visit(height, index, &node);
            if height == subtree_height {
                return node;
            }
            if index.is_multiple_of(2) {
                stack[usize::from(height)] = node;
                break;
            }
            (node, index) = scheme.parent(height, index, &node, &stack[usize::from(height)]);
            height += 1;
        }
    }
    unreachable!("a subtree always contains at least one leaf")
}

/// Cache capacities for a supported Merkle height.
pub trait CacheCompatible: ArraySize {
    /// Number of leaves in the lower subtree, a power of two.
    type L: ArraySize;
    /// Capacity for all `2^n - 1` right nodes, with `n = Height - log2(L)`.
    type Q: ArraySize;
}

macro_rules! cache_sizes {
    ($($h:ty => ($a:ty, $b:ty)),* $(,)?) => {
        $(
            impl CacheCompatible for $h {
                type L = $a;
                type Q = $b;
            }
        )*
    };
}

cache_sizes! {
    U2  => (U2, U1),
    U5  => (U8,  U3),
    U6  => (U8, U7),
    U7  => (U16, U7),
    U8  => (U16, U15),
    U9  => (U32, U15),
    U10 => (U32, U31),
    U11 => (U64, U31),
    U12 => (U64, U63),
    U13 => (U128, U63),
    U14 => (U128, U127),
    U15 => (U256, U127),
    U16 => (U256, U255),
    U17 => (U512, U255),
    U18 => (U512, U511),
    U19 => (U1024, U511),
    U20 => (U1024, U1024), // 1024 because 1023 is not an array size...
    U25 => (U8192, U4096), // 4096 because 4095 is not an array size...
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wots::Scheme;
    use core::{cell::Cell, marker::PhantomData, ops::Mul};
    use digest::{
        FixedOutput, HashMarker, Output, OutputSizeUser, Update,
        common::{InnerIvInit, InnerUser, Iv, IvSizeUser},
        consts::U0,
    };

    type Node = Array<u8, U8>;

    // The traversal tests use inexpensive deterministic nodes, not a WOTS or
    // cryptographic Merkle implementation.
    #[derive(Default)]
    struct TestDigest;

    impl OutputSizeUser for TestDigest {
        type OutputSize = U8;
    }
    impl HashMarker for TestDigest {}
    impl Update for TestDigest {
        fn update(&mut self, _: &[u8]) {
            unreachable!()
        }
    }
    impl FixedOutput for TestDigest {
        fn finalize_into(self, _: &mut Output<Self>) {
            unreachable!()
        }
    }

    struct TestScheme<H> {
        index: u64,
        leaf_selections: usize,
        leaves_generated: Cell<usize>,
        parents_computed: Cell<usize>,
        height: PhantomData<H>,
    }

    impl<H> InnerUser for TestScheme<H> {
        type Inner = TestDigest;
    }

    impl<H> IvSizeUser for TestScheme<H> {
        type IvSize = U0;
    }

    impl<H> InnerIvInit for TestScheme<H> {
        fn inner_iv_init(_: TestDigest, _: &Iv<Self>) -> Self {
            Self {
                index: 0,
                leaf_selections: 0,
                leaves_generated: Cell::new(0),
                parents_computed: Cell::new(0),
                height: PhantomData,
            }
        }
    }

    impl<H> Scheme for TestScheme<H> {
        type SignatureLength = U1;
        const W: u8 = 1;

        fn chain(&self, _: u16, _: u8, _: &Node) -> Node {
            unreachable!()
        }
        fn encode(_: &Node) -> impl Iterator<Item = u8> {
            core::iter::empty()
        }
        fn compress(&self, _: impl IntoIterator<Item = Node>) -> Node {
            unreachable!()
        }
        fn generate(&self, _: &Node) -> impl Iterator<Item = Node> {
            core::iter::empty()
        }
        fn verifying_key(&self, _: &Node) -> Node {
            self.leaves_generated.set(self.leaves_generated.get() + 1);
            leaf(self.index as u32)
        }
    }

    impl<H> MerkleScheme for TestScheme<H>
    where
        H: ArraySize + Mul<U1, Output: IsLessOrEqual<U64, Output = True>>,
    {
        type Height = H;
        type Layers = U1;

        fn layer(&mut self, _: u8) {}

        fn leaf(&mut self, index: u32) {
            self.leaf_selections += 1;
            self.index = u64::from(index);
        }
        fn index(&mut self, index: u64) {
            self.index = index;
        }
        fn parent(&self, height: u8, index: u32, node: &Node, sibling: &Node) -> (Node, u32) {
            self.parents_computed.set(self.parents_computed.get() + 1);
            let (left, right) = if index.is_multiple_of(2) {
                (node, sibling)
            } else {
                (sibling, node)
            };
            (parent(height, index / 2, left, right), index / 2)
        }
    }

    fn leaf(index: u32) -> Node {
        (u64::from(index) ^ 0xa076_1d64_78bd_642f)
            .to_be_bytes()
            .into()
    }

    fn parent(height: u8, index: u32, left: &Node, right: &Node) -> Node {
        let left = u64::from_be_bytes(left.clone().into());
        let right = u64::from_be_bytes(right.clone().into());
        (left.wrapping_mul(0xe703_7ed1_a0b4_28db)
            ^ right.rotate_left(23)
            ^ (u64::from(height) << 32)
            ^ u64::from(index))
        .to_be_bytes()
        .into()
    }

    fn reference(height: usize, index: u32) -> Node {
        if height == 0 {
            return leaf(index);
        }
        parent(
            (height - 1) as u8,
            index,
            &reference(height - 1, index * 2),
            &reference(height - 1, index * 2 + 1),
        )
    }

    fn check_traversal<H>(limit: usize)
    where
        H: CacheCompatible + Mul<U1, Output: IsLessOrEqual<U64, Output = True>>,
    {
        let mut scheme = TestScheme::<H>::inner_iv_init(TestDigest, &[].into());
        let key = Node::default();
        let (mut cache, root) = TraversalCache::initialize(&mut scheme, &key);
        let count = 1usize << H::USIZE;
        let chunk_size = cache.leaves.len();
        let lower_height = chunk_size.ilog2() as usize;
        let upper_height = H::USIZE - lower_height;
        assert_eq!(root, reference(H::USIZE, 0));
        assert_eq!(scheme.leaves_generated.get(), count);
        assert_eq!(scheme.parents_computed.get(), count - 1);
        assert_eq!(scheme.index, (count - 1) as u64);
        assert_eq!(scheme.leaf_selections, count);
        for index in 0..chunk_size {
            assert_eq!(cache.leaves[index], leaf(index as u32));
        }
        for height in 0..upper_height {
            for slot in 0..1usize << (upper_height - height - 1) {
                assert_eq!(
                    cache.nodes[level_offset(upper_height, height) + slot],
                    reference(lower_height + height, (slot * 2 + 1) as u32)
                );
            }
        }

        for index in 0..count.min(limit) {
            let chunk = index / chunk_size;
            let local = index % chunk_size;
            let mut generated = 0;
            let mut parents = local.trailing_ones() as usize;
            for height in 0..lower_height {
                if local & (1 << height) == 0 {
                    parents += (1 << height) - 1;
                }
            }
            if local == 0 && index != 0 {
                generated += 1; // The previous chunk's root slot becomes a leaf.
                parents += chunk.trailing_zeros() as usize;
            }
            if (chunk + 1) * chunk_size < count {
                generated += local.trailing_ones() as usize;
            }
            let before = scheme.leaves_generated.get();
            let parents_before = scheme.parents_computed.get();
            let path = cache
                .authentication_path(&mut scheme, &key, index as u32)
                .unwrap();
            assert_eq!(
                scheme.leaves_generated.get() - before,
                generated,
                "leaf work at index {index}"
            );
            assert_eq!(scheme.leaf_selections, scheme.leaves_generated.get());
            assert_eq!(
                scheme.parents_computed.get() - parents_before,
                parents,
                "parent work at index {index}"
            );
            // Large configurations still traverse every index up to the limit;
            // inspect the full reference tree at chunk boundaries to keep tests fast.
            if H::USIZE > 12 && local != 0 && local != chunk_size - 1 {
                continue;
            }
            for height in 0..H::USIZE {
                assert_eq!(
                    path[height],
                    reference(height, ((index >> height) ^ 1) as u32),
                    "path at index {index}, height {height}"
                );
            }
            for slot in 0..chunk_size {
                if slot > local {
                    assert_eq!(cache.leaves[slot], leaf((chunk * chunk_size + slot) as u32));
                } else {
                    let height = (slot + 1).trailing_zeros() as usize;
                    if slot + (1 << height) > local {
                        assert_eq!(
                            cache.leaves[slot],
                            reference(height, ((chunk * chunk_size + slot) >> height) as u32)
                        );
                    } else if (chunk + 1) * chunk_size < count {
                        assert_eq!(
                            cache.leaves[slot],
                            leaf(((chunk + 1) * chunk_size + slot) as u32)
                        );
                    }
                }
            }
            for height in 0..upper_height {
                for slot in 0..1usize << (upper_height - height - 1) {
                    let right_index = slot * 2 + 1;
                    let node_index = if right_index <= chunk >> height {
                        right_index - 1
                    } else {
                        right_index
                    };
                    assert_eq!(
                        cache.nodes[level_offset(upper_height, height) + slot],
                        reference(lower_height + height, node_index as u32),
                        "upper cache at chunk {chunk}, height {height}, slot {slot}"
                    );
                }
            }
            assert!(
                cache.nodes[(1 << upper_height) - 1..]
                    .iter()
                    .all(|node| *node == Node::default())
            );
        }
        if limit >= count {
            let leaves = cache.leaves.clone();
            let nodes = cache.nodes.clone();
            assert!(
                cache
                    .authentication_path(&mut scheme, &key, count as u32)
                    .is_none()
            );
            assert_eq!(cache.leaves, leaves);
            assert_eq!(cache.nodes, nodes);
        }
    }

    #[test]
    fn root_and_path_leaves_last_used_address() {
        let mut scheme = TestScheme::<U5>::inner_iv_init(TestDigest, &[].into());
        let (root, path) = root_and_path(&mut scheme, &Node::default(), 7);
        assert_eq!(root, reference(5, 0));
        for (height, sibling) in path.iter().enumerate() {
            assert_eq!(*sibling, reference(height, (7 >> height) ^ 1));
        }
        assert_eq!(scheme.index, 31);
        assert_eq!(scheme.leaf_selections, 32);
        assert_eq!(scheme.leaves_generated.get(), 32);
    }

    #[test]
    fn paths_and_cache_rollovers() {
        check_traversal::<U5>(usize::MAX);
        check_traversal::<U6>(usize::MAX);
        check_traversal::<U7>(usize::MAX);
        check_traversal::<U8>(usize::MAX);
        check_traversal::<U10>(usize::MAX);
        check_traversal::<U12>(usize::MAX);
        check_traversal::<U20>(3073);
    }
}
