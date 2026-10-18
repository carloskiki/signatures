use crate::{MerkleScheme, Storage};

/// Recomputes sibling subtrees for each successive authentication path.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Naive<const HEIGHT: usize>(u32);

impl<W: MerkleScheme, const HEIGHT: usize> Storage<W> for Naive<HEIGHT> {
    fn initialize(_: &mut W, _: &crate::Element<W>) -> Self {
        Default::default()
    }

    /// Returns siblings from leaf to root and advances to the next leaf.
    fn authentication_path(
        &mut self,
        scheme: &mut W,
        key: &crate::Element<W>,
    ) -> impl Iterator<Item = crate::Element<W>> {
        const { assert!(HEIGHT < 32, "leaf count must fit in u32") };
        let leaf_count = 1u32 << HEIGHT;
        assert!(self.0 < leaf_count, "all Merkle tree leaves have been used");
        let leaf_index = self.0;
        self.0 += 1;
        let mut path: [crate::Element<W>; HEIGHT] = std::array::from_fn(|_| Default::default());

        // Build larger sibling subtrees first. Lower path entries serve as the
        // tree-hash stack until they are replaced by their final sibling nodes.
        for subtree_height in (0..HEIGHT).rev() {
            let start = ((leaf_index >> subtree_height) ^ 1) << subtree_height;
            let end = start + (1u32 << subtree_height);
            for index in start..end {
                scheme.leaf(index);
                let mut node = scheme.verifying_key(key);
                let mut node_index = index;
                let mut height = 0;
                while height < subtree_height && !node_index.is_multiple_of(2) {
                    (node_index, node) = scheme.parent(
                        height as u8,
                        (HEIGHT - 1 - height) as u8,
                        node_index,
                        &node,
                        &path[height],
                    );
                    height += 1;
                }
                path[height] = node;
            }
        }

        scheme.leaf(leaf_index);
        path.into_iter()
    }

    fn index(&self) -> u64 {
        u64::from(self.0)
    }
}

#[cfg(all(test, feature = "rfc8391"))]
mod tests {
    use super::*;
    use crate::{Element, Scheme, rfc8391::Sha256};

    fn check_paths<const HEIGHT: usize>() {
        let seed = Default::default();
        let key = Default::default();
        let message = Default::default();
        let mut scheme = Sha256::from(&seed);
        let mut storage = Naive::<HEIGHT>::initialize(&mut scheme, &key);
        let leaf_count = 1u32 << HEIGHT;

        // Recursive reference calculation uses no heap storage.
        fn root(
            scheme: &mut Sha256,
            key: &Element<Sha256>,
            height: u8,
            tree_height: u8,
            index: u32,
        ) -> Element<Sha256> {
            if height == 0 {
                scheme.leaf(index);
                return scheme.verifying_key(key);
            }
            let left = root(scheme, key, height - 1, tree_height, index * 2);
            let right = root(scheme, key, height - 1, tree_height, index * 2 + 1);
            scheme
                .parent(height - 1, tree_height - height, index * 2, &left, &right)
                .1
        }
        let expected_root = root(&mut scheme, &key, HEIGHT as u8, HEIGHT as u8, 0);

        for index in 0..leaf_count {
            assert_eq!(
                <Naive<HEIGHT> as Storage<Sha256>>::index(&storage),
                u64::from(index)
            );
            let mut path: [Element<Sha256>; HEIGHT] = std::array::from_fn(|_| Default::default());
            let mut generated = storage.authentication_path(&mut scheme, &key);
            for node in &mut path {
                *node = generated.next().unwrap();
            }
            assert!(generated.next().is_none());
            drop(generated);
            assert_eq!(scheme.address, index);
            let signature = scheme.sign(&key, &message);
            assert_eq!(
                MerkleScheme::verifying_key_from_signature(
                    &scheme, &message, &signature, &path, index
                ),
                expected_root,
            );
        }
        assert_eq!(
            <Naive<HEIGHT> as Storage<Sha256>>::index(&storage),
            u64::from(leaf_count)
        );
    }

    #[test]
    fn paths_for_every_leaf() {
        check_paths::<0>();
        check_paths::<1>();
        check_paths::<3>();
    }

    #[test]
    #[should_panic(expected = "all Merkle tree leaves have been used")]
    fn exhausted_tree_rejects_another_path() {
        let seed = Default::default();
        let key = Default::default();
        let mut scheme = Sha256::from(&seed);
        let mut storage = Naive::<0>::initialize(&mut scheme, &key);
        storage
            .authentication_path(&mut scheme, &key)
            .for_each(drop);
        storage
            .authentication_path(&mut scheme, &key)
            .for_each(drop);
    }
}
