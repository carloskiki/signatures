#![cfg(feature = "rfc8391")]

use digest::{Digest, array::ArraySize, consts::U2, consts::U3};
use hbss::{MerkleScheme, rfc8391::Generic};
use std::ops::{Add, Mul};

// Independently computed using Python hashlib and the address layout and
// RAND_HASH construction in RFC 8391 Sections 2.5, 4.1.4, and 5.1.
fn check<D: Digest>(expected: [&str; 2])
where
    D::OutputSize: Mul<U2, Output: Add<U3, Output: ArraySize>>,
{
    let mut seed = digest::Output::<D>::default();
    let mut left = seed.clone();
    let mut right = seed.clone();
    for i in 0..seed.len() {
        seed[i] = i as u8;
        left[i] = (i as u8).wrapping_mul(3).wrapping_add(7);
        right[i] = (i as u8).wrapping_mul(5).wrapping_add(11);
    }
    let mut scheme = Generic::<D>::from(&seed);
    scheme.layer = 1;
    scheme.tree = 0x0123_4567_89ab_cdef;
    scheme.leaf(42);
    for (height, expected) in [0, 7].into_iter().zip(expected) {
        let (index, parent) = scheme.parent(height, 0, 10, &left, &right);
        assert_eq!(index, 5);
        let actual: String = parent.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(actual, expected);
        assert_eq!(
            scheme.parent(height, 0, 11, &right, &left),
            (index, parent.clone())
        );
        // The current leaf address must not affect a hash tree address.
        scheme.leaf(0);
        assert_eq!(scheme.parent(height, 9, 10, &left, &right), (index, parent));
        scheme.leaf(42);
    }
}

#[test]
fn sha256() {
    check::<sha2::Sha256>([
        "acda50fefcab2308f85ba97805f130f5bb7bd1a9facf5d0e71904ebf1bb8ff4c",
        "403e8d0f202cbc6c48650066bf6915b32699bd64e9b3561aeac6d3ee0f6f1165",
    ]);
}

#[test]
fn sha512() {
    check::<sha2::Sha512>([
        "e8f85137cf973d2250902410dbf1fd03c93cb0d8a5d1c229dadf14d50b4a163cb21514cfeea8888356ba284d2a9ecc53b11f6b61933c200f39bf8a55c7e29db3",
        "ad25d1e35877b842c861987e55ca445e21404e156b542789f58e59791583a04e9b83cc39ba6c81a4a63db869a1f848b6edc9eab8b020fd5853031d01aa9a6eec",
    ]);
}

#[test]
fn shake256() {
    check::<digest::XofFixedWrapper<shake::Shake128, digest::consts::U32>>([
        "4bd9ed19985c75f4f1fb0bbfa30949968fa43d4131ca8d239c6fe42d5ee78948",
        "00d60a73f8cb673376a886361709791bc367e4bd9d494f14a0753e4d340d7a93",
    ]);
}

#[test]
fn shake512() {
    check::<digest::XofFixedWrapper<shake::Shake256, digest::consts::U64>>([
        "3e68f65c95021852ff845d3cccf640883155abf42df6fb8db5f8b580df86f13edfd8b174e05d500171a3868b9e6458fbd34579328718a98eb8d3c26499f0c4ff",
        "b7a8c66d84a4f84fb218005b4857d159d40c4c99424a669821292ac88363791531a9c769d360fd91a4aca80eb029fde7172cd9fe7ac0c6a8dfb92791bc6ed3ab",
    ]);
}
