use digest::consts::{U1, U10};
type Sha2_192 = super::Sha2_192<U10, U1>;
type Sha2_256 = super::Sha2_256<U10, U1>;
type Shake256_192 = super::Shake256_192<U10, U1>;
type Shake256_256 = super::Shake256_256<U10, U1>;
use crate::{
    tests::{SignatureVector, bytes_from_hex, check, patterned_bytes},
    wots::{Element, Scheme},
};
use digest::typenum::Unsigned;
use std::vec::Vec;

struct TestVector<const N: usize> {
    layer: u32,
    tree: u64,
    address: u32,
    seed: [u8; N],
    first_secret: &'static str,
    last_secret: &'static str,
    chain_output: &'static str,
    expected: SignatureVector<N>,
}

// Generated with XMSS/xmss-reference commit 171ccbd26f098542a67eb5d2b128281c80bd71a6
// using the SP 800-208 XMSS-SHA2 and XMSS-SHAKE256 parameter sets. The values
// come from the reference prf_keygen, thash_f, wots_sign, and gen_leaf_wots
// routines. Signatures are stored as SHA-256 digests of the complete output.
const SHA2_192: [TestVector<24>; 2] = [
    TestVector {
        layer: 0,
        tree: 0,
        address: 0,
        seed: patterned_bytes(0, 0),
        first_secret: "f133d3f2dd4381854da9943d8efd7ddcf3850d85df19e191",
        last_secret: "40ee535342d75a877057883b8522309981f74144fb1b8591",
        chain_output: "1e4e7e4d47aa1c421f6280b640652d74f08a808023676d47",
        expected: SignatureVector {
            private_key: patterned_bytes(0, 0),
            message: patterned_bytes(0, 0),
            signature_hash: "287c41726578a0ff3673f970d3226296605245b16478fbe4684b6af7f57bfb56",
            public_key: "f4e6b32654e800825dc69e0cde05b9d5c7247e47e64dac73",
        },
    },
    TestVector {
        layer: 1,
        tree: 0x0123_4567_89ab_cdef,
        address: 42,
        seed: patterned_bytes(1, 0),
        first_secret: "66a5878d7309579fe3001b2e1f1697ab52f82ec5a80365e3",
        last_secret: "88cb80d0c20719ad35211424e874b3217601af01ab0bdcb8",
        chain_output: "195e8aa93b72f79f2aefd123b39bafd3bf8093e411dbad5b",
        expected: SignatureVector {
            private_key: patterned_bytes(73, 19),
            message: patterned_bytes(3, 37),
            signature_hash: "8525aba0219a39c6f2be106c2423fcdc484194607508470414e53c366065fed6",
            public_key: "2e6c236ee0ad76a534a6078775a7d5d85eb8b095fae8a89c",
        },
    },
];

const SHA2_256: [TestVector<32>; 2] = [
    TestVector {
        layer: 0,
        tree: 0,
        address: 0,
        seed: patterned_bytes(0, 0),
        first_secret: "0cb52ea67abd5da0328099db02de310e4ab01ac39d0bbeb71e97eb7e83c467b5",
        last_secret: "ab08e768529903e533c9bf8b3ea8c69d36aedcee5ac78801f92d23ef758cfe03",
        chain_output: "eb10881c4e0f65e171da86ba02463510b67eaa3f8538017a4bc74e119e43f95f",
        expected: SignatureVector {
            private_key: patterned_bytes(0, 0),
            message: patterned_bytes(0, 0),
            signature_hash: "b674f5ff6dba26e720c9f8d95c9e9ddb99a004d31a20067a8f1c58e970f74105",
            public_key: "21c9a6138a00c2d6cd43a0a47ac06b6b4eea2e4dadce6121cecedfb54e8e5f8e",
        },
    },
    TestVector {
        layer: 1,
        tree: 0x0123_4567_89ab_cdef,
        address: 42,
        seed: patterned_bytes(1, 0),
        first_secret: "ae2407bea6cc854e38b02544bd12e1b0323bdec09c88ec78ec729dafa4acd0fc",
        last_secret: "e65d026e9942f8d206ac744d43f602651ed3d3e002617f7f2c72ffb142ae71e5",
        chain_output: "291fd6cb2bbd2bcad67ddf572412131a76d673aaef82055465d2547ee7616b10",
        expected: SignatureVector {
            private_key: patterned_bytes(73, 19),
            message: patterned_bytes(3, 37),
            signature_hash: "aa88100d249f656d6d25c79a221cc85a1ffddd22a4d140a28c6b00a845facc1d",
            public_key: "b30d041d53dea3e3d2c634458b584a1442658f7d30eb3ea7252e8cd67511cfe3",
        },
    },
];

const SHAKE256_192: [TestVector<24>; 2] = [
    TestVector {
        layer: 0,
        tree: 0,
        address: 0,
        seed: patterned_bytes(0, 0),
        first_secret: "72b475038adca90bdc93ee6c01b6eb9d4001f1492c95a20e",
        last_secret: "558563be53d3fd5e4c8ef595977f86ac483f354a2281c249",
        chain_output: "47321dcb68e1cb32b62c28ec70b871dfef61c3471dc2aa7e",
        expected: SignatureVector {
            private_key: patterned_bytes(0, 0),
            message: patterned_bytes(0, 0),
            signature_hash: "d86e09b949c158272c159baf1ffaf92076a3e83413d9ce3221aaa79101d3ba22",
            public_key: "33753ac4010c5ba3eab80e22a98981410e93d3b38d4c4333",
        },
    },
    TestVector {
        layer: 1,
        tree: 0x0123_4567_89ab_cdef,
        address: 42,
        seed: patterned_bytes(1, 0),
        first_secret: "9fd8aa00ac4b969ffc9b4c84d1940844b8470bda8b669678",
        last_secret: "1ca3b339acf597b69a3cfa82e8936d59131665c58bd6b84a",
        chain_output: "9f808b9cafd05f4da926c93030c461333ca987238867f427",
        expected: SignatureVector {
            private_key: patterned_bytes(73, 19),
            message: patterned_bytes(3, 37),
            signature_hash: "2857c0eb2dd7a3681ec0779e5f95bd2f96d62050c01af019f3d9a60bff6a0031",
            public_key: "ea300079ba927dff12fdf3925e5ec4e211b74d6cb6c0dc2d",
        },
    },
];

const SHAKE256_256: [TestVector<32>; 2] = [
    TestVector {
        layer: 0,
        tree: 0,
        address: 0,
        seed: patterned_bytes(0, 0),
        first_secret: "8131c5c060beeeaecf9c3a4727082a884e67aeac41fc7ad205080707a5616dff",
        last_secret: "6e793a9c25f89855ec952d8198dc9441fc7b6d9585cdcf518c54558071cf1021",
        chain_output: "b12ba3e979a2d3ff0bde3bf9021786551c636b72156871c017c55527122285c6",
        expected: SignatureVector {
            private_key: patterned_bytes(0, 0),
            message: patterned_bytes(0, 0),
            signature_hash: "3a2c8ae64b6fa72ff6d52d12c8003773d6ce897caa4474118d51788514ef19cd",
            public_key: "588245c515a6498a1e0cdf0ba0e94214f309629555839e806400baac97867132",
        },
    },
    TestVector {
        layer: 1,
        tree: 0x0123_4567_89ab_cdef,
        address: 42,
        seed: patterned_bytes(1, 0),
        first_secret: "b25da7249a8cfa29a6835190302884c724935b13fc5a20087f200062cbb99b59",
        last_secret: "f839bab9e25381bf8390a938bd523f90547bc80d887e690e47a3ed118fd51869",
        chain_output: "006aada478431b8888f7868a7d474cc15f24ed88c65ccb7cb40cedbdaa652ec5",
        expected: SignatureVector {
            private_key: patterned_bytes(73, 19),
            message: patterned_bytes(3, 37),
            signature_hash: "510a4c9e1b9711390066e7b36d9e7d03c8e35084b6ae1cd23b1e8397ddfa7320",
            public_key: "72dd904e4c7d0295e18c8e48aa26d77ffd4eafdb59739f0b3a2bd584bc85c8ea",
        },
    },
];

#[test]
fn sha2_192() {
    for vector in &SHA2_192 {
        let seed = Element::<Sha2_192>::from(vector.seed);
        let mut scheme = Sha2_192::from(&seed);
        scheme.0.layer = vector.layer;
        scheme.0.tree = vector.tree;
        scheme.0.address = vector.address;
        test_vector(scheme, vector);
    }
}

#[test]
fn sha2_256() {
    for vector in &SHA2_256 {
        let seed = Element::<Sha2_256>::from(vector.seed);
        let mut scheme = Sha2_256::from(&seed);
        scheme.0.layer = vector.layer;
        scheme.0.tree = vector.tree;
        scheme.0.address = vector.address;
        test_vector(scheme, vector);
    }
}

#[test]
fn shake256_192() {
    for vector in &SHAKE256_192 {
        let seed = Element::<Shake256_192>::from(vector.seed);
        let mut scheme = Shake256_192::from(&seed);
        scheme.0.layer = vector.layer;
        scheme.0.tree = vector.tree;
        scheme.0.address = vector.address;
        test_vector(scheme, vector);
    }
}

#[test]
fn shake256_256() {
    for vector in &SHAKE256_256 {
        let seed = Element::<Shake256_256>::from(vector.seed);
        let mut scheme = Shake256_256::from(&seed);
        scheme.0.layer = vector.layer;
        scheme.0.tree = vector.tree;
        scheme.0.address = vector.address;
        test_vector(scheme, vector);
    }
}

fn test_vector<S, const N: usize>(scheme: S, vector: &TestVector<N>)
where
    S: Scheme,
    Element<S>: From<[u8; N]>,
{
    let len = S::SignatureLength::USIZE;
    check(&scheme, &vector.expected, len);

    let private_key = Element::<S>::from(vector.expected.private_key);
    let starts: Vec<_> = scheme.generate(&private_key).collect();
    assert_eq!(
        starts[0].as_slice(),
        bytes_from_hex::<N>(vector.first_secret)
    );
    assert_eq!(
        starts[len - 1].as_slice(),
        bytes_from_hex::<N>(vector.last_secret)
    );
    assert_eq!(
        scheme
            .chain((len - 1).try_into().unwrap(), 14, &private_key)
            .as_slice(),
        bytes_from_hex::<N>(vector.chain_output)
    );
}
