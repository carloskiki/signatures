//! End-to-end LMS signing, verification, encoding, and state tests.

use core::convert::Infallible;
use digest::{
    Digest,
    common::{InnerIvInit, Iv},
    consts::{U0, U1, U2, U3, U16, U24, U31},
    typenum::Unsigned,
};
use hbss::{
    TruncateWrapper,
    storage::{CacheCompatible, root_and_path},
    wots::{self, MerkleScheme, MessageDigest, Scheme},
};
use lms_signature::{
    TypeCode,
    hss::{
        Hss, Hypertree, Signature as HssSignature, SignatureLink, SigningKey as HssSigningKey,
        UpperSigningKey,
    },
    lms::{
        Lms, LmsParameters, LmsSha256M24H5, LmsSha256M32H5, LmsSha256M32H10, LmsSha256M32H15,
        LmsSha256M32H20, LmsSha256M32H25, LmsShakeM32H5, Signature, SigningKey, VerifyingKey,
    },
    ots::LmOts,
};
use signature::{
    Keypair, MultipartVerifier, RandomizedMultipartSignerMut, RandomizedSignerMut,
    SignatureEncoding, Verifier,
    rand_core::{TryCryptoRng, TryRng},
};
use std::{
    collections::hash_map::DefaultHasher,
    hash::{Hash, Hasher},
};
use zerocopy::{FromBytes, Immutable, IntoBytes};

const MESSAGE: &[u8] = b"test message";
const PARTS: &[&[u8]] = &[b"test ", b"", b"message"];

#[derive(Default)]
struct TestRng {
    requested: usize,
}

impl TryRng for TestRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut bytes = [0; 4];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut bytes = [0; 8];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, bytes: &mut [u8]) -> Result<(), Self::Error> {
        self.requested += bytes.len();
        bytes.fill(0xa5);
        Ok(())
    }
}

impl TryCryptoRng for TestRng {}

#[test]
fn hss_single_level_verification() {
    type Lms = LmsSha256M32H5<4>;
    type Tree = Hss<(Lms,)>;
    let signer = SigningKey::<Lms>::new([1; 32].into(), [2; 16]);
    let key = VerifyingKey::<Tree> {
        seed: signer.verifying_key.seed,
        root: signer.verifying_key.root,
    };
    let mut signer = HssSigningKey::<Tree> {
        upper_signing_keys: (),
        signed_public_keys: (),
        message_signing_key: signer,
    };
    let mut signature = signer.sign_with_rng(&mut TestRng::default(), MESSAGE);
    key.verify(MESSAGE, &signature)
        .expect("valid HSS signature");
    key.multipart_verify(PARTS, &signature)
        .expect("valid multipart HSS signature");
    signature.n = 1.into();
    assert!(key.verify(MESSAGE, &signature).is_err());
}

#[test]
fn hss_signing_rolls_over_and_handles_rng_failure() {
    type Top = LmsSha256M32H5<4>;
    type Middle = LmsSha256M24H5<4>;
    type Bottom = LmsSha256M32H5<4>;
    type Tree = Hss<(Top, Middle, Bottom)>;

    let mut top = SigningKey::<Top>::new([1; 32].into(), [2; 16]);
    let mut middle = SigningKey::<Middle>::new([3; 24].into(), [4; 16]);
    let bottom = SigningKey::<Bottom>::new([5; 32].into(), [6; 16]);
    let mut rng = TestRng::default();
    let first = sign_child::<Hss<(Top,)>, Middle>((), &mut top, &middle.verifying_key, &mut rng);
    let signed_public_keys = sign_child::<Hss<(Top, Middle)>, Bottom>(
        first,
        &mut middle,
        &bottom.verifying_key,
        &mut rng,
    );
    let verifying_key = VerifyingKey::<Tree> {
        seed: top.verifying_key.seed,
        root: top.verifying_key.root,
    };
    let mut key = HssSigningKey::<Tree> {
        upper_signing_keys: (
            UpperSigningKey {
                private_seed: top.private_seed,
                identifier: top.verifying_key.seed,
                next_leaf: 1,
            },
            UpperSigningKey {
                private_seed: middle.private_seed,
                identifier: middle.verifying_key.seed,
                next_leaf: 1,
            },
        ),
        signed_public_keys,
        message_signing_key: bottom,
    };

    let prefix = key.signed_public_keys.as_bytes().to_vec();
    for index in 0..32 {
        let signature = key.sign_with_rng(&mut rng, MESSAGE);
        assert_eq!(signature.signature.index.get(), index);
        assert_eq!(signature.signed_public_keys.as_bytes(), prefix);
    }
    let mut rng = RolloverRng {
        remaining: 3,
        value: 0x50,
    };
    assert!(key.try_sign_with_rng(&mut rng, MESSAGE).is_err());
    assert_eq!(key.upper_signing_keys.1.next_leaf, 1);
    assert_eq!(key.signed_public_keys.as_bytes(), prefix);

    rng.remaining = usize::MAX;
    let renewed = key.try_multipart_sign_with_rng(&mut rng, PARTS).unwrap();
    verifying_key.verify(MESSAGE, &renewed).unwrap();
    assert_eq!(renewed.signature.index.get(), 0);
    assert_eq!(renewed.signed_public_keys.signature.index.get(), 1);
    assert_eq!(renewed.signed_public_keys.previous.signature.index.get(), 0);
    assert_eq!(key.upper_signing_keys.1.next_leaf, 2);

    // Skip the remaining uses of the parent to exercise ancestor replacement.
    key.upper_signing_keys.1.next_leaf = 32;
    for _ in 1..32 {
        key.try_sign_with_rng(&mut rng, MESSAGE).unwrap();
    }
    let renewed = key.try_sign_with_rng(&mut rng, MESSAGE).unwrap();
    verifying_key.multipart_verify(PARTS, &renewed).unwrap();
    assert_eq!(renewed.signature.index.get(), 0);
    assert_eq!(renewed.signed_public_keys.signature.index.get(), 0);
    assert_eq!(renewed.signed_public_keys.previous.signature.index.get(), 1);
    assert_eq!(key.upper_signing_keys.0.next_leaf, 2);
    assert_eq!(key.upper_signing_keys.1.next_leaf, 1);

    for _ in 1..32 {
        key.try_sign_with_rng(&mut rng, MESSAGE).unwrap();
    }
    key.upper_signing_keys.0.next_leaf = 32;
    key.upper_signing_keys.1.next_leaf = 32;
    let remaining = rng.remaining;
    assert!(key.try_sign_with_rng(&mut rng, MESSAGE).is_err());
    assert_eq!(rng.remaining, remaining);
}

struct RolloverRng {
    remaining: usize,
    value: u8,
}

impl TryRng for RolloverRng {
    type Error = core::fmt::Error;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut bytes = [0; 4];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut bytes = [0; 8];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, bytes: &mut [u8]) -> Result<(), Self::Error> {
        self.remaining = self.remaining.checked_sub(1).ok_or(core::fmt::Error)?;
        bytes.fill(self.value);
        self.value = self.value.wrapping_add(1);
        Ok(())
    }
}

impl TryCryptoRng for RolloverRng {}

#[test]
fn hss_mixed_scheme_verification() {
    type Top = LmsSha256M32H5<8>;
    type Middle = LmsSha256M24H5<4>;
    type Bottom = LmsShakeM32H5<2>;
    type Tree = Hss<(Top, Middle, Bottom)>;

    let mut top = SigningKey::<Top>::new([1; 32].into(), [2; 16]);
    let mut middle = SigningKey::<Middle>::new([3; 24].into(), [4; 16]);
    let mut bottom = SigningKey::<Bottom>::new([5; 32].into(), [6; 16]);
    let mut rng = TestRng::default();
    let first_link =
        sign_child::<Hss<(Top,)>, Middle>((), &mut top, &middle.verifying_key, &mut rng);
    let signed_public_keys = sign_child::<Hss<(Top, Middle)>, Bottom>(
        first_link,
        &mut middle,
        &bottom.verifying_key,
        &mut rng,
    );
    let key = VerifyingKey::<Tree> {
        seed: top.verifying_key.seed,
        root: top.verifying_key.root,
    };
    let mut signature = HssSignature::<Tree> {
        n: 2.into(),
        signed_public_keys,
        signature: bottom.sign_with_rng(&mut rng, MESSAGE),
    };

    key.verify(MESSAGE, &signature)
        .expect("valid HSS signature");
    key.multipart_verify(PARTS, &signature)
        .expect("valid multipart HSS signature");
    assert!(key.verify(b"wrong message", &signature).is_err());

    signature.signature.ots_signature.randomizer[0] ^= 1;
    assert!(key.verify(MESSAGE, &signature).is_err());
    signature.signature.ots_signature.randomizer[0] ^= 1;

    signature.signed_public_keys.root[0] ^= 1;
    assert!(key.verify(MESSAGE, &signature).is_err());
    signature.signed_public_keys.root[0] ^= 1;

    signature.signed_public_keys.previous.identifier[0] ^= 1;
    assert!(key.verify(MESSAGE, &signature).is_err());
}

fn sign_child<Parent, Child>(
    previous: Parent::SignedPublicKeys,
    parent: &mut SigningKey<Parent::Leaf>,
    child: &VerifyingKey<Child>,
    rng: &mut TestRng,
) -> SignatureLink<Parent, Child>
where
    Parent: Hypertree<Leaf: MerkleScheme<Height: CacheCompatible>>,
    Child: MerkleScheme + LmsParameters,
{
    let public_key = [
        Child::TYPECODE.to_be_bytes().as_slice(),
        &Child::Ots::TYPECODE.to_be_bytes(),
        child.seed.as_slice(),
        child.root.as_slice(),
    ]
    .concat();
    SignatureLink {
        previous,
        signature: parent.sign_with_rng(rng, &public_key),
        lms_typecode: Child::TYPECODE.into(),
        lmots_typecode: Child::Ots::TYPECODE.into(),
        identifier: child.seed.clone(),
        root: child.root.clone(),
    }
}

#[test]
fn standalone_lmots_signing() {
    use lms_signature::ots::{LmOtsSha256N32W4, SigningKey, VerifyingKey};

    let identifier = [0x24; 16];
    let key = SigningKey::<LmOtsSha256N32W4>::new([0x42; 32].into(), identifier);
    let verifying_key: VerifyingKey<LmOtsSha256N32W4> = key.verifying_key;
    let Err((_, key)) = key.sign(&mut FailingRng, MESSAGE) else {
        panic!("expected RNG failure");
    };
    let mut rng = TestRng::default();
    let signature = key
        .sign(&mut rng, MESSAGE)
        .unwrap_or_else(|(error, _)| match error {});
    assert_eq!(rng.requested, 32);
    assert_eq!(signature.typecode.get(), 3);
    assert_eq!(&signature.as_ref()[..4], &3u32.to_be_bytes());
    assert_eq!(&signature.as_ref()[4..36], &signature.randomizer[..]);
    assert_eq!(signature.randomizer.as_slice(), &[0xa5; 32]);

    verifying_key
        .verify(MESSAGE, &signature)
        .expect("valid LM-OTS signature");
    verifying_key
        .multipart_verify(PARTS, &signature)
        .expect("valid multipart LM-OTS signature");
    assert!(
        verifying_key
            .verify(b"changed message", &signature)
            .is_err()
    );

    let mut wrong_typecode = signature;
    wrong_typecode.typecode = 4.into();
    assert!(verifying_key.verify(MESSAGE, &wrong_typecode).is_err());
}

fn hash(value: &impl Hash) -> u64 {
    let mut state = DefaultHasher::new();
    value.hash(&mut state);
    state.finish()
}

fn check<const W: u8>()
where
    LmOts<sha2::Sha256, W>: Scheme<Inner = sha2::Sha256>,
    Signature<LmsSha256M32H5<W>>: Copy
        + Eq
        + Ord
        + Hash
        + FromBytes
        + IntoBytes
        + Immutable
        + SignatureEncoding<Repr = Signature<LmsSha256M32H5<W>>>,
    for<'a> Signature<LmsSha256M32H5<W>>: TryFrom<&'a [u8], Error: core::fmt::Debug>,
{
    type S<const W: u8> = LmsSha256M32H5<W>;
    let mut key = SigningKey::<S<W>>::new([0x42; 32].into(), [0x24; 16]);
    let verifying_key = key.verifying_key();
    assert_eq!(&verifying_key, key.as_ref());
    assert_eq!(hash(&verifying_key), hash(&key.verifying_key));
    let mut other = key.clone();
    assert_eq!(key, other);
    assert_eq!(key.cmp(&other), core::cmp::Ordering::Equal);
    assert_eq!(key.partial_cmp(&other), Some(core::cmp::Ordering::Equal));
    assert_eq!(hash(&key), hash(&other));
    // Debug output must not expose the secret seed or traversal cache.
    let debug = format!("{key:?}");
    assert!(!debug.contains("private_seed"));
    assert!(!debug.contains("storage"));

    let mut rng = TestRng::default();
    let contiguous = key.try_sign_with_rng(&mut rng, MESSAGE).expect("sign");
    let multipart = other
        .try_multipart_sign_with_rng(&mut TestRng::default(), PARTS)
        .expect("multipart sign");
    assert_eq!(contiguous, multipart);
    assert_eq!(key, other);
    // The duplicate is only used above to compare APIs at identical states.
    drop(other);
    assert!(
        contiguous
            .ots_signature
            .randomizer
            .iter()
            .all(|byte| *byte == 0xa5)
    );
    assert_eq!(rng.requested, 32);
    assert_eq!(contiguous.index.get(), 0);
    check_signature::<S<W>>(&verifying_key, &contiguous);
    assert_eq!(hash(&contiguous), hash(&multipart));
    assert_eq!(contiguous.cmp(&multipart), core::cmp::Ordering::Equal);

    let bytes = contiguous.to_bytes();
    let encoded = bytes.as_ref();
    assert_eq!(&encoded[..4], &[0; 4]);
    assert_eq!(
        &encoded[4..8],
        &LmOts::<sha2::Sha256, W>::TYPECODE.to_be_bytes()
    );
    let lms_offset = 8 + 32 * (1 + <S<W> as Scheme>::SignatureLength::USIZE);
    assert_eq!(&encoded[lms_offset..lms_offset + 4], &5u32.to_be_bytes());
    assert_eq!(
        encoded.len(),
        12 + 32 * (1 + <S<W> as Scheme>::SignatureLength::USIZE + 5)
    );
    assert_eq!(contiguous.encoded_len(), encoded.len());
    assert_eq!(
        Signature::<S<W>>::try_from(encoded).expect("decode"),
        contiguous
    );
    assert!(Signature::<S<W>>::try_from(&encoded[1..]).is_err());
    let mut oversized = encoded.to_vec();
    oversized.push(0);
    assert!(Signature::<S<W>>::try_from(oversized.as_slice()).is_err());

    // Decoding checks the size. Verification checks the typecodes and index.
    for (offset, value) in [(0, 32u32), (4, 0), (4, 5), (lms_offset, 0), (lms_offset, 6)] {
        let mut malformed = encoded.to_vec();
        malformed[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
        let decoded = Signature::<S<W>>::try_from(malformed.as_slice()).expect("same size");
        assert!(verifying_key.verify(MESSAGE, &decoded).is_err());
    }
    for offset in [8, 40, lms_offset + 4, encoded.len() - 1] {
        let mut malformed = encoded.to_vec();
        malformed[offset] ^= 1;
        let changed = Signature::<S<W>>::try_from(malformed.as_slice()).expect("well formed");
        assert!(verifying_key.verify(MESSAGE, &changed).is_err());
    }
    let mut wrong_key = verifying_key;
    wrong_key.seed[0] ^= 1;
    assert!(wrong_key.verify(MESSAGE, &contiguous).is_err());
    let mut wrong_key = verifying_key;
    wrong_key.root[0] ^= 1;
    assert!(wrong_key.verify(MESSAGE, &contiguous).is_err());

    // RNG failures leave the key and traversal cache untouched.
    let unchanged = key.clone();
    assert!(key.try_sign_with_rng(&mut FailingRng, MESSAGE).is_err());
    assert_eq!(key, unchanged);

    // Traverse the whole tree, crossing cache boundaries and consuming the last
    // leaf. All randomized entry points share the same state.
    for index in 1..32 {
        let signature = match index % 4 {
            0 => key.try_sign_with_rng(&mut rng, MESSAGE).expect("sign"),
            1 => key.sign_with_rng(&mut rng, MESSAGE),
            2 => key
                .try_multipart_sign_with_rng(&mut rng, PARTS)
                .expect("multipart sign"),
            _ => key.multipart_sign_with_rng(&mut rng, PARTS),
        };
        assert_eq!(signature.index.get(), index);
        check_signature::<S<W>>(&verifying_key, &signature);
    }
    let exhausted = key.clone();
    let before = rng.requested;
    assert!(key.try_sign_with_rng(&mut rng, MESSAGE).is_err());
    assert!(key.try_multipart_sign_with_rng(&mut rng, PARTS).is_err());
    assert_eq!(key, exhausted);
    assert_eq!(rng.requested, before);
}

fn check_signature<S: MerkleScheme + LmsParameters + MessageDigest>(
    key: &VerifyingKey<S>,
    signature: &Signature<S>,
) {
    key.verify(MESSAGE, signature).expect("valid signature");
    key.multipart_verify(PARTS, signature)
        .expect("valid multipart signature");
    key.multipart_verify(&[b"", b"te", b"st message", b""], signature)
        .expect("equivalent parts");
    assert!(key.verify(b"changed message", signature).is_err());
    assert!(
        key.multipart_verify(&[b"test ", b"messagE"], signature)
            .is_err()
    );
}

#[test]
fn sha256_w1() {
    check::<1>();
}
#[test]
fn sha256_w2() {
    check::<2>();
}
#[test]
fn sha256_w4() {
    check::<4>();
}
#[test]
fn sha256_w8() {
    check::<8>();
}

fn check_tree<S: MerkleScheme<IvSize = U16> + MessageDigest>() {
    let seed = Iv::<S>::from([0x24; 16]);
    let mut scheme = S::inner_iv_init(S::Inner::new(), &seed);
    let mut secret = wots::Element::<S>::default();
    secret.fill(0x42);
    let mut randomizer = wots::Element::<S>::default();
    randomizer.fill(0xa5);
    for leaf in 0..(1u32 << S::Height::USIZE) {
        let (root, path) = root_and_path(&mut scheme, &secret, leaf);
        scheme.leaf(leaf);
        let message = scheme.message_digest(PARTS, &randomizer, &root);
        let signature = scheme.sign(&secret, &message);
        let mut verifier = S::inner_iv_init(S::Inner::new(), &seed);
        verifier.index(u64::from(leaf));
        assert_eq!(verifier.message_digest(PARTS, &randomizer, &root), message);
        let reconstructed = wots::root::<S>(
            &seed,
            u64::from(leaf),
            &message,
            core::iter::once((&signature, path.as_slice())),
        );
        assert_eq!(reconstructed, root);
    }
}

#[test]
fn nonstandard_heights() {
    check_tree::<Lms<sha2::Sha256, U0, 4>>();
    check_tree::<Lms<sha2::Sha256, U1, 4>>();
    check_tree::<Lms<sha2::Sha256, U2, 4>>();
    check_tree::<Lms<sha2::Sha256, U3, 4>>();
    let _ = Lms::<sha2::Sha256, U31, 4>::from(&[0x24; 16]);
}

#[test]
fn generic_digests() {
    check_tree::<Lms<TruncateWrapper<sha2::Sha256, U24>, U2, 4>>();
    check_tree::<Lms<sha2::Sha512_256, U2, 4>>();
    check_tree::<Lms<sha2::Sha512, U2, 4>>();
}

#[test]
fn parameter_sets_and_traits() {
    fn traits<S: MerkleScheme<Height: CacheCompatible> + LmsParameters>()
    where
        Signature<S>: Copy + Eq + Ord + Hash + core::fmt::Debug + SignatureEncoding,
    {
        fn public<T: Clone + Eq + Ord + Hash + core::fmt::Debug>() {}
        fn secret<T: Clone + Eq + Ord + Hash + core::fmt::Debug + zeroize::ZeroizeOnDrop>() {}
        public::<VerifyingKey<S>>();
        secret::<SigningKey<S>>();
    }
    traits::<LmsSha256M32H5>();
    traits::<LmsSha256M32H10>();
    traits::<LmsSha256M32H15>();
    traits::<LmsSha256M32H20>();
    traits::<LmsSha256M32H25>();
    assert_eq!(LmsSha256M32H5::<4>::TYPECODE, 5);
    assert_eq!(LmsSha256M32H10::<4>::TYPECODE, 6);
    assert_eq!(LmsSha256M32H15::<4>::TYPECODE, 7);
    assert_eq!(LmsSha256M32H20::<4>::TYPECODE, 8);
    assert_eq!(LmsSha256M32H25::<4>::TYPECODE, 9);
}

struct FailingRng;

impl TryRng for FailingRng {
    type Error = core::fmt::Error;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Err(core::fmt::Error)
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Err(core::fmt::Error)
    }
    fn try_fill_bytes(&mut self, bytes: &mut [u8]) -> Result<(), Self::Error> {
        bytes[..8].fill(0x5a);
        Err(core::fmt::Error)
    }
}
impl TryCryptoRng for FailingRng {}
