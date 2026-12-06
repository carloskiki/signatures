use super::{LmsSha256M32H5, LmsSha256M32H10, Signature, SigningKey};
use crate::{
    hss::tests::{CASE2_PUBLIC_KEY, CASE2_SIGNATURE},
    test_support::{TestRng, bytes_from_hex},
};
use signature::{RandomizedSignerMut, Verifier};
use zerocopy::{FromBytes, IntoBytes};

#[test]
fn rfc8554_case2_top_level_signature() {
    type Scheme = LmsSha256M32H10<4>;
    const SIGNATURE_LEN: usize = size_of::<Signature<Scheme>>();
    let (expected, remaining) = CASE2_SIGNATURE[4..].split_at(SIGNATURE_LEN);
    let expected = Signature::<Scheme>::ref_from_bytes(expected).unwrap();
    let child_public_key = &remaining[..56];
    let private_seed =
        bytes_from_hex("558b8966c48ae9cb898b423c83443aae014a72f1b1ab5cc85cf1d892903b5439");
    let identifier: [u8; 16] = CASE2_PUBLIC_KEY[12..28].try_into().unwrap();
    let mut key = SigningKey::<Scheme>::new(private_seed.into(), identifier, expected.index.get());
    assert_eq!(key.verifying_key.root.as_slice(), &CASE2_PUBLIC_KEY[28..]);

    let mut rng = TestRng::new(&expected.ots_signature.randomizer);
    let actual = key.try_sign_with_rng(&mut rng, child_public_key).unwrap();
    assert_eq!(actual.as_bytes(), expected.as_bytes());
    key.verifying_key.verify(child_public_key, &actual).unwrap();
}

#[test]
fn exhaustion() {
    type Scheme = LmsSha256M32H5<4>;
    let mut key = SigningKey::<Scheme>::new([1; 32].into(), [2; 16], 0);
    let mut rng = TestRng::new(&[0xa5]);
    let message = b"LMS exhaustion test";

    for index in 0..32 {
        let signature = key.try_sign_with_rng(&mut rng, message).unwrap();
        assert_eq!(signature.index.get(), index);
        key.verifying_key.verify(message, &signature).unwrap();
    }

    let requested = rng.requested;
    assert!(key.try_sign_with_rng(&mut rng, message).is_err());
    let mut exhausted = SigningKey::<Scheme>::new([1; 32].into(), [2; 16], u32::MAX);
    assert!(exhausted.try_sign_with_rng(&mut rng, message).is_err());
    assert_eq!(rng.requested, requested);
}
