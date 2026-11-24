//! HSS signature layout tests.

use lms_signature::{
    hss::{Hss, Hypertree, Signature, SignatureLink},
    lms::{LmsSha256M24H5, LmsSha256M32H5, LmsShakeM32H5, Signature as LmsSignature},
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

#[test]
fn signature_wire_layout() {
    type Top = LmsSha256M32H5<8>;
    type Middle = LmsSha256M24H5<4>;
    type Bottom = LmsShakeM32H5<2>;
    type Tree = Hss<(Top, Middle, Bottom)>;

    let top_signature = [0x11; size_of::<LmsSignature<Top>>()];
    let middle_signature = [0x22; size_of::<LmsSignature<Middle>>()];
    let bottom_signature = [0x55; size_of::<LmsSignature<Bottom>>()];
    let signed_public_keys = SignatureLink {
        previous: SignatureLink {
            previous: (),
            signature: LmsSignature::read_from_bytes(&top_signature).unwrap(),
            lms_typecode: 10.into(),
            lmots_typecode: 7.into(),
            identifier: [0x33; 16].into(),
            root: [0x44; 24].into(),
        },
        signature: LmsSignature::read_from_bytes(&middle_signature).unwrap(),
        lms_typecode: 15.into(),
        lmots_typecode: 10.into(),
        identifier: [0x66; 16].into(),
        root: [0x77; 32].into(),
    };
    let expected_signed_public_keys = [
        top_signature.as_slice(),
        &10u32.to_be_bytes(), // LMS_SHA256_M24_H5
        &7u32.to_be_bytes(),  // LMOTS_SHA256_N24_W4
        &[0x33; 16],
        &[0x44; 24],
        &middle_signature,
        &15u32.to_be_bytes(), // LMS_SHAKE_M32_H5
        &10u32.to_be_bytes(), // LMOTS_SHAKE_N32_W2
        &[0x66; 16],
        &[0x77; 32],
    ]
    .concat();
    let message_signature: LmsSignature<Bottom> =
        LmsSignature::read_from_bytes(&bottom_signature).unwrap();
    let mut signature = Signature::<Tree> {
        n: Tree::N.into(),
        signed_public_keys,
        signature: message_signature,
    };
    let expected = [
        2u32.to_be_bytes().as_slice(),
        &expected_signed_public_keys,
        &bottom_signature,
    ]
    .concat();
    assert_eq!(signature.as_bytes(), expected);
    let decoded = Signature::<Tree>::ref_from_bytes(&expected).unwrap();
    assert_eq!(decoded.n.get(), 2);
    assert_eq!(
        decoded.signed_public_keys.as_bytes(),
        expected_signed_public_keys
    );
    assert_eq!(decoded.signature.as_bytes(), bottom_signature);

    let next_signature = [0x88; size_of::<LmsSignature<Bottom>>()];
    signature.signature = LmsSignature::read_from_bytes(&next_signature).unwrap();
    let (prefix, new_tail) = signature
        .as_bytes()
        .split_at(expected.len() - bottom_signature.len());
    assert_eq!(prefix, &expected[..prefix.len()]);
    assert_eq!(new_tail, next_signature);

    fn check_wire_traits<T: FromBytes + IntoBytes + Immutable + KnownLayout + Unaligned>() {}
    check_wire_traits::<Signature<Hss<(Top,)>>>();
    check_wire_traits::<Signature<Hss<(Top, Middle, Top, Middle, Top, Middle, Top, Bottom)>>>();
}

#[cfg(feature = "spki")]
#[test]
fn public_key_spki_uses_top_tree() {
    use hbss::VerifyingKey;
    use hbss::spki::{
        EncodePublicKey, ObjectIdentifier, SubjectPublicKeyInfoRef,
        der::{Decode, asn1::BitStringRef},
    };

    type Top = LmsSha256M24H5<4>;
    type Bottom = LmsShakeM32H5<2>;
    type Single = Hss<(Top,)>;
    type Multi = Hss<(Top, Bottom)>;

    let seed = [0x11; 16];
    let root = [0x22; 24];
    let single = VerifyingKey::<Single> {
        seed: seed.into(),
        root: root.into(),
    };
    let multi = VerifyingKey::<Multi> {
        seed: seed.into(),
        root: root.into(),
    };
    let single_der = single.to_public_key_der().unwrap();
    let multi_der = multi.to_public_key_der().unwrap();
    let single_info = SubjectPublicKeyInfoRef::from_der(single_der.as_bytes()).unwrap();
    let multi_info = SubjectPublicKeyInfoRef::from_der(multi_der.as_bytes()).unwrap();
    assert_eq!(
        multi_info.algorithm.oid,
        ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.3.17")
    );
    assert_eq!(multi_info.algorithm.parameters, None);

    let single_bytes = single_info.subject_public_key.as_bytes().unwrap();
    let multi_bytes = multi_info.subject_public_key.as_bytes().unwrap();
    let top_key = [
        10u32.to_be_bytes().as_slice(),
        &7u32.to_be_bytes(),
        &seed,
        &root,
    ]
    .concat();
    assert_eq!(
        single_bytes,
        [1u32.to_be_bytes().as_slice(), &top_key].concat()
    );
    assert_eq!(
        multi_bytes,
        [2u32.to_be_bytes().as_slice(), &top_key].concat()
    );
    assert_eq!(
        VerifyingKey::<Single>::try_from(single_info.clone()).unwrap(),
        single
    );
    assert_eq!(
        VerifyingKey::<Multi>::try_from(multi_info.clone()).unwrap(),
        multi
    );
    assert!(VerifyingKey::<Multi>::try_from(single_info).is_err());

    for index in [7, 11] {
        let mut malformed = multi_bytes.to_vec();
        malformed[index] ^= 1;
        let mut info = multi_info.clone();
        info.subject_public_key = BitStringRef::from_bytes(&malformed).unwrap();
        assert!(VerifyingKey::<Multi>::try_from(info).is_err());
    }
}
