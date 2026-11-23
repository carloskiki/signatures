//! HSS signature layout tests.

use lms_signature::{
    Signature as LmsSignature,
    hss::{Hss, Hypertree, Signature, SignatureLink},
    lms::{LmsSha256M24H5, LmsSha256M32H5, LmsShakeM32H5},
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
