//! HSS signature layout tests.

use lms_signature::{
    Signature as LmsSignature,
    hss::{Hypertree, Signature, SignatureLink},
    lms::{LmsSha256M24H5, LmsSha256M32H5, VerifyingKey},
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

#[test]
fn signature_wire_layout() {
    type Parent = LmsSha256M32H5<8>;
    type Child = LmsSha256M24H5<4>;
    type Tree = (Parent, Child);

    let parent_signature = [0x11; size_of::<LmsSignature<Parent>>()];
    let child_signature = [0x22; size_of::<LmsSignature<Child>>()];
    let signature = Signature::<Tree> {
        n: Tree::N.into(),
        signatures: SignatureLink {
            signature: LmsSignature::read_from_bytes(&parent_signature).unwrap(),
            public_key: VerifyingKey::<Child> {
                seed: [0x33; 16],
                root: [0x44; 24].into(),
            }
            .into(),
            remaining_signatures: LmsSignature::read_from_bytes(&child_signature).unwrap(),
        },
    };

    let expected = [
        1u32.to_be_bytes().as_slice(),
        &parent_signature,
        &10u32.to_be_bytes(), // LMS_SHA256_M24_H5
        &7u32.to_be_bytes(),  // LMOTS_SHA256_N24_W4
        &[0x33; 16],
        &[0x44; 24],
        &child_signature,
    ]
    .concat();
    assert_eq!(signature.as_bytes(), expected);
    let decoded = Signature::<Tree>::ref_from_bytes(&expected).unwrap();
    assert_eq!(decoded.n.get(), 1);
    assert_eq!(decoded.signatures.public_key.identifier, [0x33; 16]);
    assert_eq!(
        decoded.signatures.remaining_signatures.as_bytes(),
        child_signature
    );

    fn check_wire_traits<T: FromBytes + IntoBytes + Immutable + KnownLayout + Unaligned>() {}
    check_wire_traits::<Signature<(Parent,)>>();
    check_wire_traits::<Signature<(Parent, Child, Parent, Child, Parent, Child, Parent, Child)>>();
}
