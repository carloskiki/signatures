use super::helpers::{SignatureVector, check, patterned_bytes};
use crate::ots::{LmOts, message_digest};
use crate::test_support::bytes_from_hex;
use digest::{
    Digest, Output,
    common::InnerIvInit,
    consts::{U16, U24},
};
use hbss::{TruncateWrapper, winternitz};

// Reference values generated independently with Python hashlib, including
// checksum digit extraction from the left-aligned two-byte checksum.
fn check_digest<D: Digest + Clone, const N: usize, const W: u8>(
    len: usize,
    expected_digest: &str,
    signature_hash: &'static str,
    public_key: &'static str,
) where
    LmOts<D, W>: winternitz::Scheme<Inner = D, IvSize = U16>,
    Output<D>: From<[u8; N]>,
{
    let identifier = patterned_bytes(1, 0);
    let mut scheme = LmOts::<D, W>::inner_iv_init(D::new(), (&identifier).into());
    scheme.address = 0x01234567;
    let message = message_digest::<D>(
        &identifier,
        scheme.address,
        &patterned_bytes::<N>(3, 37).into(),
        &[b"LM-OTS ", b"test message"],
    );
    assert_eq!(message.as_slice(), bytes_from_hex::<N>(expected_digest));
    let vector = SignatureVector {
        private_key: patterned_bytes::<N>(73, 19),
        message: bytes_from_hex::<N>(expected_digest),
        signature_hash,
        public_key,
    };
    check::<LmOts<D, W>, N>(&scheme, &vector, len);
}

#[test]
fn sha256_192() {
    check_digest::<TruncateWrapper<sha2::Sha256, U24>, 24, 1>(
        200,
        "24b8eee50a1b6e6113f4d4cd07bb9aa37ae0db81fdbd3538",
        "fe61ac371eac3c5db1bb8a473991e615e7149d935cd50ddb6dacb19d95a5bf52",
        "be056b02538043d986b0c637d0ec30788730fd87fe6773fe",
    );
    check_digest::<TruncateWrapper<sha2::Sha256, U24>, 24, 2>(
        101,
        "24b8eee50a1b6e6113f4d4cd07bb9aa37ae0db81fdbd3538",
        "42be525712105f3535acf5d0d4946f0f2f90d9f7b5b22b7e0df2f3f60c9a83a1",
        "d3daa90ac4da39f3cc71b4ac5077a4f1830194be8106e03b",
    );
    check_digest::<TruncateWrapper<sha2::Sha256, U24>, 24, 4>(
        51,
        "24b8eee50a1b6e6113f4d4cd07bb9aa37ae0db81fdbd3538",
        "b38fc1e1d60d7db258e3028796ab684af51d54c5ebad69467a9dd539cd76031a",
        "245272fe194a3165c4baa74f15b5b62cdcd8450f32ace830",
    );
    check_digest::<TruncateWrapper<sha2::Sha256, U24>, 24, 8>(
        26,
        "24b8eee50a1b6e6113f4d4cd07bb9aa37ae0db81fdbd3538",
        "02884574ee33cb639656e63e1e0352313f8976d589d89a6b256b0a28affd5105",
        "5cdc43dd343cf7f159f9acbfaee9152debd08a697759d29a",
    );
}

#[test]
fn sha512() {
    check_digest::<sha2::Sha512, 64, 1>(
        522,
        "6baaf9952fdb2974b84c5b31a050de969e4f679799438172aff4ac010a6a74b63573611fd6df6b43851df783ec0560d1f9dc1c89a6aea4ada0f53a027437489a",
        "1d642562a8919f9934bed8d22184152c69102c9e4f862ba28c5303d389110c0d",
        "187b10491dcf3418f75e990f68fec4721455dd96e7cbe3822f9f5e198789e5118c86294175f1e0249e992181810823d3149953a0ef6e014f234983e0c96ca8ed",
    );
    check_digest::<sha2::Sha512, 64, 2>(
        261,
        "6baaf9952fdb2974b84c5b31a050de969e4f679799438172aff4ac010a6a74b63573611fd6df6b43851df783ec0560d1f9dc1c89a6aea4ada0f53a027437489a",
        "99e55b685f7b38dacc52ee5f9ff9970eb6cbb6553405a5f47d52062fbd2bf3ff",
        "63fb3e4c6b20749000338e7c299b0764cf06c79531e59a3482cb0d5168c982236b6ae12666ab9087dcb49dbdca7ef5fbe11703b1e17b20baae5f73355058f549",
    );
    check_digest::<sha2::Sha512, 64, 4>(
        131,
        "6baaf9952fdb2974b84c5b31a050de969e4f679799438172aff4ac010a6a74b63573611fd6df6b43851df783ec0560d1f9dc1c89a6aea4ada0f53a027437489a",
        "05372b8c39d2cba559ac4f308d418a6c15952937053b31d8171c0bffd189d8f0",
        "564d3a24c419a313b54a513076a4eca19041fa0602518dd2598c792c72d1ed45a9ea19853132de0d5082a94f246685171637d225bd19b12dd794499a28f7d1ed",
    );
    check_digest::<sha2::Sha512, 64, 8>(
        66,
        "6baaf9952fdb2974b84c5b31a050de969e4f679799438172aff4ac010a6a74b63573611fd6df6b43851df783ec0560d1f9dc1c89a6aea4ada0f53a027437489a",
        "44e1d5301c1760cecb654b3add9beed0098973df0e19706edfe06ddb76460eb5",
        "3932c8498b057ba127c6689eec551db18a1d127a00c5488e58cab7898ca49d22601244faac4c821bacd27db29a603aefc5013854c0069ab0290114b145321ecf",
    );
}

#[test]
fn sha512_256() {
    check_digest::<sha2::Sha512_256, 32, 4>(
        67,
        "8cd036a4f22cc7300f2d0b2a0f30edcd52dd6f15130ef363d21298a6f22c862a",
        "e04842509dc135186136e62166dd5f872000836cf73f5221c0eb4b77fe39476f",
        "86d5d7607f6cedc4805b1bcd5bae224407b11f9fdd793aee5526c27537d86c5f",
    );
}
