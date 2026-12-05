//! End-to-end tests for the RFC and NIST XMSS constructions.

#[cfg(feature = "rand_core")]
use core::convert::Infallible;
use hbss::{
    merkle::{self, CacheCompatible, root_from_signature},
    winternitz::Element,
};
use sha2::digest::{Digest, common::Iv, typenum::Unsigned};
use signature::{Error, MultipartVerifier, SignatureEncoding, SignerMut, Verifier};
#[cfg(feature = "rand_core")]
use signature::{
    RandomizedMultipartSignerMut, RandomizedSignerMut,
    rand_core::{TryCryptoRng, TryRng},
};
use xmss::{IndexSize, Signature, SigningKey, VerifyingKey};

const MESSAGE: &[u8] = b"test message";
const PARTS: &[&[u8]] = &[b"test ", b"", b"message"];
const INVALID_MESSAGE: &[u8] = b"test messagE";
const INVALID_PARTS: &[&[u8]] = &[b"test ", b"messagE"];

// A fixed byte source lets the tests check that randomized signers use the RNG
// output directly. It is only a test double, not a cryptographic RNG.
#[cfg(feature = "rand_core")]
#[derive(Default)]
struct TestRng {
    bytes_requested: usize,
}

#[cfg(feature = "rand_core")]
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
        self.bytes_requested += bytes.len();
        bytes.fill(0xa5);
        Ok(())
    }
}

#[cfg(feature = "rand_core")]
impl TryCryptoRng for TestRng {}

fn signing_key<S>() -> SigningKey<S>
where
    S: merkle::Scheme<Height: CacheCompatible>,
{
    let mut secret = Element::<S>::default();
    secret.fill(0x42);
    let mut prf_seed = Element::<S>::default();
    prf_seed.fill(0x19);
    let mut seed = Iv::<S>::default();
    seed.fill(0x24);
    SigningKey::new(secret, prf_seed, seed, 0)
}

fn check_message<S>(key: &VerifyingKey<S>, signature: &Signature<S>)
where
    S: merkle::Scheme<Height: CacheCompatible> + IndexSize,
{
    key.verify(MESSAGE, signature).expect("valid message");
    assert!(key.verify(INVALID_MESSAGE, signature).is_err());
    key.multipart_verify(PARTS, signature)
        .expect("valid multipart message");
    assert!(key.multipart_verify(INVALID_PARTS, signature).is_err());
    // Partitioning, including empty parts, must not change the message.
    key.multipart_verify(&[b"", b"te", b"st message", b""], signature)
        .expect("equivalent partition");

    // Compute the message digest at the signing address, then reconstruct from
    // the seed and index to check that reconstruction selects the address for every layer.
    let index = signature.index();
    let n = key.root.len();
    let mut digest = S::Inner::new()
        .chain_update(vec![0; if n == 24 { 3 } else { n - 1 }])
        .chain_update([2])
        .chain_update(&signature.randomizer)
        .chain_update(&key.root)
        .chain_update(vec![0; n - size_of::<u64>()])
        .chain_update(index.to_be_bytes());
    for part in PARTS {
        digest.update(part);
    }
    let digest = digest.finalize();
    assert_eq!(
        root_from_signature::<S>(&key.seed, index, &digest, core::iter::empty()),
        digest
    );
    let signatures = signature.signature.iter().zip(
        signature
            .authentication_path
            .iter()
            .map(|path| path.as_slice()),
    );
    assert_eq!(
        root_from_signature::<S>(&key.seed, index, &digest, signatures),
        key.root
    );
}

fn check_signature_encoding<S>(signature: &Signature<S>)
where
    S: merkle::Scheme + IndexSize,
    Signature<S>: SignatureEncoding<Repr = Signature<S>> + AsRef<[u8]> + Eq,
    for<'a> Signature<S>: TryFrom<&'a [u8], Error = Error>,
{
    let encoded = signature.to_bytes();
    assert_eq!(signature.encoded_len(), encoded.as_ref().len());
    let decoded = Signature::<S>::try_from(encoded.as_ref()).expect("decode signature");
    assert_eq!(signature, &decoded);
    assert_eq!(signature.index(), decoded.index());
    assert!(Signature::<S>::try_from(&encoded.as_ref()[1..]).is_err());
    let mut oversized = encoded.as_ref().to_vec();
    oversized.push(0);
    assert!(Signature::<S>::try_from(oversized.as_slice()).is_err());
}

fn signers_and_verifiers<S>()
where
    S: merkle::Scheme<Height: CacheCompatible> + IndexSize,
    Signature<S>: SignatureEncoding<Repr = Signature<S>> + AsRef<[u8]> + Eq,
    for<'a> Signature<S>: TryFrom<&'a [u8], Error = Error>,
{
    let mut key = signing_key::<S>();
    #[cfg(feature = "rand_core")]
    let mut rng = TestRng::default();
    // Each implemented signer and its infallible convenience method is exercised.
    let signatures = [
        key.try_sign(MESSAGE).expect("SignerMut::try_sign"),
        key.sign(MESSAGE),
        key.try_multipart_sign(PARTS).expect("try_multipart_sign"),
        #[cfg(feature = "rand_core")]
        key.try_sign_with_rng(&mut rng, MESSAGE)
            .expect("RandomizedSignerMut::try_sign_with_rng"),
        #[cfg(feature = "rand_core")]
        key.sign_with_rng(&mut rng, MESSAGE),
        #[cfg(feature = "rand_core")]
        key.try_multipart_sign_with_rng(&mut rng, PARTS)
            .expect("RandomizedMultipartSignerMut::try_multipart_sign_with_rng"),
        #[cfg(feature = "rand_core")]
        key.multipart_sign_with_rng(&mut rng, PARTS),
    ];
    for (index, signature) in signatures.iter().enumerate() {
        assert_eq!(
            signature.index(),
            u64::try_from(index).expect("small index")
        );
        check_message(&key.verifying_key, signature);
        check_signature_encoding(signature);
        #[cfg(feature = "rand_core")]
        if index >= 3 {
            assert!(signature.randomizer.iter().all(|byte| *byte == 0xa5));
        }
    }
    #[cfg(feature = "rand_core")]
    assert_eq!(rng.bytes_requested, 4 * Element::<S>::default().len());

    // Compare contiguous and multipart signing at the same state, using cloned
    // test keys only. This also checks that the randomizer is index-dependent.
    let mut other = key.clone();
    let contiguous = key.try_sign(MESSAGE).expect("contiguous signing");
    let multipart = other.try_multipart_sign(PARTS).expect("multipart signing");
    assert_eq!(contiguous, multipart);
    assert_ne!(signatures[0].randomizer, signatures[1].randomizer);

    #[cfg(feature = "rand_core")]
    {
        let contiguous = key
            .try_sign_with_rng(&mut TestRng::default(), MESSAGE)
            .expect("randomized contiguous signing");
        let multipart = other
            .try_multipart_sign_with_rng(&mut TestRng::default(), PARTS)
            .expect("randomized multipart signing");
        assert_eq!(contiguous, multipart);
    }
}

fn exhaustion<S>()
where
    S: merkle::Scheme<Height: CacheCompatible> + IndexSize,
    Signature<S>: SignatureEncoding<Repr = Signature<S>> + AsRef<[u8]> + Eq,
    for<'a> Signature<S>: TryFrom<&'a [u8], Error = Error>,
{
    let mut key = signing_key::<S>();
    #[cfg(feature = "rand_core")]
    let mut rng = TestRng::default();
    let capacity = 1u64 << (S::Height::U32 * S::Layers::U32);
    for index in 0..capacity {
        // Mix the available signing APIs to check that they share the same index and cache.
        let signature = match index % 4 {
            0 => key.try_sign(MESSAGE),
            #[cfg(feature = "rand_core")]
            2 => key.try_sign_with_rng(&mut rng, MESSAGE),
            #[cfg(feature = "rand_core")]
            3 => key.try_multipart_sign_with_rng(&mut rng, PARTS),
            _ => key.try_multipart_sign(PARTS),
        }
        .expect("every leaf, including the final one, can sign");
        assert_eq!(signature.index(), index);
        check_message(&key.verifying_key, &signature);
        check_signature_encoding(&signature);
    }
    #[cfg(feature = "rand_core")]
    let requested = rng.bytes_requested;
    for _ in 0..2 {
        assert!(key.try_sign(MESSAGE).is_err());
        assert!(key.try_multipart_sign(PARTS).is_err());
        #[cfg(feature = "rand_core")]
        {
            assert!(key.try_sign_with_rng(&mut rng, MESSAGE).is_err());
            assert!(key.try_multipart_sign_with_rng(&mut rng, PARTS).is_err());
        }
    }
    #[cfg(feature = "rand_core")]
    assert_eq!(
        rng.bytes_requested, requested,
        "exhaustion must precede RNG use"
    );
}

const fn hex<const N: usize>(encoded: &str) -> [u8; N] {
    match const_hex::const_decode_to_array(encoded.as_bytes()) {
        Ok(bytes) => bytes,
        Err(_) => panic!("invalid reference vector hex"),
    }
}

// Complete public keys (root || PUB_SEED) and detached signatures generated and
// verified with XMSS/xmss-reference commit 171ccbd26f098542a67eb5d2b128281c80bd71a6:
// https://github.com/XMSS/xmss-reference/tree/171ccbd26f098542a67eb5d2b128281c80bd71a6
// Both vectors use index zero and the seeds in signing_key(): SK_SEED = [0x42; n],
// SK_PRF = [0x19; n], and PUB_SEED = [0x24; n]. The reference calls were
// xmssmt_core_seed_keypair, xmss_core_sign, and xmss_core_sign_open.
// These are generated reference outputs, not vectors published in the standards.
fn reference_vector<S>(expected_public_key: &[u8], expected_signature: &[u8])
where
    S: merkle::Scheme<Height: CacheCompatible> + IndexSize,
    Signature<S>: SignatureEncoding<Repr = Signature<S>> + AsRef<[u8]> + Eq,
    for<'a> Signature<S>: TryFrom<&'a [u8], Error = Error>,
{
    const MESSAGE: &[u8] = b"XMSS reference vector";

    let mut key = signing_key::<S>();
    let n = Element::<S>::default().len();
    assert_eq!(key.verifying_key.root.as_slice(), &expected_public_key[..n]);
    assert_eq!(key.verifying_key.seed.as_slice(), &expected_public_key[n..]);
    let signature =
        Signature::<S>::try_from(expected_signature).expect("decode reference signature");
    key.verifying_key
        .verify(MESSAGE, &signature)
        .expect("verify C reference signature");
    let mut invalid = MESSAGE.to_vec();
    invalid[0] ^= 1;
    assert!(key.verifying_key.verify(&invalid, &signature).is_err());
    let actual = key.try_sign(MESSAGE).expect("sign reference message");
    assert_eq!(actual.to_bytes().as_ref(), expected_signature);
    check_signature_encoding(&actual);
}

#[cfg(all(feature = "spki", feature = "alloc"))]
fn public_key_encoding<S>(parameter_id: u32)
where
    S: hbss::Spki + hbss::spki::AssociatedAlgorithmIdentifier,
{
    use hbss::spki::{
        self, EncodePublicKey, SubjectPublicKeyInfoRef,
        der::{Decode, asn1::BitStringRef},
    };

    // No large tree is needed to test an official parameter set's encoding.
    let mut root = Element::<S>::default();
    root.fill(0x42);
    let mut seed = Iv::<S>::default();
    seed.fill(0x24);
    let key = VerifyingKey::<S> { root, seed };
    let encoded = key.to_public_key_der().expect("encode SPKI");
    let info = SubjectPublicKeyInfoRef::from_der(encoded.as_bytes()).expect("parse SPKI");
    let raw = info
        .subject_public_key
        .as_bytes()
        .expect("byte-aligned key");
    assert_eq!(&raw[..4], parameter_id.to_be_bytes());
    assert_eq!(&raw[4..4 + key.root.len()], key.root.as_slice());
    assert_eq!(&raw[4 + key.root.len()..], key.seed.as_slice());
    let decoded = VerifyingKey::<S>::try_from(info.clone()).expect("decode SPKI key");
    assert_eq!(key, decoded);
    assert_eq!(
        encoded,
        decoded.to_public_key_der().expect("re-encode SPKI")
    );

    // The parameter identifier, exact key length, alignment, and algorithm
    // identifier must be checked rather than silently accepting other keys.
    let mut wrong_id = raw.to_vec();
    wrong_id[3] ^= 0xff;
    assert!(S::decode_key(BitStringRef::from_bytes(&wrong_id).expect("key bits")).is_none());
    assert!(
        S::decode_key(BitStringRef::from_bytes(&raw[..raw.len() - 1]).expect("key bits")).is_none()
    );
    let mut oversized = raw.to_vec();
    oversized.push(0);
    assert!(S::decode_key(BitStringRef::from_bytes(&oversized).expect("key bits")).is_none());
    assert!(S::decode_key(BitStringRef::new(1, raw).expect("non-byte-aligned key")).is_none());
    let mut wrong_algorithm = info;
    wrong_algorithm.algorithm.oid = spki::ObjectIdentifier::new_unwrap("1.2.3");
    assert!(VerifyingKey::<S>::try_from(wrong_algorithm).is_err());
}

mod rfc {
    use super::*;
    use hbss::merkle::{Scheme as _, TraversalCache, root_and_path};
    use sha2::{
        Sha256, Sha512,
        digest::{
            XofFixedWrapper,
            consts::{U1, U2, U3, U5, U32, U64},
        },
    };
    use xmss::rfc::{self, Rfc};

    #[cfg(feature = "rand_core")]
    #[test]
    fn generates_signing_key_from_rng() {
        use common::Generate;

        type Key = SigningKey<Rfc<Sha256, U2, U1>>;
        let mut rng = TestRng::default();
        let mut key = Key::try_generate_from_rng(&mut rng).expect("generate signing key");
        let seed = [0xa5; 32];
        assert_eq!(rng.bytes_requested, 3 * seed.len());
        assert_eq!(key, Key::new(seed.into(), seed.into(), seed.into(), 0));

        let signature = key.try_sign(MESSAGE).expect("sign with generated key");
        assert_eq!(signature.index(), 0);
        check_message(&key.verifying_key, &signature);
    }

    #[test]
    fn xmss_signers_and_verifiers() {
        signers_and_verifiers::<Rfc<Sha256, U5, U1>>();
        signers_and_verifiers::<Rfc<Sha512, U5, U1>>();
        signers_and_verifiers::<Rfc<XofFixedWrapper<shake::Shake128, U32>, U5, U1>>();
        signers_and_verifiers::<Rfc<XofFixedWrapper<shake::Shake256, U64>, U5, U1>>();
    }

    #[test]
    fn xmssmt_signers_and_verifiers() {
        signers_and_verifiers::<Rfc<Sha256, U2, U2>>();
        signers_and_verifiers::<Rfc<Sha512, U2, U2>>();
        signers_and_verifiers::<Rfc<XofFixedWrapper<shake::Shake128, U32>, U2, U2>>();
        signers_and_verifiers::<Rfc<XofFixedWrapper<shake::Shake256, U64>, U2, U2>>();
    }

    #[test]
    fn xmss_exhaustion() {
        exhaustion::<Rfc<Sha256, U5, U1>>();
    }

    #[test]
    fn xmssmt_exhaustion() {
        exhaustion::<Rfc<Sha256, U2, U2>>();
    }

    #[test]
    fn signing_key_starts_at_requested_index() {
        type Scheme = Rfc<Sha256, U2, U3>;
        let new_key = |index| {
            SigningKey::<Scheme>::new(
                [0x42; 32].into(),
                [0x19; 32].into(),
                [0x24; 32].into(),
                index,
            )
        };
        let mut sequential = new_key(0);
        for index in 0..64 {
            let expected = sequential.try_sign(MESSAGE).expect("sign sequentially");
            let mut resumed = new_key(index);
            assert_eq!(resumed.verifying_key, sequential.verifying_key);
            assert_eq!(
                resumed.try_sign(MESSAGE).expect("sign at initial index"),
                expected
            );
            if index < 63 {
                let expected_next = sequential
                    .clone()
                    .try_sign(MESSAGE)
                    .expect("sign next index");
                assert_eq!(
                    resumed.try_sign(MESSAGE).expect("continue signing"),
                    expected_next
                );
            } else {
                assert!(resumed.try_sign(MESSAGE).is_err());
            }
        }

        for index in [64, u64::MAX] {
            let mut exhausted = new_key(index);
            assert_eq!(exhausted.verifying_key, sequential.verifying_key);
            assert!(exhausted.try_sign(MESSAGE).is_err());
        }
    }

    #[test]
    fn traversal_uses_selected_tree_on_upper_layer() {
        let seed = [0x24; 32].into();
        let key = [0x42; 32].into();
        let mut scheme = Rfc::<Sha256, U2, U3>::from(&seed);
        scheme.index(1 << 4);
        scheme.layer(1);
        let mut reference = scheme.clone();
        let (mut cache, root) = TraversalCache::initialize(&mut scheme, &key, 0);

        for leaf in 0..4 {
            let (expected_root, expected_path) = root_and_path(&mut reference, &key, leaf);
            assert_eq!(root, expected_root);
            assert_eq!(
                cache.authentication_path(&mut scheme, &key, leaf),
                Some(expected_path)
            );
            assert_eq!(scheme.layer, 1);
        }
    }

    #[test]
    fn reference() {
        // XMSS-SHA2_10_256: expand_seed in the C reference was changed to
        // RFC 8391 Section 3.1.7: PRF(SK_SEED, toByte(i, 32)) for each chain i.
        const PUBLIC_KEY: &[u8] = &hex::<64>(concat!(
            "e68570fbe70a2c2c025dc36cb5f3fc2a6ceeb0771348619e6996694747fb5022",
            "2424242424242424242424242424242424242424242424242424242424242424",
        ));
        const SIGNATURE: &[u8] = &hex::<2500>(concat!(
            "00000000c1bdfabaaccba6cd9e2a6fed1f897c9627ff6205dbc06425f856ef97",
            "02f32abf1dc9c37e858b4724727b20a1642af09d9db4557f3fb8776844ea585c",
            "1ad08823ad92b281c912e7b568ac74a35ad202dca72511e3a75b1d15893bf782",
            "9db756b20f1259c7ae0cfd46e70a668668ce8e3b989d25cd5466b21e1b9f8e7a",
            "eb63b7c9c74a403aed85df6c99c98121cf9d8df7c5bdecf11a2b43a5771fdbd3",
            "839910dd2de1fcb5473d62bf5b8acf613fe4e8c3d7d40426d5666d75ce926179",
            "1fd29d0d080b6a0ca61bb7ab91ae2264bc11cedfdf2b32dce8fc08b908732567",
            "6fa1ee593ce0bf9220f103b9ee0ae7bbfbc1a0f3d352b8654b55972fedef89af",
            "843db897cf8689a801f48c2dce05711a3b1d3620221f5a5bcb2d91366e0c046f",
            "af2f5b8081fe8fb21cf069da8999bfca031089d62cfb9e812db79bcdf32c2dd5",
            "c6bcd164d96d88df0bd20b2669ec2c7bccf401e0c6bb5e995e85feca48806457",
            "30c2382bcf53d787e5c385eb311224a7819bfa09aea6da310b23eee8551bebf7",
            "fa131bd006e9989028f2f40970b9c793e30b838e1d2032513ab3acc8cff77242",
            "aa3d3ba80306f933ee3633655080b11724687720536a81ce9a2a7ed155b318c4",
            "5df84c919d3f55362eee95819fde75c75cc24260bf060f43facc8f6bdb9697c6",
            "6e0fe45136115123d7c50654f7813f932b0406836d8829cf69964f94c3cc90e9",
            "ed1c456c5c8e0306d4cd3c51e3eb0d7ea6f9589dc97b9ff62f7a77276cb2cac5",
            "1fea3f536ff16b42e56aa24b194c0028a84766e89518e3aedb05532f53e441cf",
            "f3bc8107a45ea43ea71cf9b9f4b27b4a1e54a3f6420fabbd7dcb0dd13769f3d7",
            "62e6f08f759a2332614dd08fedb8c2c31b265bae42c8839975cad5e10adf6868",
            "88588f97f8b2ed6d1ec2e131165d66cd2ce158e92d0f5f50e8ebb5ce9c027ca8",
            "df170b16b6c1700308b9bc8762f2039a3e3c7b1f2556a841c95ba8ad3ebdcad2",
            "d4589c1c369d62aee96c32d450616acde39c880dc67996a4999568fdb16412f7",
            "d89370306172ea23b58f1b03771c048017e3de3a7d4470daf3d7432fd6fe2ef9",
            "21653074cb4113a6ca00abb23a426d24838713c3b3c604b71761ad92070f4489",
            "6247b824f9f5e05ea2c5dda121f73a4d8b225c550154801411ab37a6cc098108",
            "95508f5279ca0876abe33ffac906a34014070fd7460bb1ea6d3643789079f776",
            "da20a74a62143236ec4ac1931994eef1a0fe1ca799f477ecf5dba1223a9b80ec",
            "3242c2dfc618657bf19ecec6e9d8423ee90567be020b1b2349ce437b95cfee24",
            "c242a3029f141cd694defde876685f142e0ecf8140520d1fa6c12e67bfac224b",
            "70984706dfb4e09456e5f1452bb407be9e836617bf738e7c7f2824c49a86a03e",
            "c5057fcf89c38793297e9b4883081ba455ae424d3ccab0c16fe170beda2e7c94",
            "deb0d65fde9188958a2de6d6a48e25e04da51aed7e1ac54898b7bcec3b11228d",
            "e5880ac6eb31017ceb0facc56f2f8ae5132bfb275694f8d7ce21ebfad3384d74",
            "a835a94ec30a9b1e13a019102df3804d33d05ba8032962a5f44ff7c901ee1b88",
            "5ed1cf1860cb3896737fcce686d72c14c2d03c67996f78a87619a43db1c15c28",
            "9905e64215059a9672f0e5998c371f7b259b5c49d5d525c04e4445ca7355b833",
            "f56e4435bbd7c3ffff90cff8ae98e4ea0cacd5b9a9d7d358d8d409dac93124ed",
            "36989b160a914de7d6823b1a3244b57df06c7b66765f801a5e0dc60315bebac7",
            "03c646d262423e592a3f2bc31e712b06760e3c1a383970db843029cd42d21936",
            "f8eb001acee6287e40fd1b05fef68a9e61d00c6d83ff9dfceacc21d348127d39",
            "84d010a8e0ba2583dcb8c1d2d21748a50d248295b9d4ab19ba86a4e7f195b3ff",
            "9e59277e1417bc79723cfbc6b8d6ed6fdc8dce83b1650b553c7dd72ce7adcfd4",
            "2deb74b7e0635aeb4b771972c73bad5a8951181a689fc09c954fe6472dc83267",
            "396188c6a61a00be7a16d943688cfd21b09c71661aea8264dc3170d853fa53aa",
            "bec8cb2c13191a49d83cc3bbf5e879a2e361da1a63a29d7a3a2a72af43edf51a",
            "0718dbf3d52c7d31de1484a03bacab503e7ae38b7c9253c189c9397fb780c093",
            "61071a4ffaddb9a69ec991b577857a72057a7cb7b41021a4b93251619c9d4b7a",
            "9535c913d2ea363a1478ba84bf9ca32cd09f435db6f1a55938928fe0e4b2d135",
            "44aee8e2f174a156c7d0ab088b46afc13c8464a1eaa4bcf9afc8c31599634e3e",
            "70db55511a400a9bc2e6a9e2ee1f5344f17528d73fabc894a2a2130885cb44a8",
            "d28bc34476bc391b35e08faa4e08f66eaf25ca7d1410eb31f100f4ebec87f8ee",
            "1402ee721990929459ae5f7bfb763d12706387516ed2fd6f1a6cc01ccff689d0",
            "52b7907802bbfa5d31cbcba82847a90ad9977d894071f595edbb6b8ac2c0a1b1",
            "85c17ff009ff750b94b632ce3d611311bb780fde869986dad6328cc0ae20671a",
            "2453368b414de39eb4300a45b0cf907d49ae59fa07130d93523789ef03260e73",
            "53e2541ddcab8e73567cf0417b0ada7e2dda3f902c5bc1927b64f1faeb871cf6",
            "3523e3a35246776f9246881dda15ddc9e66dbab6b0bec48d47e833df6520ad09",
            "7b43eea47c7aa154a8ace8fe6b71e6b4b1061d9004bf346f2bf7521f2f1c5442",
            "771c4950484b3e1c4fd6ad77b55ea9c23dae5bc5905824ade7d97ef75478a09c",
            "2166a0d0ef7644e5432421efe0281f71f1a9ae43efaa3919f897ec1b1fa6765a",
            "78d3714bb49e70e9dcfb0e5069d5458f7a97d3ca9ab5dba64693cfb5e9c4477f",
            "afa6db3924363b38f86df0b79a7b6020f7e812d59eff2c968a0e5cc7d8ff277f",
            "302d9adef930ab4085316d39050017812ab7a935222b76dc2c2cd7c7d70887d2",
            "b2dea55d69cdf9b4fd55931ca2aed432e373240aba86ae0232ae42e480aba918",
            "04b9ccc1db410fe9044126aeecdd1bd1027c11104b54e27327e618daccdef22b",
            "f2b0bc268ac7eb55a26e4884c3b9c9e6a912b23c54cb900ea8cddcae7e5b00a9",
            "1b14a980e8cf422449a5dea4ca99de1122e0f4586838b1d43a026cf86a026d8b",
            "a8354b1af8eeebe76da674f7ca0a9f883cde3f53509e7651a38b58fbc66b0f52",
            "97674f5fbba7d8b8823ea98741207341eb7fb33846ebb67976f1e8c33e769f02",
            "76ca9db37fa80c7c1ffa83fc88ad4ddc03848a6f581afe9b3cdf5f500b78d014",
            "3fc38cf19c89c6c8288b6a36ed834ec4f5f969373f57ec8910528cd8252a87d6",
            "65e979454e4f329a612a80dfbf1216b3c85a74fcee9258c4df32d2a03aa38541",
            "cbb8f7c73f9e9bf536e28e27fabca64fc3a0ae60f295801d016df48b93576b3c",
            "e543258419a99961c943e9036c270d02e6b91a5d639dbd87ba36dd94a041d796",
            "baf1a2f0ad3b50b0e7d2cf8fb8cadaf79d7cbdd42a4fbc51ea4bd3a4fea03c04",
            "12b64d58bca05c25c9069e95311680c7488842099a9d85cca5461b290c7456a4",
            "e1194aaeeb8a0477a64ad7e20d252fa589ba1cd1fde4164942b765a8630f9e3c",
            "1971b58f",
        ));
        reference_vector::<rfc::XmssSha2_10_256>(PUBLIC_KEY, SIGNATURE);
    }

    #[cfg(all(feature = "spki", feature = "alloc"))]
    #[test]
    fn public_key_roundtrips() {
        public_key_encoding::<rfc::XmssSha2_10_256>(1);
        public_key_encoding::<rfc::XmssMtSha2_20_4_256>(2);
        public_key_encoding::<rfc::XmssSha2_10_512>(4);
        public_key_encoding::<rfc::XmssMtSha2_20_4_512>(10);
        public_key_encoding::<rfc::XmssShake_10_256>(7);
        public_key_encoding::<rfc::XmssMtShake_20_4_256>(18);
        public_key_encoding::<rfc::XmssShake_10_512>(10);
        public_key_encoding::<rfc::XmssMtShake_20_4_512>(26);
    }
}

mod nist {
    use super::*;
    use sha2::{
        Sha256,
        digest::{
            XofFixedWrapper,
            consts::{U1, U2, U5, U24, U32},
        },
    };
    use xmss::nist::{self, Nist, Sha256_192};

    #[test]
    fn xmss_signers_and_verifiers() {
        signers_and_verifiers::<Nist<Sha256, U5, U1>>();
        signers_and_verifiers::<Nist<Sha256_192, U5, U1>>();
        signers_and_verifiers::<Nist<XofFixedWrapper<shake::Shake256, U32>, U5, U1>>();
        signers_and_verifiers::<Nist<XofFixedWrapper<shake::Shake256, U24>, U5, U1>>();
    }

    #[test]
    fn xmssmt_signers_and_verifiers() {
        signers_and_verifiers::<Nist<Sha256, U2, U2>>();
        signers_and_verifiers::<Nist<Sha256_192, U2, U2>>();
        signers_and_verifiers::<Nist<XofFixedWrapper<shake::Shake256, U32>, U2, U2>>();
        signers_and_verifiers::<Nist<XofFixedWrapper<shake::Shake256, U24>, U2, U2>>();
    }

    #[test]
    fn xmss_exhaustion() {
        exhaustion::<Nist<Sha256_192, U5, U1>>();
    }

    #[test]
    fn xmssmt_exhaustion() {
        exhaustion::<Nist<Sha256_192, U2, U2>>();
    }

    #[test]
    fn reference() {
        // XMSS-SHA2_10_192: unmodified C reference, using SP 800-208 PRFkeygen.
        const PUBLIC_KEY: &[u8] = &hex::<48>(concat!(
            "414a7ddb55551fd130e43c95d3a019df98bfe9695b3468b02424242424242424",
            "24242424242424242424242424242424",
        ));
        const SIGNATURE: &[u8] = &hex::<1492>(concat!(
            "00000000e8f8900b498c3279ad4f7cf5c78eaeffa1f276e412df661118b3076a",
            "ec7d4ff3f7e1c22143c7c84a3b13f7ad2d22d4dbbc9cd1618c7a84ff4482c903",
            "341364624341f263c89c67eb92b45768dee56f3ad728b7dfae8730031b8b857a",
            "470bed162a6a75d9b2ba1bef9b991d5f2f6cabcf5e3cf988b55e63d2e0a0fd75",
            "22608eff740235183221bfba8ad2e544044b6c2face58dc34de6f1def3bb47f3",
            "a7ae9934120fbca4dce545bfd1a03ead9af5a19a815da3577023a8e79aaafacb",
            "4f0779fa5a6024c53ee2e4b76d42c7340bcfe4a39b4d665bbb232a01793d8469",
            "86d3745b1ffb5af3f2390df98b01d6c745c656b05fae9aefc04668e2ef6244b9",
            "722711237b5bf500f6616ab7ec0cab54daaeadecfaef7cef5ae27fcf8e6c06ba",
            "77da39e0f3e31d5598ff9a5b689ccf0155fd2f6030848f2e43f4ebf48db9ed72",
            "bc62bb8278f01b66d9e190d813a33378aa1c1657bc39d93691b5f3113993a97f",
            "e59533f16959bb24d342a8d99ffd31254288f9636be4fe0f5fab81d28f7de96e",
            "0b2d272226a79cd2788503e41daf9de5c62794ea407dae56d77e0d57969acf8e",
            "217a47b7ffa5ceea984128b37a252e6404f36dc952403795af7371f87427bfed",
            "a7f363f4348a27ecf3a19eca842fe5f734010355678b34bf8e4108de019d71fb",
            "423401d903cad979c7f68e2d9c052c41e10a038ec6c017280d8425cfbba2a4e4",
            "e08d5115f55e12a8c861678ee8577e3b207a704f7e02a612b910efb91a94aa72",
            "baccd1f1aa6400680bbfec98dc4fd4ed9cc8395461d09c1ed1144c8ac7d048ac",
            "49a6df01db3341e482972fd5b1c0a24710ea172db9647046cc14f7ddb37ed6ad",
            "2323b0e52a716cf238e9fbafbae0a2f44f79ac080b7bc3007e0a8054fedb737a",
            "9b3e1a85d1fc6c3d7a84d69fa92844fb4d9d2dafaf1bc2186a5ec871e65071f0",
            "73cdfa1ae1169d6345e563c6757c6155783deef778dbf687f7b96393a95ffbf2",
            "1c745a6487bb9505bbc5d0bc3a44c5b5c36b26d0d1f06d90dd3e16c741278f51",
            "0ae77ff3c8ee56d7b310ad8973fb26c1044d5668cafd5391a17b29d44a1b6fbe",
            "462f355c917bcfba24a5e88550ffd172185afaacfff9f9592013b72b642237f2",
            "ad04c11dc1ee6f188bd29199fe5bec3b725865fee3edac1d02d1cb08c16d5b49",
            "95dc7c91c289f4d7883eb385d37c1d31c3f589b116fbafb833d8444c8f86b7f3",
            "9f27258dffc8167d29b1f0a1b07957ee3af06902058d034baa81b4d92ac2dda2",
            "8cb7046bd53a8e6782377a7205ae12aabd40843afbf81690fdab918741fc9c5e",
            "1f13bdd2e3f88a8c3bc50d09e60018a848acd6c651536695b9c09d4d2f679914",
            "4bb225cf5ff1a54a1bccf975e95f538cd7f6078863c0d4a8d4981ee24e7636a5",
            "33060f8218695ac5f5f991d3274ea54873db35c2bfcdd13af009a281cc14340b",
            "4ce8ec15c8e253ffdcdddc618f0ba8e72d59df85ca2120440d219c1b7ed3745d",
            "638659f8f615cc5f7db45a3d72ceeedb6f2488b9fa5cdecf172534a05d0143f2",
            "98b7292ca99d9f29641d116ab099bad20ef000b170575ec7b15f5109622f0ed1",
            "19bb942f381b874f9e420fbf26bbc5ead865cc972ae5a60399fa5fc01bbf3885",
            "8f9df5f7fe7579573220156070b76f130abb10eb743e03cafedec5b4ae1ab022",
            "1ca7a2b708fab7bee24d3fe3c55797e08ceb66153f08df2e3babc2d7cee23f59",
            "7a71b82f10cd6f7b761fa16faa317e6d53bf6a6c70bc86722e48844203b18d20",
            "d55c2d17dc529243105e405d74c46984d6b4f0104a2c7f0706f44933b20e2efb",
            "f75c85f71629e509cfe9c2cac50fc83efb5b470ce98f0373c5ff69fd6960eb86",
            "22971e8bec1f0ffaa2aae2576682afcb0b7f34aa9f10369a038cdf702fdfb51b",
            "20e23d40afa21524ec9288edafbf99d0e77d30f769509ccbf7440407f0ff6354",
            "f8c0d7dcbf216d8621db0075c11d458a67773d3582abbb0aa55e369688ab85be",
            "505ce6e40a3af95ab9ae356fc692f667aef223455e77cb88c229d7f46e4954a5",
            "f64376f21d276781a6d961ee08c48b811c8467bf7553beacad296a9ad9cbd449",
            "e6bb127baf53bf7ca664cfec45a3193488176274",
        ));
        reference_vector::<nist::XmssSha2_10_192>(PUBLIC_KEY, SIGNATURE);
    }

    #[cfg(all(feature = "spki", feature = "alloc"))]
    #[test]
    fn public_key_roundtrips() {
        public_key_encoding::<nist::XmssSha2_10_256>(1);
        public_key_encoding::<nist::XmssMtSha2_20_4_256>(2);
        public_key_encoding::<nist::XmssSha2_10_192>(13);
        public_key_encoding::<nist::XmssMtSha2_20_4_192>(34);
        public_key_encoding::<nist::XmssShake256_10_256>(16);
        public_key_encoding::<nist::XmssMtShake256_20_4_256>(42);
        public_key_encoding::<nist::XmssShake256_10_192>(19);
        public_key_encoding::<nist::XmssMtShake256_20_4_192>(50);
    }
}
