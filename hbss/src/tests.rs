use crate::wots::{Element, Scheme, Signature};
use digest::{Digest, typenum::Unsigned};
use std::{format, string::String, vec::Vec};

pub(crate) struct SignatureVector<const N: usize> {
    pub private_key: [u8; N],
    pub message: [u8; N],
    pub signature_hash: &'static str,
    pub public_key: &'static str,
}

pub(crate) const fn patterned_bytes<const N: usize>(multiplier: u8, addend: u8) -> [u8; N] {
    let mut result = [0; N];
    let mut i = 0;
    while i < N {
        result[i] = (i as u8).wrapping_mul(multiplier).wrapping_add(addend);
        i += 1;
    }
    result
}

pub(crate) const fn bytes_from_hex<const N: usize>(value: &str) -> [u8; N] {
    const fn nibble(value: u8) -> u8 {
        match value {
            b'0'..=b'9' => value - b'0',
            b'a'..=b'f' => value - b'a' + 10,
            _ => panic!("invalid hexadecimal test-vector byte"),
        }
    }
    let value = value.as_bytes();
    assert!(value.len() == N * 2);
    let mut result = [0; N];
    let mut i = 0;
    while i < N {
        result[i] = nibble(value[2 * i]) << 4 | nibble(value[2 * i + 1]);
        i += 1;
    }
    result
}

pub(crate) fn check<S, const N: usize>(scheme: &S, vector: &SignatureVector<N>, len: usize)
where
    S: Scheme,
    Element<S>: From<[u8; N]>,
{
    let private_key = Element::<S>::from(vector.private_key);
    let message = Element::<S>::from(vector.message);
    let public_key = Element::<S>::from(bytes_from_hex::<N>(vector.public_key));

    assert_eq!(scheme.generate(&private_key).count(), len);
    let signature: Signature<S> = scheme.sign(&private_key, &message);
    assert_eq!(signature.len(), len);
    let mut digest = sha2::Sha256::new();
    for element in &signature {
        digest.update(element);
    }
    assert_eq!(
        digest.finalize().as_slice(),
        bytes_from_hex::<32>(vector.signature_hash)
    );
    assert_eq!(scheme.verifying_key(&private_key), public_key);
    assert_eq!(
        scheme.verifying_key_from_signature(&message, &signature),
        public_key
    );

    let mut changed_message = message.clone();
    changed_message[0] ^= 0x80;
    assert_ne!(
        scheme.verifying_key_from_signature(&changed_message, &signature),
        public_key
    );
    for index in [0, len - 1] {
        let mut changed_signature = signature.clone();
        changed_signature[index][0] ^= 1;
        assert_ne!(
            scheme.verifying_key_from_signature(&message, &changed_signature),
            public_key
        );
    }
    assert!(Signature::<S>::try_from_iter(signature[..len - 1].iter().cloned()).is_err());

    // Check coefficient order and checksum alignment for the vector and both
    // checksum extremes. These are encoding checks, not additional signatures.
    for message in [
        message,
        Element::<S>::from([0; N]),
        Element::<S>::from([0xff; N]),
    ] {
        let bits_per_digit = usize::from(S::W);
        let bit_string: String = message.iter().map(|byte| format!("{byte:08b}")).collect();
        let expected: Vec<_> = bit_string
            .as_bytes()
            .chunks(bits_per_digit)
            .map(|bits| bits.iter().fold(0u8, |value, bit| value * 2 + (bit - b'0')))
            .collect();
        assert_eq!(len, S::SignatureLength::USIZE);
        let checksum_digits = len - expected.len();
        let mut digits = S::encode(&message);
        for &digit in &expected {
            assert_eq!(digits.next(), Some(digit));
        }
        let radix = 1u32 << S::W;
        let checksum: u32 = expected
            .iter()
            .map(|digit| radix - 1 - u32::from(*digit))
            .sum();
        let mut decoded_checksum = 0;
        for _ in 0..checksum_digits {
            decoded_checksum = decoded_checksum * radix + u32::from(digits.next().unwrap());
        }
        assert_eq!(decoded_checksum, checksum);
        assert_eq!(digits.next(), None);
        assert_eq!(digits.next(), None);
    }
}
