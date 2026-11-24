# [RustCrypto]: Leighton-Micali Signatures

[![crate][crate-image]][crate-link]
[![Docs][docs-image]][docs-link]
[![Build Status][build-image]][build-link]
![Apache2/MIT licensed][license-image]
![MSRV][rustc-image]
[![Project Chat][chat-image]][chat-link]

This repository contains implementations of [Leighton-Micali Hash-Based
Signatures (RFC 8554)](https://datatracker.ietf.org/doc/html/rfc8554).

## Security Notice

LMS signatures are stateful: Users must take care to never sign more than one
message with the same internal LM-OTS private key. To avoid catastrophe, state
must be maintained across multiple invocations of the signing algorithm.

When using our LMS implementations, the internal counter (`q`) will be
incremented before each signature is returned.

If the LMS private key is persisted to storage, you **MUST** update the
persistent storage after each signature is generated and before it is released
to the rest of the application. Failure to adhere to this requirement is a
security vulnerability in your application.

For a stateless hash-based signature algorithm, see [SLH-DSA].

NOTE: this project has not been externally audited, but the entire codebase
was internally reviewed by cryptographers at Trail of Bits.

## Installation

```terminal
cargo install
```

## Usage

Our implementation uses strongly typed private and public key types.

```rust
use lms_signature::lms::{LmsSha256M32H5, SigningKey};
use signature::{Keypair, RandomizedSignerMut, Verifier, rand_core::TryCryptoRng};

fn example(rng: &mut impl TryCryptoRng) {
    let mut private_seed = [0; 32];
    let mut identifier = [0; 16];
    rng.try_fill_bytes(&mut private_seed).expect("random seed");
    rng.try_fill_bytes(&mut identifier).expect("random identifier");

    let mut key = SigningKey::<LmsSha256M32H5>::new(private_seed.into(), identifier);
    let public_key = key.verifying_key();
    let signature = key.try_sign_with_rng(rng, b"example").expect("sign");
    public_key.verify(b"example", &signature).expect("verify");
}
```

The `LmsSha256M32H5`, `LmsSha256M32H10`, `LmsSha256M32H15`,
`LmsSha256M32H20`, and `LmsSha256M32H25` parameter sets support LM-OTS digit
widths of 1, 2, 4, or 8 bits, defaulting to 4. For example,
`LmsSha256M32H5<8>` selects 8-bit digits. HSS is not implemented.

### Key Management

We do not require much from the user in terms of key management. Any internal
state changing operation uses mutable reference to update the internal state.
When persisting private keys to long term storage, users must be very careful
that **the same private key is never read from disk twice**. This would create
two private keys in the same state and thus when they are both used to sign a
message, the LMOTS private keys will have been reused, which is considered **not
good**.

## License

All crates licensed under either of

* [Apache License, Version 2.0](https://www.apache.org/licenses/LICENSE-2.0)
* [MIT license](https://opensource.org/licenses/MIT)

at your option.

## Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in the work by you, as defined in the Apache-2.0 license, shall be
dual licensed as above, without any additional terms or conditions.

[//]: # (badges)

[crate-image]: https://img.shields.io/crates/v/lms-signature?logo=rust
[crate-link]: https://crates.io/crates/lms-signature
[docs-image]: https://docs.rs/lms-signature/badge.svg
[docs-link]: https://docs.rs/lms-signature/
[build-image]: https://github.com/RustCrypto/signatures/actions/workflows/lms.yml/badge.svg
[build-link]: https://github.com/RustCrypto/signatures/actions/workflows/lms.yml
[license-image]: https://img.shields.io/badge/license-Apache2.0/MIT-blue.svg
[rustc-image]: https://img.shields.io/badge/rustc-1.85+-blue.svg
[chat-image]: https://img.shields.io/badge/zulip-join_chat-blue.svg
[chat-link]: https://rustcrypto.zulipchat.com/#narrow/stream/260048-signatures

[//]: # (links)

[RustCrypto]: https://github.com/RustCrypto
[SLH-DSA]: https://github.com/RustCrypto/signatures/tree/master/slh-dsa
