//! Hierarchical signatures built from one to eight LMS trees.

use crate::{LmsParameters, TypeCode};
use hbss::wots::{Element, MerkleScheme, Scheme, VerifyingKey};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned, big_endian};

/// The LMS schemes in an HSS hierarchy, ordered from root to leaf.
pub trait Hypertree {
    /// Number of signed child public keys (`Nspk` in RFC 8554).
    const N: u32;
    /// The LMS scheme at the root of this hierarchy.
    type First: MerkleScheme + LmsParameters;
    /// The tuple of remaining LMS schemes, or `()` for a single-level hierarchy.
    type Rest;
    /// The LMS message signature for a single level, or a [`SignatureLink`]
    /// followed recursively by the signatures at the remaining levels.
    type Signature;
}

macro_rules! impl_hypertree {
    ($first:ident) => {
        impl<$first: MerkleScheme + LmsParameters> Hypertree for ($first,) {
            const N: u32 = 0;
            type First = $first;
            type Rest = ();
            type Signature = LmsSignature<$first>;
        }
    };
    ($first:ident, $child:ident $(, $rest:ident)*) => {
        impl<$first, $child, $($rest,)*> Hypertree for ($first, $child, $($rest,)*)
        where
            $first: MerkleScheme + LmsParameters,
            $child: MerkleScheme + LmsParameters,
            $($rest: MerkleScheme + LmsParameters,)*
        {
            const N: u32 = 1 + <Self::Rest as Hypertree>::N;
            type First = $first;
            type Rest = ($child, $($rest,)*);
            type Signature = SignatureLink<$first, Self::Rest>;
        }

        impl_hypertree!($child $(, $rest)*);
    };
}

impl_hypertree!(S1, S2, S3, S4, S5, S6, S7, S8);

/// An HSS signature containing the child keys and their LMS signatures.
///
/// When decoding, check that `n` equals `H::N` before verifying the signature.
#[repr(C)]
#[derive(FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned)]
pub struct Signature<H: Hypertree> {
    /// Number of signed child public keys.
    pub n: big_endian::U32,
    /// The signature chain ending with the LMS signature over the message.
    pub signatures: H::Signature,
}

/// An LMS signature over a child public key, followed by the child's signature chain.
#[repr(C)]
#[derive(FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned)]
pub struct SignatureLink<S: MerkleScheme + LmsParameters, Child: Hypertree> {
    /// The parent LMS signature over `public_key`.
    pub signature: crate::Signature<S>,
    /// Child LMS algorithm typecode.
    pub lms_typecode: big_endian::U32,
    /// Child LM-OTS algorithm typecode.
    pub lmots_typecode: big_endian::U32,
    /// Child tree identifier.
    pub identifier: <Child::First as Scheme>::Seed,
    /// Child tree root.
    pub root: Element<Child::First>,
    /// The child's signature chain, ending with the signature over the message.
    pub remaining_signatures: Child::Signature,
}
