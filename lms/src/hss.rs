//! Hierarchical signatures built from one to eight LMS trees.

use crate::LmsParameters;
use core::marker::PhantomData;
use digest::common::Iv;
use hbss::{
    storage::CacheCompatible,
    wots::{Element, MerkleScheme},
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned, big_endian};
use zeroize::ZeroizeOnDrop;

/// HSS parameters with the LMS schemes in a tuple ordered from root to leaf.
#[derive(Debug)]
pub struct Hss<S>(PhantomData<S>);

/// The LMS schemes in an HSS hierarchy, ordered from root to leaf.
pub trait Hypertree {
    /// Number of signed child public keys (`Nspk` in RFC 8554).
    const N: u32;
    /// The bottom LMS scheme, which signs the message.
    type Leaf: MerkleScheme + LmsParameters;
    /// The [`Hss`] parameters above `Leaf`, or `()` for a single-level hierarchy.
    type Trunk;
    /// A tuple of private signing keys above `Leaf`, ordered from root to leaf.
    type UpperSigningKeys: ZeroizeOnDrop;
    /// The cached sequence of signatures over child public keys, in root-to-leaf order.
    type SignedPublicKeys;
}

macro_rules! impl_hypertree {
    ($leaf:ident) => {
        impl<$leaf: MerkleScheme + LmsParameters> Hypertree for Hss<($leaf,)> {
            const N: u32 = 0;
            type Leaf = $leaf;
            type Trunk = ();
            type UpperSigningKeys = ();
            type SignedPublicKeys = ();
        }
    };
    ($($parent:ident),+; $leaf:ident) => {
        impl<$($parent,)+ $leaf> Hypertree for Hss<($($parent,)+ $leaf)>
        where
            $($parent: MerkleScheme + LmsParameters,)+
            $leaf: MerkleScheme + LmsParameters,
        {
            const N: u32 = 1 + <Self::Trunk as Hypertree>::N;
            type Leaf = $leaf;
            type Trunk = Hss<($($parent,)+)>;
            type UpperSigningKeys = ($(UpperSigningKey<$parent>,)+);
            type SignedPublicKeys = SignatureLink<Self::Trunk, $leaf>;
        }
    };
}

impl_hypertree!(S1);
impl_hypertree!(S1; S2);
impl_hypertree!(S1, S2; S3);
impl_hypertree!(S1, S2, S3; S4);
impl_hypertree!(S1, S2, S3, S4; S5);
impl_hypertree!(S1, S2, S3, S4, S5; S6);
impl_hypertree!(S1, S2, S3, S4, S5, S6; S7);
impl_hypertree!(S1, S2, S3, S4, S5, S6, S7; S8);

/// The signing state for the active HSS branch.
#[derive(Debug, ZeroizeOnDrop)]
pub struct SigningKey<H: Hypertree<Leaf: MerkleScheme<Height: CacheCompatible>>> {
    /// Upper LMS keys used to sign replacement child trees.
    pub upper_signing_keys: H::UpperSigningKeys,
    /// The signed child public keys for the active branch.
    #[zeroize(skip)]
    pub signed_public_keys: H::SignedPublicKeys,
    /// The bottom LMS key, including its signing index and traversal cache.
    pub message_signing_key: crate::SigningKey<H::Leaf>,
}

/// Private signing state for one upper-level LMS tree.
#[derive(Debug, ZeroizeOnDrop)]
pub struct UpperSigningKey<S: MerkleScheme + LmsParameters> {
    /// Secret seed used to derive this tree's LM-OTS private keys.
    pub private_seed: Element<S>,
    /// Public identifier of this tree.
    #[zeroize(skip)]
    pub identifier: Iv<S>,
    /// Index of the next unused LM-OTS leaf.
    #[zeroize(skip)]
    pub next_leaf: u32,
}

/// An HSS signature containing the child keys and their LMS signatures.
#[repr(C)]
#[derive(Debug, FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned)]
pub struct Signature<H: Hypertree> {
    /// Number of signed child public keys.
    pub n: big_endian::U32,
    /// Upper-level signatures and signed child public keys.
    pub signed_public_keys: H::SignedPublicKeys,
    /// The bottom LMS signature over the message.
    pub signature: crate::Signature<H::Leaf>,
}

/// The signed public keys above a level, followed by the signed key for that level.
#[repr(C)]
#[derive(Debug, FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned)]
pub struct SignatureLink<Parent: Hypertree, Child: MerkleScheme + LmsParameters> {
    /// The signed public keys from the root through the parent level.
    pub previous: Parent::SignedPublicKeys,
    /// The parent LMS signature over the child public key fields below.
    pub signature: crate::Signature<Parent::Leaf>,
    /// Child LMS algorithm typecode.
    pub lms_typecode: big_endian::U32,
    /// Child LM-OTS algorithm typecode.
    pub lmots_typecode: big_endian::U32,
    /// Child tree identifier.
    pub identifier: Iv<Child>,
    /// Child tree root.
    pub root: Element<Child>,
}
