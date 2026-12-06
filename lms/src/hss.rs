//! Hierarchical signatures built from one to eight LMS trees.

use crate::{
    TypeCode,
    lms::{self, LmsParameters},
};
use core::{fmt, marker::PhantomData};
use digest::{
    Digest,
    common::{InnerUser, Iv, IvSizeUser},
    typenum::Unsigned,
};
use hbss::{
    VerifyingKey,
    merkle::{self, CacheCompatible, root_and_path},
    winternitz::Element,
};
use signature::{
    Error, MultipartVerifier, RandomizedMultipartSignerMut, RandomizedSignerMut, Verifier,
    rand_core::TryCryptoRng,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned, big_endian};
use zeroize::ZeroizeOnDrop;

#[cfg(feature = "spki")]
mod spki;

#[cfg(test)]
pub(crate) mod tests;

/// HSS parameters with the LMS schemes in a tuple ordered from root to leaf.
#[derive(Debug)]
pub struct Hss<S>(PhantomData<S>);

mod sealed {
    pub trait Sealed {}
}

/// The LMS schemes in an HSS hierarchy, ordered from root to leaf.
///
/// This trait is sealed and implemented for [`Hss`] tuples of one to eight LMS schemes.
pub trait Hypertree: sealed::Sealed {
    /// Number of signed child public keys (`Nspk` in RFC 8554).
    const N: u32;
    /// The top LMS scheme, whose key verifies the first signature.
    type Root: merkle::Scheme + LmsParameters;
    /// The bottom LMS scheme, which signs the message.
    type Leaf: merkle::Scheme + LmsParameters;
    /// The [`Hss`] parameters above `Leaf`, or `()` for a single-level hierarchy.
    type Trunk;
    /// A tuple of private signing keys above `Leaf`, ordered from root to leaf.
    type UpperSigningKeys: Clone + ZeroizeOnDrop;
    /// The cached sequence of signatures over child public keys, in root-to-leaf order.
    type SignedPublicKeys: Clone;

    /// Authenticates the child public keys and returns the key that signed the message.
    ///
    /// # Errors
    /// Returns an error if any child public key or its signature is invalid.
    fn verify_signed_public_keys(
        root: VerifyingKey<Self::Root>,
        signed_public_keys: &Self::SignedPublicKeys,
    ) -> Result<VerifyingKey<Self::Leaf>, Error>;

    /// Whether an upper key can authenticate a replacement tree.
    fn can_replace_leaf(upper: &Self::UpperSigningKeys) -> bool;

    /// Signs a replacement leaf key, renewing any exhausted ancestor keys.
    ///
    /// # Errors
    /// Returns an error if the hierarchy is exhausted or the RNG fails.
    fn replace_leaf(
        upper: Self::UpperSigningKeys,
        signed_public_keys: &Self::SignedPublicKeys,
        leaf: &VerifyingKey<Self::Leaf>,
        rng: &mut (impl TryCryptoRng + ?Sized),
    ) -> Result<(Self::UpperSigningKeys, Self::SignedPublicKeys), Error>;
}

impl<S> InnerUser for Hss<S>
where
    Self: Hypertree,
{
    type Inner = <<Self as Hypertree>::Root as InnerUser>::Inner;
}

impl<S> IvSizeUser for Hss<S>
where
    Self: Hypertree,
{
    type IvSize = <<Self as Hypertree>::Root as IvSizeUser>::IvSize;
}

macro_rules! impl_hypertree {
    ($leaf:ident) => {
        impl<$leaf> sealed::Sealed for Hss<($leaf,)> {}

        impl<$leaf: merkle::Scheme + LmsParameters> Hypertree for Hss<($leaf,)> {
            const N: u32 = 0;
            type Root = $leaf;
            type Leaf = $leaf;
            type Trunk = ();
            type UpperSigningKeys = ();
            type SignedPublicKeys = ();

            fn verify_signed_public_keys(
                root: VerifyingKey<Self::Root>,
                _: &Self::SignedPublicKeys,
            ) -> Result<VerifyingKey<Self::Leaf>, Error> {
                Ok(root)
            }

            fn can_replace_leaf(_: &Self::UpperSigningKeys) -> bool {
                false
            }

            fn replace_leaf(
                _: Self::UpperSigningKeys,
                _: &Self::SignedPublicKeys,
                _: &VerifyingKey<Self::Leaf>,
                _: &mut (impl TryCryptoRng + ?Sized),
            ) -> Result<(Self::UpperSigningKeys, Self::SignedPublicKeys), Error> {
                Err(Error::new())
            }
        }
    };
    ($root:ident; $leaf:ident) => {
        impl_hypertree!(@branch $root; []; $root; $leaf);
    };
    ($root:ident $root_key:ident $(, $ancestor:ident $key:ident)*; $parent:ident; $leaf:ident) => {
        impl_hypertree!(@branch $root; [$root $root_key, $($ancestor $key,)*]; $parent; $leaf);
    };
    (@branch $root:ident; [$($ancestor:ident $key:ident,)*]; $parent:ident; $leaf:ident) => {
        impl<$($ancestor,)* $parent, $leaf> sealed::Sealed for Hss<($($ancestor,)* $parent, $leaf)> {}

        impl<$($ancestor,)* $parent, $leaf> Hypertree for Hss<($($ancestor,)* $parent, $leaf)>
        where
            $($ancestor: merkle::Scheme + LmsParameters,)*
            $parent: merkle::Scheme + LmsParameters,
            $leaf: merkle::Scheme + LmsParameters,
            Hss<($($ancestor,)* $parent,)>: Hypertree<
                Root = $root,
                Leaf = $parent,
                UpperSigningKeys = ($(UpperSigningKey<$ancestor>,)*),
            >,
        {
            const N: u32 = 1 + <Self::Trunk as Hypertree>::N;
            type Root = $root;
            type Leaf = $leaf;
            type Trunk = Hss<($($ancestor,)* $parent,)>;
            type UpperSigningKeys = ($(UpperSigningKey<$ancestor>,)* UpperSigningKey<$parent>,);
            type SignedPublicKeys = SignatureLink<Self::Trunk, $leaf>;

            fn verify_signed_public_keys(
                root: VerifyingKey<Self::Root>,
                signed_public_keys: &Self::SignedPublicKeys,
            ) -> Result<VerifyingKey<Self::Leaf>, Error> {
                signed_public_keys.verify_chain(root)
            }

            fn can_replace_leaf(upper: &Self::UpperSigningKeys) -> bool {
                let ($($key,)* parent,) = upper;
                parent.has_unused_leaves() $(|| $key.has_unused_leaves())*
            }

            fn replace_leaf(
                upper: Self::UpperSigningKeys,
                signed_public_keys: &Self::SignedPublicKeys,
                leaf: &VerifyingKey<Self::Leaf>,
                rng: &mut (impl TryCryptoRng + ?Sized),
            ) -> Result<(Self::UpperSigningKeys, Self::SignedPublicKeys), Error> {
                let ($($key,)* mut parent,) = upper;
                let trunk = ($($key,)*);
                let replace_parent = !parent.has_unused_leaves();
                if replace_parent {
                    parent = UpperSigningKey::generate(rng)?;
                }
                let (signature, parent_key) = parent.sign_child(leaf, rng)?;
                let (trunk, previous) = if replace_parent {
                    Self::Trunk::replace_leaf(trunk, &signed_public_keys.previous, &parent_key, rng)?
                } else {
                    (trunk, signed_public_keys.previous.clone())
                };
                let ($($key,)*) = trunk;
                Ok((
                    ($($key,)* parent,),
                    SignatureLink {
                        previous,
                        signature,
                        lms_typecode: $leaf::TYPECODE.into(),
                        lmots_typecode: <$leaf as LmsParameters>::Ots::TYPECODE.into(),
                        identifier: leaf.seed.clone(),
                        root: leaf.root.clone(),
                    },
                ))
            }
        }
    };
}

impl_hypertree!(S1);
impl_hypertree!(S1; S2);
impl_hypertree!(S1 key1; S2; S3);
impl_hypertree!(S1 key1, S2 key2; S3; S4);
impl_hypertree!(S1 key1, S2 key2, S3 key3; S4; S5);
impl_hypertree!(S1 key1, S2 key2, S3 key3, S4 key4; S5; S6);
impl_hypertree!(S1 key1, S2 key2, S3 key3, S4 key4, S5 key5; S6; S7);
impl_hypertree!(S1 key1, S2 key2, S3 key3, S4 key4, S5 key5, S6 key6; S7; S8);

/// The signing state for the active HSS branch.
#[derive(Debug, ZeroizeOnDrop)]
pub struct SigningKey<H: Hypertree<Leaf: merkle::Scheme<Height: CacheCompatible>>> {
    /// Upper LMS keys used to sign replacement child trees.
    pub upper_signing_keys: H::UpperSigningKeys,
    /// The signed child public keys for the active branch.
    #[zeroize(skip)]
    pub signed_public_keys: H::SignedPublicKeys,
    /// The bottom LMS key, including its signing index and traversal cache.
    pub message_signing_key: lms::SigningKey<H::Leaf>,
}

impl<H: Hypertree<Leaf: merkle::Scheme<Height: CacheCompatible>>> RandomizedSignerMut<Signature<H>>
    for SigningKey<H>
{
    fn try_sign_with_rng<R: TryCryptoRng + ?Sized>(
        &mut self,
        rng: &mut R,
        message: &[u8],
    ) -> Result<Signature<H>, Error> {
        self.try_multipart_sign_with_rng(rng, &[message])
    }
}

impl<H: Hypertree<Leaf: merkle::Scheme<Height: CacheCompatible>>>
    RandomizedMultipartSignerMut<Signature<H>> for SigningKey<H>
{
    fn try_multipart_sign_with_rng<R: TryCryptoRng + ?Sized>(
        &mut self,
        rng: &mut R,
        message: &[&[u8]],
    ) -> Result<Signature<H>, Error> {
        if !self.message_signing_key.is_exhausted() {
            let signature = self
                .message_signing_key
                .try_multipart_sign_with_rng(rng, message)?;
            return Ok(Signature {
                n: H::N.into(),
                signed_public_keys: self.signed_public_keys.clone(),
                signature,
            });
        }
        if !H::can_replace_leaf(&self.upper_signing_keys) {
            return Err(Error::new());
        }

        // Commit the replacement branch only after every randomized signing operation succeeds.
        let material = UpperSigningKey::<H::Leaf>::generate(rng)?;
        let mut leaf = lms::SigningKey::new(
            material.private_seed.clone(),
            material.identifier.clone(),
            0,
        );
        let (upper, signed_public_keys) = H::replace_leaf(
            self.upper_signing_keys.clone(),
            &self.signed_public_keys,
            &leaf.verifying_key,
            rng,
        )?;
        let signature = leaf.try_multipart_sign_with_rng(rng, message)?;
        self.upper_signing_keys = upper;
        self.signed_public_keys = signed_public_keys.clone();
        self.message_signing_key = leaf;
        Ok(Signature {
            n: H::N.into(),
            signed_public_keys,
            signature,
        })
    }
}

/// Private signing state for one upper-level LMS tree.
///
/// Cloning duplicates the signing state. Use only one copy for signing.
#[derive(ZeroizeOnDrop)]
pub struct UpperSigningKey<S: merkle::Scheme + LmsParameters> {
    /// Secret seed used to derive this tree's LM-OTS private keys.
    pub private_seed: Element<S>,
    /// Public identifier of this tree.
    #[zeroize(skip)]
    pub identifier: Iv<S>,
    /// Index of the next unused LM-OTS leaf.
    #[zeroize(skip)]
    pub next_leaf: u32,
}

impl<S: merkle::Scheme + LmsParameters> Clone for UpperSigningKey<S> {
    fn clone(&self) -> Self {
        Self {
            private_seed: self.private_seed.clone(),
            identifier: self.identifier.clone(),
            next_leaf: self.next_leaf,
        }
    }
}

impl<S: merkle::Scheme + LmsParameters> fmt::Debug for UpperSigningKey<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpperSigningKey")
            .field("identifier", &self.identifier)
            .field("next_leaf", &self.next_leaf)
            .finish_non_exhaustive()
    }
}

impl<S: merkle::Scheme + LmsParameters> UpperSigningKey<S> {
    fn generate(rng: &mut (impl TryCryptoRng + ?Sized)) -> Result<Self, Error> {
        let mut key = Self {
            private_seed: Element::<S>::default(),
            identifier: Iv::<S>::default(),
            next_leaf: 0,
        };
        rng.try_fill_bytes(&mut key.private_seed)
            .map_err(|_| Error::new())?;
        rng.try_fill_bytes(&mut key.identifier)
            .map_err(|_| Error::new())?;
        Ok(key)
    }

    fn has_unused_leaves(&self) -> bool {
        u64::from(self.next_leaf) < (1u64 << S::Height::USIZE)
    }
}

impl<S: merkle::Scheme + LmsParameters> UpperSigningKey<S> {
    fn sign_child<Child: merkle::Scheme + LmsParameters>(
        &mut self,
        child: &VerifyingKey<Child>,
        rng: &mut (impl TryCryptoRng + ?Sized),
    ) -> Result<(lms::Signature<S>, VerifyingKey<S>), Error> {
        let mut randomizer = Element::<S>::default();
        rng.try_fill_bytes(&mut randomizer)
            .map_err(|_| Error::new())?;
        let index = self.next_leaf;
        let mut scheme = S::inner_iv_init(S::Inner::new(), &self.identifier);
        scheme.layer(0);
        let (root, path) = root_and_path(&mut scheme, &self.private_seed, index);
        self.next_leaf += 1;
        let lms_typecode = Child::TYPECODE.to_be_bytes();
        let lmots_typecode = Child::Ots::TYPECODE.to_be_bytes();
        let public_key: [&[u8]; 4] = [
            &lms_typecode,
            &lmots_typecode,
            child.seed.as_slice(),
            child.root.as_slice(),
        ];
        let signature = lms::sign_lms(
            &mut scheme,
            &self.private_seed,
            &self.identifier,
            index,
            path,
            randomizer,
            &public_key,
        );
        Ok((
            signature,
            VerifyingKey {
                seed: self.identifier.clone(),
                root,
            },
        ))
    }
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
    pub signature: lms::Signature<H::Leaf>,
}

/// The signed public keys above a level, followed by the signed key for that level.
#[repr(C)]
#[derive(Debug, FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned)]
pub struct SignatureLink<Parent: Hypertree, Child: merkle::Scheme + LmsParameters> {
    /// The signed public keys from the root through the parent level.
    pub previous: Parent::SignedPublicKeys,
    /// The parent LMS signature over the child public key fields below.
    pub signature: lms::Signature<Parent::Leaf>,
    /// Child LMS algorithm typecode.
    pub lms_typecode: big_endian::U32,
    /// Child LM-OTS algorithm typecode.
    pub lmots_typecode: big_endian::U32,
    /// Child tree identifier.
    pub identifier: Iv<Child>,
    /// Child tree root.
    pub root: Element<Child>,
}

impl<Parent: Hypertree, Child: merkle::Scheme + LmsParameters> Clone
    for SignatureLink<Parent, Child>
{
    fn clone(&self) -> Self {
        Self {
            previous: self.previous.clone(),
            signature: self.signature.clone(),
            lms_typecode: self.lms_typecode,
            lmots_typecode: self.lmots_typecode,
            identifier: self.identifier.clone(),
            root: self.root.clone(),
        }
    }
}

impl<Parent: Hypertree, Child: merkle::Scheme + LmsParameters> SignatureLink<Parent, Child> {
    fn verify_chain(&self, root: VerifyingKey<Parent::Root>) -> Result<VerifyingKey<Child>, Error> {
        if self.lms_typecode.get() != Child::TYPECODE
            || self.lmots_typecode.get() != Child::Ots::TYPECODE
        {
            return Err(Error::new());
        }

        let parent = Parent::verify_signed_public_keys(root, &self.previous)?;
        // The parent signs the raw LMS public key in RFC 8554, Section 5.3.
        let child_key = [
            self.lms_typecode.as_bytes(),
            self.lmots_typecode.as_bytes(),
            self.identifier.as_slice(),
            self.root.as_slice(),
        ];
        parent.multipart_verify(&child_key, &self.signature)?;
        Ok(VerifyingKey {
            seed: self.identifier.clone(),
            root: self.root.clone(),
        })
    }
}

impl<S> MultipartVerifier<Signature<Hss<S>>> for VerifyingKey<Hss<S>>
where
    Hss<S>: Hypertree,
{
    fn multipart_verify(
        &self,
        message: &[&[u8]],
        signature: &Signature<Hss<S>>,
    ) -> Result<(), Error> {
        if signature.n.get() != Hss::<S>::N {
            return Err(Error::new());
        }

        let root = VerifyingKey {
            seed: self.seed.clone(),
            root: self.root.clone(),
        };
        let leaf = Hss::<S>::verify_signed_public_keys(root, &signature.signed_public_keys)?;
        leaf.multipart_verify(message, &signature.signature)
    }
}

impl<S> Verifier<Signature<Hss<S>>> for VerifyingKey<Hss<S>>
where
    Hss<S>: Hypertree,
{
    fn verify(&self, message: &[u8], signature: &Signature<Hss<S>>) -> Result<(), Error> {
        self.multipart_verify(&[message], signature)
    }
}
