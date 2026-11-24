#![no_std]

//! Leighton-Micali signatures (LMS) as specified in RFC 8554 and RFC 9858.
//!
//! The [`ots`] module implement the LM-OTS one-time signature scheme.
//! The [`lms`] module implements the LMS merkle tree signature scheme, which uses LM-OTS for its
//! leaves.
//! The [`hss`] module implements the HSS hierarchical signature system, which stacks layers of LMS
//! schemes.

#[cfg(test)]
extern crate std;

use digest::{
    XofFixedWrapper,
    consts::{U24, U32},
};

pub mod hss;
pub mod lms;
pub mod ots;

type Sha256_192 = hbss::TruncateWrapper<sha2::Sha256, U24>;
type Shake256_256 = XofFixedWrapper<shake::Shake256, U32>;
type Shake256_192 = XofFixedWrapper<shake::Shake256, U24>;

#[cfg(test)]
mod tests;

/// Algorithms with a typecode assigned by RFC 8554 or RFC 9858.
pub trait TypeCode {
    /// The algorithm's assigned typecode.
    const TYPECODE: u32;
}
