//! go-ethereum's argument checks, which alloy's decoder skips: a `uint64` or
//! `int32` must fit its type and a `bool` must be 0 or 1. Addresses and
//! other words are read as go-ethereum reads them, without checks.

use alloy_sol_types::abi::token::{DynSeqToken, WordToken};
use alloy_sol_types::sol_data::{self, Array, Bool, Int, Uint};
use alloy_sol_types::SolType;

use super::types::{ParamChange, UpgradePlan, WeightedVoteOption};

pub trait Strict: SolType {
    fn check(token: &Self::Token<'_>) -> Result<(), &'static str>;
}

fn uint64(word: &WordToken) -> Result<(), &'static str> {
    match word.0[..24].iter().all(|&b| b == 0) {
        true => Ok(()),
        false => Err("abi: improperly encoded uint64 value"),
    }
}

impl Strict for Uint<64> {
    fn check(token: &WordToken) -> Result<(), &'static str> {
        uint64(token)
    }
}

impl Strict for Int<32> {
    fn check(token: &WordToken) -> Result<(), &'static str> {
        let fill = if token.0[28] & 0x80 == 0 { 0 } else { 0xff };
        match token.0[..28].iter().all(|&b| b == fill) {
            true => Ok(()),
            false => Err("abi: improperly encoded int32 value"),
        }
    }
}

impl Strict for Bool {
    fn check(token: &WordToken) -> Result<(), &'static str> {
        match token.0[..31].iter().all(|&b| b == 0) && token.0[31] <= 1 {
            true => Ok(()),
            false => Err("abi: improperly encoded boolean value"),
        }
    }
}

macro_rules! unchecked {
    ($($ty:ty),*) => {$(
        impl Strict for $ty {
            fn check(_: &Self::Token<'_>) -> Result<(), &'static str> {
                Ok(())
            }
        }
    )*};
}

unchecked!(
    Uint<256>,
    sol_data::Address,
    sol_data::Bytes,
    ParamChange,
    ()
);

impl<T: Strict> Strict for Array<T> {
    fn check(token: &DynSeqToken<T::Token<'_>>) -> Result<(), &'static str> {
        token.0.iter().try_for_each(T::check)
    }
}

impl Strict for WeightedVoteOption {
    fn check(token: &Self::Token<'_>) -> Result<(), &'static str> {
        Int::<32>::check(&token.0)
    }
}

impl Strict for UpgradePlan {
    fn check(token: &Self::Token<'_>) -> Result<(), &'static str> {
        uint64(&token.1)
    }
}

macro_rules! tuple {
    ($($ty:ident $i:tt),*) => {
        impl<$($ty: Strict),*> Strict for ($($ty,)*) {
            fn check(token: &Self::Token<'_>) -> Result<(), &'static str> {
                $($ty::check(&token.$i)?;)*
                Ok(())
            }
        }
    };
}

tuple!(A 0);
tuple!(A 0, B 1);
tuple!(A 0, B 1, C 2);
tuple!(A 0, B 1, C 2, D 3);
#[cfg(feature = "zero-downtime-upgrades")]
tuple!(A 0, B 1, C 2, D 3, E 4, F 5, G 6);
