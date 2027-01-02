//! Internal RNG plumbing for the XML Encryption convenience APIs.
//!
//! The public `*_with_rng` entry points accept any
//! [`rsa::rand_core::TryCryptoRng`] (the `rand_core` 0.10 trait shared by
//! `rsa` and `ml-kem`); the convenience entry points use the operating
//! system RNG through `getrandom`.

use std::fmt;

use rsa::rand_core::{TryCryptoRng, TryRng};

use super::{EncryptionError, EncryptionResult};

#[derive(Debug)]
pub(crate) struct RngError(pub(crate) String);

impl fmt::Display for RngError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for RngError {}

/// Operating-system randomness source implementing the `rand_core` 0.10
/// traits used by the crate's asymmetric dependencies.
pub(crate) struct OsRng;

impl TryRng for OsRng {
    type Error = RngError;

    fn try_next_u32(&mut self) -> Result<u32, RngError> {
        let mut bytes = [0u8; 4];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u32::from_ne_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, RngError> {
        let mut bytes = [0u8; 8];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u64::from_ne_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), RngError> {
        getrandom::fill(dst).map_err(|err| RngError(format!("operating system RNG failed: {err}")))
    }
}

impl TryCryptoRng for OsRng {}

/// Fills `dst` from `rng`, mapping RNG failures to a typed encryption
/// error.
pub(crate) fn fill_bytes<R: TryCryptoRng + ?Sized>(
    rng: &mut R,
    dst: &mut [u8],
) -> EncryptionResult<()> {
    rng.try_fill_bytes(dst).map_err(|err| {
        EncryptionError::Encryption(format!("random number generator failed: {err}"))
    })
}

/// Returns `len` random bytes drawn from `rng`.
pub(crate) fn random_bytes<R: TryCryptoRng + ?Sized>(
    rng: &mut R,
    len: usize,
) -> EncryptionResult<Vec<u8>> {
    let mut out = vec![0u8; len];
    fill_bytes(rng, &mut out)?;
    Ok(out)
}
