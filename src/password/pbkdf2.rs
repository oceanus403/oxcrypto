use password_hash::{PasswordVerifier, phc::PasswordHash};
use pbkdf2::hmac::SimpleHmac;
use pbkdf2::{Algorithm, Params, Pbkdf2, pbkdf2, pbkdf2_hmac};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use sha1::Sha1;
use sha2::{Sha224, Sha256, Sha384, Sha512, Sha512_224, Sha512_256};
use sha3::{Sha3_224, Sha3_256, Sha3_384, Sha3_512};

use super::support;
use crate::secret::SecretBytes;

/// PBKDF2 with HMAC over SHA-1, SHA-2 or SHA-3.
#[pyclass(name = "PBKDF2", module = "oxcrypto.password.pbkdf2", frozen, eq, hash)]
#[derive(PartialEq, Eq, Hash)]
pub(super) enum Variant {
    #[pyo3(name = "PBKDF2_SHA1")]
    Sha1,
    #[pyo3(name = "PBKDF2_SHA224")]
    Sha224,
    #[pyo3(name = "PBKDF2_SHA256")]
    Sha256,
    #[pyo3(name = "PBKDF2_SHA384")]
    Sha384,
    #[pyo3(name = "PBKDF2_SHA512")]
    Sha512,
    #[pyo3(name = "PBKDF2_SHA512_224")]
    Sha512_224,
    #[pyo3(name = "PBKDF2_SHA512_256")]
    Sha512_256,
    #[pyo3(name = "PBKDF2_SHA3_224")]
    Sha3_224,
    #[pyo3(name = "PBKDF2_SHA3_256")]
    Sha3_256,
    #[pyo3(name = "PBKDF2_SHA3_384")]
    Sha3_384,
    #[pyo3(name = "PBKDF2_SHA3_512")]
    Sha3_512,
}

#[pymethods]
impl Variant {
    /// Hash a password with a random salt and return a PHC string.
    ///
    /// The PHC format is only defined for PBKDF2_SHA256 and PBKDF2_SHA512.
    #[pyo3(signature = (password, /, *, rounds=None))]
    fn hash(
        &self,
        password: &Bound<'_, PyBytes>,
        #[pyo3(from_py_with = crate::int::rounds)] rounds: Option<u32>,
    ) -> PyResult<String> {
        let algorithm = self.algorithm().ok_or_else(|| {
            PyValueError::new_err(
                "PHC records are only defined for PBKDF2_SHA256 and PBKDF2_SHA512",
            )
        })?;
        let params = match rounds {
            Some(rounds) => Params::new(rounds).map_err(support::value_error)?,
            None => Params::recommended_for(algorithm),
        };
        support::hash(password, Pbkdf2::new(algorithm, params))
    }

    /// Verify a password using the salt and cost parameters in the encoded string.
    #[pyo3(signature = (password, encoded, /))]
    fn verify(&self, password: &Bound<'_, PyBytes>, encoded: &str) -> PyResult<bool> {
        let Ok(hash) = PasswordHash::new(encoded) else {
            return Ok(false);
        };
        if Some(hash.algorithm.as_str()) != self.algorithm().map(Algorithm::to_str) {
            return Ok(false);
        }
        support::verify(password, |bytes| {
            Pbkdf2::default().verify_password(bytes, &hash)
        })
    }

    /// Derive raw bytes using an explicit salt and cost parameters.
    #[pyo3(signature = (password, /, *, salt, rounds, length))]
    fn derive<'py>(
        &self,
        password: &Bound<'py, PyBytes>,
        salt: &Bound<'py, PyBytes>,
        #[pyo3(from_py_with = crate::int::rounds)] rounds: std::num::NonZeroU32,
        #[pyo3(from_py_with = crate::int::length)] length: usize,
    ) -> PyResult<Bound<'py, PyBytes>> {
        support::derive(password, salt, length, |password, salt, output| {
            self.derive_into(password, salt, rounds.get(), output)
        })
    }

    /// Derive a `SecretBytes` value using an explicit salt and cost parameters.
    #[pyo3(signature = (password, /, *, salt, rounds, length))]
    fn derive_secret(
        &self,
        password: &Bound<'_, PyBytes>,
        salt: &Bound<'_, PyBytes>,
        #[pyo3(from_py_with = crate::int::rounds)] rounds: std::num::NonZeroU32,
        #[pyo3(from_py_with = crate::int::length)] length: usize,
    ) -> PyResult<SecretBytes> {
        support::derive_secret(password, salt, length, |password, salt, output| {
            self.derive_into(password, salt, rounds.get(), output)
        })
    }
}

impl Variant {
    fn derive_into(
        &self,
        password: &[u8],
        salt: &[u8],
        rounds: u32,
        output: &mut [u8],
    ) -> Result<(), pbkdf2::hmac::digest::InvalidLength> {
        match self {
            Self::Sha1 => pbkdf2_hmac::<Sha1>(password, salt, rounds, output),
            Self::Sha224 => pbkdf2_hmac::<Sha224>(password, salt, rounds, output),
            Self::Sha256 => pbkdf2_hmac::<Sha256>(password, salt, rounds, output),
            Self::Sha384 => pbkdf2_hmac::<Sha384>(password, salt, rounds, output),
            Self::Sha512 => pbkdf2_hmac::<Sha512>(password, salt, rounds, output),
            Self::Sha512_224 => pbkdf2_hmac::<Sha512_224>(password, salt, rounds, output),
            Self::Sha512_256 => pbkdf2_hmac::<Sha512_256>(password, salt, rounds, output),
            Self::Sha3_224 => {
                return pbkdf2::<SimpleHmac<Sha3_224>>(password, salt, rounds, output);
            }
            Self::Sha3_256 => {
                return pbkdf2::<SimpleHmac<Sha3_256>>(password, salt, rounds, output);
            }
            Self::Sha3_384 => {
                return pbkdf2::<SimpleHmac<Sha3_384>>(password, salt, rounds, output);
            }
            Self::Sha3_512 => {
                return pbkdf2::<SimpleHmac<Sha3_512>>(password, salt, rounds, output);
            }
        }
        Ok(())
    }

    fn algorithm(&self) -> Option<Algorithm> {
        match self {
            Self::Sha256 => Some(Algorithm::Pbkdf2Sha256),
            Self::Sha512 => Some(Algorithm::Pbkdf2Sha512),
            _ => None,
        }
    }
}
