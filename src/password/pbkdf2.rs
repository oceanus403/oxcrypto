use password_hash::{PasswordVerifier, phc::PasswordHash};
use pbkdf2::{Algorithm, Params, Pbkdf2, pbkdf2_hmac};
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use sha2::{Sha256, Sha512};

use super::support;

/// PBKDF2 with HMAC-SHA-256 or HMAC-SHA-512.
#[pyclass(name = "PBKDF2", module = "oxcrypto.password.pbkdf2", frozen, eq)]
#[derive(PartialEq)]
pub(super) enum Variant {
    #[pyo3(name = "PBKDF2_SHA256")]
    Sha256,
    #[pyo3(name = "PBKDF2_SHA512")]
    Sha512,
}

#[pymethods]
impl Variant {
    /// Hash a password with a random salt and return an encoded string.
    fn hash(&self, password: &Bound<'_, PyBytes>) -> PyResult<String> {
        support::hash(
            password,
            Pbkdf2::new(self.algorithm(), Params::recommended_for(self.algorithm())),
        )
    }

    /// Verify a password using the salt and cost parameters in the encoded string.
    fn verify(&self, password: &Bound<'_, PyBytes>, encoded: &str) -> PyResult<bool> {
        let hash = PasswordHash::new(encoded).map_err(support::value_error)?;
        if hash.algorithm.as_str() != self.algorithm().to_str() {
            return Ok(false);
        }
        support::verify(password, |bytes| {
            Pbkdf2::default().verify_password(bytes, &hash)
        })
    }

    /// Derive raw bytes using an explicit salt and cost parameters.
    #[pyo3(signature = (password, *, salt, rounds, length))]
    fn derive<'py>(
        &self,
        password: &Bound<'py, PyBytes>,
        salt: &Bound<'py, PyBytes>,
        rounds: std::num::NonZeroU32,
        length: usize,
    ) -> PyResult<Bound<'py, PyBytes>> {
        support::derive(password, salt, length, |password, salt, output| {
            match self {
                Self::Sha256 => pbkdf2_hmac::<Sha256>(password, salt, rounds.get(), output),
                Self::Sha512 => pbkdf2_hmac::<Sha512>(password, salt, rounds.get(), output),
            }
            Ok::<(), std::convert::Infallible>(())
        })
    }
}

impl Variant {
    fn algorithm(&self) -> Algorithm {
        match self {
            Self::Sha256 => Algorithm::Pbkdf2Sha256,
            Self::Sha512 => Algorithm::Pbkdf2Sha512,
        }
    }
}
