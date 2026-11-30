use mcf::PasswordHashRef;
use password_hash::PasswordVerifier;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use sha_crypt::{Algorithm, Params, ShaCrypt};

use super::support;

/// SHA-crypt for compatible Unix password records.
#[pyclass(
    name = "SHA_CRYPT",
    module = "oxcrypto.password.sha_crypt",
    frozen,
    eq,
    hash
)]
#[derive(PartialEq, Eq, Hash)]
pub(super) enum Variant {
    #[pyo3(name = "SHA256_CRYPT")]
    Sha256,
    #[pyo3(name = "SHA512_CRYPT")]
    Sha512,
}

#[pymethods]
impl Variant {
    /// Hash a password with a random salt and return an encoded string.
    #[pyo3(signature = (password, /, *, rounds=Params::RECOMMENDED_ROUNDS))]
    fn hash(
        &self,
        password: &Bound<'_, PyBytes>,
        #[pyo3(from_py_with = crate::int::rounds)] rounds: u32,
    ) -> PyResult<String> {
        let params = Params::new(rounds).map_err(support::value_error)?;
        support::hash(password, ShaCrypt::new(self.algorithm(), params))
    }

    /// Verify a password using the salt and cost parameters in the encoded string.
    #[pyo3(signature = (password, encoded, /))]
    fn verify(&self, password: &Bound<'_, PyBytes>, encoded: &str) -> PyResult<bool> {
        let Ok(hash) = PasswordHashRef::new(encoded) else {
            return Ok(false);
        };
        if hash.id() != self.algorithm().to_str() {
            return Ok(false);
        }
        support::verify(password, |bytes| {
            ShaCrypt::default().verify_password(bytes, hash)
        })
    }
}

impl Variant {
    fn algorithm(&self) -> Algorithm {
        match self {
            Self::Sha256 => Algorithm::Sha256Crypt,
            Self::Sha512 => Algorithm::Sha512Crypt,
        }
    }
}
