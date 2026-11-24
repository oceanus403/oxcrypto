use password_hash::{PasswordVerifier, phc::PasswordHash};
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use scrypt::{Params, Scrypt, scrypt};

use super::support;

/// scrypt password hashing and key derivation.
#[pyclass(name = "SCRYPT", module = "oxcrypto.password.scrypt", frozen, eq)]
#[derive(PartialEq)]
pub(super) enum Variant {
    #[pyo3(name = "SCRYPT")]
    Scrypt,
}

#[pymethods]
impl Variant {
    /// Hash a password with a random salt and return an encoded string.
    fn hash(&self, password: &Bound<'_, PyBytes>) -> PyResult<String> {
        support::hash(password, Scrypt::new())
    }

    /// Verify a password using the salt and cost parameters in the encoded string.
    fn verify(&self, password: &Bound<'_, PyBytes>, encoded: &str) -> PyResult<bool> {
        let hash = PasswordHash::new(encoded).map_err(support::value_error)?;
        if hash.algorithm.as_str() != "scrypt" {
            return Ok(false);
        }
        support::verify(password, |bytes| {
            Scrypt::new().verify_password(bytes, &hash)
        })
    }

    /// Derive raw bytes using an explicit salt and cost parameters.
    #[pyo3(signature = (password, *, salt, log_n, r, p, length))]
    fn derive<'py>(
        &self,
        password: &Bound<'py, PyBytes>,
        salt: &Bound<'py, PyBytes>,
        log_n: u8,
        r: u32,
        p: u32,
        length: usize,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let params = Params::new(log_n, r, p).map_err(support::value_error)?;
        support::derive(password, salt, length, |password, salt, output| {
            scrypt(password, salt, &params, output)
        })
    }
}
