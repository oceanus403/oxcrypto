use password_auth::{VerifyError, generate_hash, is_hash_obsolete, verify_password};
use pyo3::prelude::*;
use pyo3::types::PyBytes;

use super::support;

/// Multi-algorithm PHC password records from the `password-auth` crate.
#[pyclass(
    name = "PASSWORD_AUTH",
    module = "oxcrypto.password.password_auth",
    frozen,
    eq
)]
#[derive(PartialEq)]
pub(super) enum Variant {
    #[pyo3(name = "PASSWORD_AUTH")]
    PasswordAuth,
}

#[pymethods]
impl Variant {
    /// Hash a password with the recommended algorithm and parameters.
    fn hash(&self, password: &Bound<'_, PyBytes>) -> String {
        let bytes = password.as_bytes();
        password.py().detach(|| generate_hash(bytes))
    }

    /// Verify a password against an Argon2, PBKDF2 or scrypt PHC string.
    fn verify(&self, password: &Bound<'_, PyBytes>, encoded: &str) -> PyResult<bool> {
        let bytes = password.as_bytes();
        match password.py().detach(|| verify_password(bytes, encoded)) {
            Ok(()) => Ok(true),
            Err(VerifyError::PasswordInvalid) => Ok(false),
            Err(error) => Err(support::value_error(error)),
        }
    }

    /// Return whether a PHC string should be replaced by a fresh `hash`.
    fn needs_rehash(&self, encoded: &str) -> PyResult<bool> {
        is_hash_obsolete(encoded).map_err(support::value_error)
    }
}
