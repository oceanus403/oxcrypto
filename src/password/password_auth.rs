use argon2::password_hash::phc::PasswordHash;
use password_auth::{VerifyError, generate_hash, is_hash_obsolete, verify_password};
use pyo3::prelude::*;
use pyo3::types::PyBytes;

use super::support;

/// Multi-algorithm PHC password records from the `password-auth` crate.
#[pyclass(
    name = "PASSWORD_AUTH",
    module = "oxcrypto.password.password_auth",
    frozen,
    eq,
    hash
)]
#[derive(PartialEq, Eq, Hash)]
pub(super) enum Variant {
    #[pyo3(name = "PASSWORD_AUTH")]
    PasswordAuth,
}

#[pymethods]
impl Variant {
    /// Hash a password with the recommended algorithm and parameters.
    #[pyo3(signature = (password, /))]
    fn hash(&self, password: &Bound<'_, PyBytes>) -> String {
        let bytes = password.as_bytes();
        password.py().detach(|| generate_hash(bytes))
    }

    /// Verify a password against an Argon2, PBKDF2 or scrypt PHC string.
    #[pyo3(signature = (password, encoded, /))]
    fn verify(&self, password: &Bound<'_, PyBytes>, encoded: &str) -> PyResult<bool> {
        let bytes = password.as_bytes();
        match password.py().detach(|| verify_password(bytes, encoded)) {
            Ok(()) => Ok(true),
            Err(VerifyError::PasswordInvalid | VerifyError::Parse(_)) => Ok(false),
        }
    }

    /// Return whether a PHC string should be replaced by a fresh `hash`.
    #[pyo3(signature = (encoded, /))]
    fn needs_rehash(&self, encoded: &str) -> PyResult<bool> {
        let obsolete = is_hash_obsolete(encoded).map_err(support::value_error)?;
        // `password-auth` ignores the Argon2 version; records without `v=` are 0x10.
        let old_argon2 = PasswordHash::new(encoded).is_ok_and(|hash| {
            hash.algorithm.as_str().starts_with("argon2") && hash.version != Some(0x13)
        });
        Ok(obsolete || old_argon2)
    }
}
