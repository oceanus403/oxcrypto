use bcrypt_pbkdf::bcrypt_pbkdf;
use pyo3::prelude::*;
use pyo3::types::PyBytes;

use super::support;
use crate::secret::SecretBytes;

/// OpenBSD bcrypt password-based key derivation.
#[pyclass(
    name = "BCRYPT_PBKDF",
    module = "oxcrypto.password.bcrypt_pbkdf",
    frozen,
    eq,
    hash
)]
#[derive(PartialEq, Eq, Hash)]
pub(super) enum Variant {
    #[pyo3(name = "BCRYPT_PBKDF")]
    BcryptPbkdf,
}

#[pymethods]
impl Variant {
    /// Derive raw bytes using an explicit salt and cost parameters.
    #[pyo3(signature = (password, /, *, salt, rounds, length))]
    fn derive<'py>(
        &self,
        password: &Bound<'py, PyBytes>,
        salt: &Bound<'py, PyBytes>,
        #[pyo3(from_py_with = crate::int::rounds)] rounds: u32,
        #[pyo3(from_py_with = crate::int::length)] length: usize,
    ) -> PyResult<Bound<'py, PyBytes>> {
        support::derive(password, salt, length, |password, salt, output| {
            bcrypt_pbkdf(password, salt, rounds, output)
        })
    }

    /// Derive a `SecretBytes` value using an explicit salt and cost parameters.
    #[pyo3(signature = (password, /, *, salt, rounds, length))]
    fn derive_secret(
        &self,
        password: &Bound<'_, PyBytes>,
        salt: &Bound<'_, PyBytes>,
        #[pyo3(from_py_with = crate::int::rounds)] rounds: u32,
        #[pyo3(from_py_with = crate::int::length)] length: usize,
    ) -> PyResult<SecretBytes> {
        support::derive_secret(password, salt, length, |password, salt, output| {
            bcrypt_pbkdf(password, salt, rounds, output)
        })
    }
}
