use bcrypt_pbkdf::bcrypt_pbkdf;
use pyo3::prelude::*;
use pyo3::types::PyBytes;

use super::support;

/// OpenBSD bcrypt password-based key derivation.
#[pyclass(
    name = "BCRYPT_PBKDF",
    module = "oxcrypto.password.bcrypt_pbkdf",
    frozen,
    eq
)]
#[derive(PartialEq)]
pub(super) enum Variant {
    #[pyo3(name = "BCRYPT_PBKDF")]
    BcryptPbkdf,
}

#[pymethods]
impl Variant {
    /// Derive raw bytes using an explicit salt and cost parameters.
    #[pyo3(signature = (password, *, salt, rounds, length))]
    fn derive<'py>(
        &self,
        password: &Bound<'py, PyBytes>,
        salt: &Bound<'py, PyBytes>,
        #[pyo3(from_py_with = crate::int::extract)] rounds: u32,
        #[pyo3(from_py_with = crate::int::extract)] length: usize,
    ) -> PyResult<Bound<'py, PyBytes>> {
        support::derive(password, salt, length, |password, salt, output| {
            bcrypt_pbkdf(password, salt, rounds, output)
        })
    }
}
