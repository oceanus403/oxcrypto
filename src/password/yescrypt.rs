use password_hash::PasswordVerifier;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use yescrypt::{Mode, Params, Yescrypt};

use super::support;

/// yescrypt password hashing and key derivation.
#[pyclass(name = "YESCRYPT", module = "oxcrypto.password.yescrypt", frozen, eq)]
#[derive(PartialEq)]
pub(super) enum Variant {
    #[pyo3(name = "YESCRYPT")]
    Yescrypt,
}

#[pymethods]
impl Variant {
    /// Hash a password with a random salt and return an encoded string.
    fn hash(&self, password: &Bound<'_, PyBytes>) -> PyResult<String> {
        support::hash(password, Yescrypt::default())
    }

    /// Verify a password using the salt and cost parameters in the encoded string.
    fn verify(&self, password: &Bound<'_, PyBytes>, encoded: &str) -> PyResult<bool> {
        support::verify(password, |bytes| {
            Yescrypt::default().verify_password(bytes, encoded)
        })
    }

    /// Derive raw bytes using an explicit salt and cost parameters.
    #[pyo3(signature = (password, *, salt, n, r, p, length))]
    fn derive<'py>(
        &self,
        password: &Bound<'py, PyBytes>,
        salt: &Bound<'py, PyBytes>,
        n: u64,
        r: u32,
        p: u32,
        length: usize,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let params = Params::new(Mode::Rw, n, r, p).map_err(support::value_error)?;
        support::derive(password, salt, length, |password, salt, output| {
            yescrypt::yescrypt(password, salt, &params, output)
        })
    }
}
