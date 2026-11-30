use password_hash::PasswordVerifier;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use yescrypt::{Mode, Params, Yescrypt};

use super::support;
use crate::secret::SecretBytes;

/// yescrypt password hashing and key derivation.
#[pyclass(
    name = "YESCRYPT",
    module = "oxcrypto.password.yescrypt",
    frozen,
    eq,
    hash
)]
#[derive(PartialEq, Eq, Hash)]
pub(super) enum Variant {
    #[pyo3(name = "YESCRYPT")]
    Yescrypt,
}

#[pymethods]
impl Variant {
    /// Hash a password with a random salt and return an encoded string.
    #[pyo3(signature = (password, /, *, n=4096, r=32, p=1, mode="rw"))]
    fn hash(
        &self,
        password: &Bound<'_, PyBytes>,
        #[pyo3(from_py_with = crate::int::n)] n: u64,
        #[pyo3(from_py_with = crate::int::r)] r: u32,
        #[pyo3(from_py_with = crate::int::p)] p: u32,
        mode: &str,
    ) -> PyResult<String> {
        let params = params(mode, n, r, p)?;
        support::hash(password, Yescrypt::from(params))
    }

    /// Verify a password using the salt and cost parameters in the encoded string.
    #[pyo3(signature = (password, encoded, /))]
    fn verify(&self, password: &Bound<'_, PyBytes>, encoded: &str) -> PyResult<bool> {
        support::verify(password, |bytes| {
            Yescrypt::default().verify_password(bytes, encoded)
        })
    }

    /// Derive raw bytes using an explicit salt and cost parameters.
    #[pyo3(signature = (password, /, *, salt, n, r, p, length, mode="rw"))]
    #[allow(clippy::too_many_arguments)]
    fn derive<'py>(
        &self,
        password: &Bound<'py, PyBytes>,
        salt: &Bound<'py, PyBytes>,
        #[pyo3(from_py_with = crate::int::n)] n: u64,
        #[pyo3(from_py_with = crate::int::r)] r: u32,
        #[pyo3(from_py_with = crate::int::p)] p: u32,
        #[pyo3(from_py_with = crate::int::length)] length: usize,
        mode: &str,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let params = params(mode, n, r, p)?;
        support::derive(password, salt, length, |password, salt, output| {
            yescrypt::yescrypt(password, salt, &params, output)
        })
    }

    /// Derive a `SecretBytes` value using an explicit salt and cost parameters.
    #[pyo3(signature = (password, /, *, salt, n, r, p, length, mode="rw"))]
    #[allow(clippy::too_many_arguments)]
    fn derive_secret(
        &self,
        password: &Bound<'_, PyBytes>,
        salt: &Bound<'_, PyBytes>,
        #[pyo3(from_py_with = crate::int::n)] n: u64,
        #[pyo3(from_py_with = crate::int::r)] r: u32,
        #[pyo3(from_py_with = crate::int::p)] p: u32,
        #[pyo3(from_py_with = crate::int::length)] length: usize,
        mode: &str,
    ) -> PyResult<SecretBytes> {
        let params = params(mode, n, r, p)?;
        support::derive_secret(password, salt, length, |password, salt, output| {
            yescrypt::yescrypt(password, salt, &params, output)
        })
    }
}

fn params(mode: &str, n: u64, r: u32, p: u32) -> PyResult<Params> {
    // yescrypt 0.1.0 divides by `p` in read-write mode before validating it.
    if p == 0 {
        return Err(PyValueError::new_err("p must be at least 1"));
    }
    let mode = match mode {
        "classic" => Mode::Classic,
        "worm" => Mode::Worm,
        "rw" => Mode::Rw,
        _ => {
            return Err(PyValueError::new_err(
                "mode must be \"classic\", \"worm\" or \"rw\"",
            ));
        }
    };
    Params::new(mode, n, r, p).map_err(support::value_error)
}
