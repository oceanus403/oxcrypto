use password_hash::{PasswordVerifier, phc::PasswordHash};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use scrypt::{Params, Scrypt, mcf, scrypt};

use super::support;

/// RFC 7914 requires N > 1, which `scrypt` does not check.
fn params(log_n: u8, r: u32, p: u32) -> PyResult<Params> {
    if log_n == 0 {
        return Err(PyValueError::new_err("log_n must be at least 1"));
    }
    Params::new(log_n, r, p).map_err(support::value_error)
}

/// scrypt password hashing and key derivation.
#[pyclass(name = "SCRYPT", module = "oxcrypto.password.scrypt", frozen, eq)]
#[derive(PartialEq)]
pub(super) enum Variant {
    #[pyo3(name = "SCRYPT")]
    Scrypt,
}

#[pymethods]
impl Variant {
    /// Hash a password with a random salt and return a PHC (`$scrypt$`) or MCF (`$7$`) string.
    #[pyo3(signature = (
        password,
        *,
        log_n=Params::RECOMMENDED_LOG_N,
        r=Params::RECOMMENDED_R,
        p=Params::RECOMMENDED_P,
        format="phc",
    ))]
    fn hash(
        &self,
        password: &Bound<'_, PyBytes>,
        #[pyo3(from_py_with = crate::int::extract)] log_n: u8,
        #[pyo3(from_py_with = crate::int::extract)] r: u32,
        #[pyo3(from_py_with = crate::int::extract)] p: u32,
        format: &str,
    ) -> PyResult<String> {
        let params = params(log_n, r, p)?;
        let hasher = Scrypt::new_with_params(params);
        match format {
            "phc" => support::hash::<PasswordHash>(password, hasher),
            "mcf" => support::hash::<mcf::PasswordHash>(password, hasher),
            _ => Err(PyValueError::new_err("format must be \"phc\" or \"mcf\"")),
        }
    }

    /// Verify a password using the salt and cost parameters in the encoded string.
    fn verify(&self, password: &Bound<'_, PyBytes>, encoded: &str) -> PyResult<bool> {
        if encoded.starts_with("$7$") {
            let hash = mcf::PasswordHashRef::new(encoded).map_err(support::value_error)?;
            return support::verify(password, |bytes| Scrypt::new().verify_password(bytes, hash));
        }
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
        #[pyo3(from_py_with = crate::int::extract)] log_n: u8,
        #[pyo3(from_py_with = crate::int::extract)] r: u32,
        #[pyo3(from_py_with = crate::int::extract)] p: u32,
        #[pyo3(from_py_with = crate::int::extract)] length: usize,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let params = params(log_n, r, p)?;
        support::derive(password, salt, length, |password, salt, output| {
            scrypt(password, salt, &params, output)
        })
    }
}
