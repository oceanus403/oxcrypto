use pyo3::prelude::*;
use pyo3::types::PyBytes;
use vsss_rs::Gf256;
use zeroize::Zeroizing;

use super::{error, rng};

/// Shamir secret sharing.
#[pyclass(
    name = "SHAMIR",
    module = "oxcrypto.secret_sharing.shamir",
    frozen,
    eq,
    hash
)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Shamir {
    #[pyo3(name = "GF256")]
    Gf256,
}

#[pymethods]
impl Shamir {
    /// Split `secret` into `shares` byte shares, any `threshold` of which recover it.
    #[pyo3(signature = (secret, /, *, threshold, shares))]
    fn split<'py>(
        &self,
        py: Python<'py>,
        secret: &[u8],
        #[pyo3(from_py_with = crate::int::threshold)] threshold: usize,
        #[pyo3(from_py_with = crate::int::shares)] shares: usize,
    ) -> PyResult<Vec<Bound<'py, PyBytes>>> {
        let split = Gf256::split_bytes(threshold, shares, secret, rng()).map_err(error)?;
        Ok(split
            .into_iter()
            .map(|share| PyBytes::new(py, &Zeroizing::new(share)))
            .collect())
    }

    /// Recover the secret from at least `threshold` distinct shares.
    #[pyo3(signature = (shares, /))]
    fn combine<'py>(&self, py: Python<'py>, shares: Vec<Vec<u8>>) -> PyResult<Bound<'py, PyBytes>> {
        let shares = Zeroizing::new(shares);
        let secret = Zeroizing::new(Gf256::combine_bytes(&*shares).map_err(error)?);
        Ok(PyBytes::new(py, &secret))
    }

    fn __repr__(&self) -> &'static str {
        "SHAMIR.GF256"
    }
}
