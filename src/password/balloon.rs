use balloon_hash::{Algorithm, Balloon, Params};
use password_hash::{PasswordVerifier, phc::PasswordHash};
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use sha2::Sha256;

use super::support;

/// Balloon password hashing with SHA-256.
#[pyclass(name = "BALLOON", module = "oxcrypto.password.balloon", frozen, eq)]
#[derive(PartialEq)]
pub(super) enum Variant {
    #[pyo3(name = "BALLOON")]
    Balloon,
    #[pyo3(name = "BALLOON_M")]
    BalloonM,
}

#[pymethods]
impl Variant {
    /// Hash a password with a random salt and return an encoded string.
    fn hash(&self, password: &Bound<'_, PyBytes>) -> PyResult<String> {
        support::hash(
            password,
            Balloon::<Sha256>::new(self.algorithm(), Params::default(), None),
        )
    }

    /// Verify a password using the salt and cost parameters in the encoded string.
    fn verify(&self, password: &Bound<'_, PyBytes>, encoded: &str) -> PyResult<bool> {
        let hash = PasswordHash::new(encoded).map_err(support::value_error)?;
        if hash.algorithm != self.algorithm().ident() {
            return Ok(false);
        }
        support::verify(password, |bytes| {
            Balloon::<Sha256>::default().verify_password(bytes, &hash)
        })
    }

    /// Derive raw bytes using an explicit salt and cost parameters.
    #[pyo3(signature = (password, *, salt, space_cost, time_cost, parallelism))]
    fn derive<'py>(
        &self,
        password: &Bound<'py, PyBytes>,
        salt: &Bound<'py, PyBytes>,
        space_cost: u32,
        time_cost: u32,
        parallelism: u32,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let params =
            Params::new(space_cost, time_cost, parallelism).map_err(support::value_error)?;
        let hasher = Balloon::<Sha256>::new(self.algorithm(), params, None);
        support::derive(password, salt, 32, |password, salt, output| {
            hasher.hash_password_into(password, salt, output)
        })
    }
}

impl Variant {
    fn algorithm(&self) -> Algorithm {
        match self {
            Self::Balloon => Algorithm::Balloon,
            Self::BalloonM => Algorithm::BalloonM,
        }
    }
}
