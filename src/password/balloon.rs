use balloon_hash::{Algorithm, Balloon, Params};
use digest::Digest;
use password_hash::{PasswordVerifier, phc::PasswordHash};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use sha2::{Sha256, Sha384, Sha512};
use sha3::{Sha3_256, Sha3_384, Sha3_512};

use super::support;
use crate::secret::SecretBytes;

/// Runs `$body` with `$digest` bound to the hash named by the `digest` option.
macro_rules! with_digest {
    ($name:expr, $digest:ident => $body:expr) => {
        match $name {
            "sha256" => {
                type $digest = Sha256;
                $body
            }
            "sha384" => {
                type $digest = Sha384;
                $body
            }
            "sha512" => {
                type $digest = Sha512;
                $body
            }
            "sha3-256" => {
                type $digest = Sha3_256;
                $body
            }
            "sha3-384" => {
                type $digest = Sha3_384;
                $body
            }
            "sha3-512" => {
                type $digest = Sha3_512;
                $body
            }
            _ => Err(PyValueError::new_err(
                "digest must be \"sha256\", \"sha384\", \"sha512\", \"sha3-256\", \"sha3-384\" or \"sha3-512\"",
            )),
        }
    };
}

/// Balloon password hashing over SHA-2 or SHA-3.
#[pyclass(
    name = "BALLOON",
    module = "oxcrypto.password.balloon",
    frozen,
    eq,
    hash
)]
#[derive(PartialEq, Eq, Hash)]
pub(super) enum Variant {
    #[pyo3(name = "BALLOON")]
    Balloon,
    #[pyo3(name = "BALLOON_M")]
    BalloonM,
}

#[pymethods]
impl Variant {
    /// Hash a password with a random salt and return an encoded string.
    #[pyo3(signature = (
        password,
        /,
        *,
        space_cost=Params::DEFAULT_S_COST,
        time_cost=Params::DEFAULT_T_COST,
        parallelism=Params::DEFAULT_P_COST,
        digest="sha256",
    ))]
    fn hash(
        &self,
        password: &Bound<'_, PyBytes>,
        #[pyo3(from_py_with = crate::int::space_cost)] space_cost: u32,
        #[pyo3(from_py_with = crate::int::time_cost)] time_cost: u32,
        #[pyo3(from_py_with = crate::int::parallelism)] parallelism: u32,
        digest: &str,
    ) -> PyResult<String> {
        let params =
            Params::new(space_cost, time_cost, parallelism).map_err(support::value_error)?;
        with_digest!(digest, D => support::hash(
            password,
            Balloon::<D>::new(self.algorithm(), params, None),
        ))
    }

    /// Verify a password using the salt and cost parameters in the encoded string.
    ///
    /// The digest is not part of the PHC string, so pass the one used by `hash`.
    #[pyo3(signature = (password, encoded, /, *, digest="sha256"))]
    fn verify(&self, password: &Bound<'_, PyBytes>, encoded: &str, digest: &str) -> PyResult<bool> {
        let Ok(hash) = PasswordHash::new(encoded) else {
            return Ok(false);
        };
        if hash.algorithm != self.algorithm().ident() {
            return Ok(false);
        }
        with_digest!(digest, D => support::verify(password, |bytes| {
            Balloon::<D>::default().verify_password(bytes, &hash)
        }))
    }

    /// Derive one digest-sized output using an explicit salt and cost parameters.
    #[pyo3(signature = (password, /, *, salt, space_cost, time_cost, parallelism, digest="sha256"))]
    fn derive<'py>(
        &self,
        password: &Bound<'py, PyBytes>,
        salt: &Bound<'py, PyBytes>,
        #[pyo3(from_py_with = crate::int::space_cost)] space_cost: u32,
        #[pyo3(from_py_with = crate::int::time_cost)] time_cost: u32,
        #[pyo3(from_py_with = crate::int::parallelism)] parallelism: u32,
        digest: &str,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let params =
            Params::new(space_cost, time_cost, parallelism).map_err(support::value_error)?;
        with_digest!(digest, D => {
            let hasher = Balloon::<D>::new(self.algorithm(), params, None);
            support::derive(password, salt, <D as Digest>::output_size(), |password, salt, output| {
                hasher.hash_password_into(password, salt, output)
            })
        })
    }

    /// Derive one digest-sized `SecretBytes` value using an explicit salt and cost parameters.
    #[pyo3(signature = (password, /, *, salt, space_cost, time_cost, parallelism, digest="sha256"))]
    fn derive_secret(
        &self,
        password: &Bound<'_, PyBytes>,
        salt: &Bound<'_, PyBytes>,
        #[pyo3(from_py_with = crate::int::space_cost)] space_cost: u32,
        #[pyo3(from_py_with = crate::int::time_cost)] time_cost: u32,
        #[pyo3(from_py_with = crate::int::parallelism)] parallelism: u32,
        digest: &str,
    ) -> PyResult<SecretBytes> {
        let params =
            Params::new(space_cost, time_cost, parallelism).map_err(support::value_error)?;
        with_digest!(digest, D => {
            let hasher = Balloon::<D>::new(self.algorithm(), params, None);
            support::derive_secret(password, salt, <D as Digest>::output_size(), |password, salt, output| {
                hasher.hash_password_into(password, salt, output)
            })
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
