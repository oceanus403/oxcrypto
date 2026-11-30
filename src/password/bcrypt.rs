use ::bcrypt::{DEFAULT_COST, HashParts, Version};
use pyo3::prelude::*;
use pyo3::types::PyBytes;

use super::support;

/// bcrypt for OpenBSD-compatible `$2a$`, `$2b$` and `$2y$` password records.
#[pyclass(name = "BCRYPT", module = "oxcrypto.password.bcrypt", frozen, eq, hash)]
#[derive(PartialEq, Eq, Hash)]
pub(super) enum Variant {
    #[pyo3(name = "BCRYPT_2A")]
    TwoA,
    #[pyo3(name = "BCRYPT_2B")]
    TwoB,
    #[pyo3(name = "BCRYPT_2Y")]
    TwoY,
}

#[pymethods]
impl Variant {
    /// Hash a password with a random salt and return an encoded string.
    #[pyo3(signature = (password, /, *, cost=DEFAULT_COST))]
    fn hash(
        &self,
        password: &Bound<'_, PyBytes>,
        #[pyo3(from_py_with = crate::int::cost)] cost: u32,
    ) -> PyResult<String> {
        let bytes = password.as_bytes();
        let parts = password
            .py()
            .detach(|| ::bcrypt::hash_with_result(bytes, cost))
            .map_err(support::value_error)?;
        Ok(parts.format_for_version(self.version()))
    }

    /// Verify a password using the salt and cost in the encoded string.
    #[pyo3(signature = (password, encoded, /))]
    fn verify(&self, password: &Bound<'_, PyBytes>, encoded: &str) -> PyResult<bool> {
        if encoded.parse::<HashParts>().is_err() {
            return Ok(false);
        }
        if encoded.get(1..3) != Some(self.version().to_string().as_str()) {
            return Ok(false);
        }
        let bytes = password.as_bytes();
        match password.py().detach(|| ::bcrypt::verify(bytes, encoded)) {
            Ok(matches) => Ok(matches),
            Err(
                ::bcrypt::BcryptError::InvalidHash(_) | ::bcrypt::BcryptError::CostNotAllowed(_),
            ) => Ok(false),
            Err(error) => Err(support::value_error(error)),
        }
    }
}

impl Variant {
    fn version(&self) -> Version {
        match self {
            Self::TwoA => Version::TwoA,
            Self::TwoB => Version::TwoB,
            Self::TwoY => Version::TwoY,
        }
    }
}
