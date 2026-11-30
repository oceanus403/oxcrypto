use pw_hash::{bsdi_crypt, md5_crypt, unix_crypt};
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use subtle::ConstantTimeEq;

/// Verify-only legacy Unix crypt records. These formats are insecure.
#[pyclass(
    name = "LEGACY_CRYPT",
    module = "oxcrypto.password.legacy_crypt",
    frozen,
    eq,
    hash
)]
#[derive(PartialEq, Eq, Hash)]
pub(super) enum Variant {
    #[pyo3(name = "MD5_CRYPT")]
    Md5,
    #[pyo3(name = "DES_CRYPT")]
    Des,
    #[pyo3(name = "BSDI_CRYPT")]
    Bsdi,
}

#[pymethods]
impl Variant {
    /// Verify a password using the salt and rounds in the encoded string.
    #[allow(deprecated)]
    #[pyo3(signature = (password, encoded, /))]
    fn verify(&self, password: &Bound<'_, PyBytes>, encoded: &str) -> PyResult<bool> {
        let bytes = password.as_bytes();
        let Ok(computed) = password.py().detach(|| match self {
            Self::Md5 => md5_crypt::hash_with(encoded, bytes),
            Self::Des => unix_crypt::hash_with(encoded, bytes),
            Self::Bsdi => bsdi_crypt::hash_with(encoded, bytes),
        }) else {
            return Ok(false);
        };
        if computed.len() != encoded.len() {
            return Ok(false);
        }
        Ok(computed.as_bytes().ct_eq(encoded.as_bytes()).into())
    }
}
