use pyo3::exceptions::PyTypeError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use zeroize::Zeroizing;

/// Secret material held in a zeroizing Rust buffer.
#[pyclass(module = "oxcrypto", frozen)]
pub(crate) struct SecretBytes(pub(crate) Zeroizing<Vec<u8>>);

pub(crate) fn key_material<'a>(key: &'a Bound<'_, PyAny>) -> PyResult<&'a [u8]> {
    if let Ok(secret) = key.cast::<SecretBytes>() {
        Ok(&secret.get().0)
    } else {
        key.cast::<PyBytes>()
            .map(|bytes| bytes.as_bytes())
            .map_err(|_| PyTypeError::new_err("key material must be bytes or SecretBytes"))
    }
}
