use pyo3::prelude::*;
use pyo3::types::PyBytes;

use super::context::{BlockMode, CipherContext, Padding, block_context};

/// Electronic codebook mode: each block is encrypted independently.
#[pyclass(name = "ECB", module = "oxcrypto.cipher.hazmat", frozen, eq)]
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Ecb {
    #[pyo3(name = "ECB")]
    Mode,
}

#[pymethods]
impl Ecb {
    /// Encrypt data in one call.
    #[pyo3(signature = (key, data, /, *, cipher, padding = Padding::Pkcs7))]
    fn encrypt<'py>(
        &self,
        py: Python<'py>,
        key: &[u8],
        data: &[u8],
        cipher: &Bound<'py, PyAny>,
        padding: Padding,
    ) -> PyResult<Bound<'py, PyBytes>> {
        self.encryptor(key, cipher, padding)?.one_shot(py, data)
    }

    /// Decrypt data in one call.
    #[pyo3(signature = (key, data, /, *, cipher, padding = Padding::Pkcs7))]
    fn decrypt<'py>(
        &self,
        py: Python<'py>,
        key: &[u8],
        data: &[u8],
        cipher: &Bound<'py, PyAny>,
        padding: Padding,
    ) -> PyResult<Bound<'py, PyBytes>> {
        self.decryptor(key, cipher, padding)?.one_shot(py, data)
    }

    /// Start a single-use encryption context.
    #[pyo3(signature = (key, /, *, cipher, padding = Padding::Pkcs7))]
    fn encryptor(
        &self,
        key: &[u8],
        cipher: &Bound<'_, PyAny>,
        padding: Padding,
    ) -> PyResult<CipherContext> {
        block_context(cipher, BlockMode::Ecb, false, key, &[], padding)
    }

    /// Start a single-use decryption context.
    #[pyo3(signature = (key, /, *, cipher, padding = Padding::Pkcs7))]
    fn decryptor(
        &self,
        key: &[u8],
        cipher: &Bound<'_, PyAny>,
        padding: Padding,
    ) -> PyResult<CipherContext> {
        block_context(cipher, BlockMode::Ecb, true, key, &[], padding)
    }
}
