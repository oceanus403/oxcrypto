use pyo3::prelude::*;
use pyo3::types::PyBytes;

use super::block::BlockCipherKey;
use super::context::{BlockMode, CipherContext, Padding, block_context};

/// Electronic codebook mode: each block is encrypted independently.
#[pyclass(name = "ECB", module = "oxcrypto.cipher.hazmat", frozen, eq, hash)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Ecb {
    #[pyo3(name = "ECB")]
    Mode,
}

#[pymethods]
impl Ecb {
    /// Encrypt data in one call.
    #[pyo3(signature = (key, plaintext, /, *, padding = Padding::Pkcs7))]
    fn encrypt<'py>(
        &self,
        py: Python<'py>,
        key: &BlockCipherKey,
        plaintext: crate::data::Data<'_>,
        padding: Padding,
    ) -> PyResult<Bound<'py, PyBytes>> {
        self.encryptor(key, padding)?.one_shot(py, &plaintext)
    }

    /// Decrypt data in one call.
    #[pyo3(signature = (key, ciphertext, /, *, padding = Padding::Pkcs7))]
    fn decrypt<'py>(
        &self,
        py: Python<'py>,
        key: &BlockCipherKey,
        ciphertext: crate::data::Data<'_>,
        padding: Padding,
    ) -> PyResult<Bound<'py, PyBytes>> {
        self.decryptor(key, padding)?.one_shot(py, &ciphertext)
    }

    /// Start a single-use encryption context.
    #[pyo3(signature = (key, /, *, padding = Padding::Pkcs7))]
    fn encryptor(&self, key: &BlockCipherKey, padding: Padding) -> PyResult<CipherContext> {
        block_context(BlockMode::Ecb, false, key, &[], padding)
    }

    /// Start a single-use decryption context.
    #[pyo3(signature = (key, /, *, padding = Padding::Pkcs7))]
    fn decryptor(&self, key: &BlockCipherKey, padding: Padding) -> PyResult<CipherContext> {
        block_context(BlockMode::Ecb, true, key, &[], padding)
    }
}
