use belt_ctr::BeltCtr as Backend;
use cipher::KeyIvInit;
use pyo3::prelude::*;
use pyo3::types::PyBytes;

use super::block::{BlockCipherKey, Cipher, value_error};
use super::context::{Keystream, SeekableContext};

/// BelT counter mode (STB 34.101.31) over the BelT block cipher.
#[pyclass(
    name = "BELT_CTR",
    module = "oxcrypto.cipher.belt_ctr",
    frozen,
    eq,
    hash
)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum BeltCtr {
    #[pyo3(name = "BELT_CTR")]
    Mode,
}

#[pymethods]
impl BeltCtr {
    /// Encrypt data in one call.
    #[pyo3(signature = (key, plaintext, /, *, iv))]
    fn encrypt<'py>(
        &self,
        py: Python<'py>,
        key: &BlockCipherKey,
        plaintext: crate::data::Data<'_>,
        iv: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        self.encryptor(key, iv)?.one_shot(py, &plaintext)
    }

    /// Decrypt data in one call.
    #[pyo3(signature = (key, ciphertext, /, *, iv))]
    fn decrypt<'py>(
        &self,
        py: Python<'py>,
        key: &BlockCipherKey,
        ciphertext: crate::data::Data<'_>,
        iv: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        self.encrypt(py, key, ciphertext, iv)
    }

    /// Start a seekable encryption context.
    #[pyo3(signature = (key, /, *, iv))]
    fn encryptor(&self, key: &BlockCipherKey, iv: &[u8]) -> PyResult<SeekableContext> {
        if !matches!(key.cipher, Cipher::BeltBlock(_)) {
            return Err(value_error("BelT-CTR requires a BelT block cipher key"));
        }
        let stream = Backend::new_from_slices(&key.bytes, iv)
            .map_err(|_| value_error("invalid IV length"))?;
        Ok(SeekableContext::new(Box::new(Keystream(stream))))
    }

    /// Start a seekable decryption context.
    #[pyo3(signature = (key, /, *, iv))]
    fn decryptor(&self, key: &BlockCipherKey, iv: &[u8]) -> PyResult<SeekableContext> {
        self.encryptor(key, iv)
    }
}
