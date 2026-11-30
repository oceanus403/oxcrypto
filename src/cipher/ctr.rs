use pyo3::prelude::*;
use pyo3::types::PyBytes;

use super::block::BlockCipherKey;
use super::context::{SeekableContext, ctr_context};

/// Counter mode (NIST SP 800-38A) with a 32-, 64- or 128-bit counter in the last bytes of the IV.
#[pyclass(name = "CTR", module = "oxcrypto.cipher.ctr", frozen, eq, hash)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Ctr {
    #[pyo3(name = "CTR128BE")]
    Ctr128BE,
    #[pyo3(name = "CTR128LE")]
    Ctr128LE,
    #[pyo3(name = "CTR64BE")]
    Ctr64BE,
    #[pyo3(name = "CTR64LE")]
    Ctr64LE,
    #[pyo3(name = "CTR32BE")]
    Ctr32BE,
    #[pyo3(name = "CTR32LE")]
    Ctr32LE,
}

#[pymethods]
impl Ctr {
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
        ctr_context(*self, key, iv)
    }

    /// Start a seekable decryption context.
    #[pyo3(signature = (key, /, *, iv))]
    fn decryptor(&self, key: &BlockCipherKey, iv: &[u8]) -> PyResult<SeekableContext> {
        self.encryptor(key, iv)
    }
}
