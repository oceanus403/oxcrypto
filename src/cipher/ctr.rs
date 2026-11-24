use pyo3::prelude::*;
use pyo3::types::PyBytes;

use super::context::{SeekableContext, ctr_context};

/// Counter mode (NIST SP 800-38A) with a 32-, 64- or 128-bit counter in the last bytes of the IV.
#[pyclass(name = "CTR", module = "oxcrypto.cipher.ctr", frozen, eq)]
#[derive(Clone, Copy, PartialEq)]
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
    #[pyo3(signature = (key, data, /, *, cipher, iv))]
    fn encrypt<'py>(
        &self,
        py: Python<'py>,
        key: &[u8],
        data: &[u8],
        cipher: &Bound<'py, PyAny>,
        iv: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        self.encryptor(key, cipher, iv)?.one_shot(py, data)
    }

    /// Decrypt data in one call.
    #[pyo3(signature = (key, data, /, *, cipher, iv))]
    fn decrypt<'py>(
        &self,
        py: Python<'py>,
        key: &[u8],
        data: &[u8],
        cipher: &Bound<'py, PyAny>,
        iv: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        self.encrypt(py, key, data, cipher, iv)
    }

    /// Start a seekable encryption context.
    #[pyo3(signature = (key, /, *, cipher, iv))]
    fn encryptor(
        &self,
        key: &[u8],
        cipher: &Bound<'_, PyAny>,
        iv: &[u8],
    ) -> PyResult<SeekableContext> {
        ctr_context(cipher, *self, key, iv)
    }

    /// Start a seekable decryption context.
    #[pyo3(signature = (key, /, *, cipher, iv))]
    fn decryptor(
        &self,
        key: &[u8],
        cipher: &Bound<'_, PyAny>,
        iv: &[u8],
    ) -> PyResult<SeekableContext> {
        self.encryptor(key, cipher, iv)
    }
}
