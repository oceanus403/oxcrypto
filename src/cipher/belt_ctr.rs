use belt_ctr::BeltCtr as Backend;
use cipher::KeyIvInit;
use pyo3::prelude::*;
use pyo3::types::PyBytes;

use super::block::value_error;
use super::context::{Keystream, SeekableContext};

/// BelT counter mode (STB 34.101.31) over the BelT block cipher.
#[pyclass(name = "BELT_CTR", module = "oxcrypto.cipher.belt_ctr", frozen, eq)]
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum BeltCtr {
    #[pyo3(name = "BELT_CTR")]
    Mode,
}

#[pymethods]
impl BeltCtr {
    /// Encrypt data in one call.
    #[pyo3(signature = (key, data, /, *, iv))]
    fn encrypt<'py>(
        &self,
        py: Python<'py>,
        key: &[u8],
        data: &[u8],
        iv: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        self.encryptor(key, iv)?.one_shot(py, data)
    }

    /// Decrypt data in one call.
    #[pyo3(signature = (key, data, /, *, iv))]
    fn decrypt<'py>(
        &self,
        py: Python<'py>,
        key: &[u8],
        data: &[u8],
        iv: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        self.encrypt(py, key, data, iv)
    }

    /// Start a seekable encryption context.
    #[pyo3(signature = (key, /, *, iv))]
    fn encryptor(&self, key: &[u8], iv: &[u8]) -> PyResult<SeekableContext> {
        let stream = Backend::new_from_slices(key, iv)
            .map_err(|_| value_error("key must be 32 bytes and IV 16 bytes"))?;
        Ok(SeekableContext::new(Box::new(Keystream(stream))))
    }

    /// Start a seekable decryption context.
    #[pyo3(signature = (key, /, *, iv))]
    fn decryptor(&self, key: &[u8], iv: &[u8]) -> PyResult<SeekableContext> {
        self.encryptor(key, iv)
    }
}
