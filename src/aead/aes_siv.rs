use aead::KeyInit;
use aes_siv::siv::{Aes128Siv, Aes256Siv, IV_SIZE};
use pyo3::exceptions::{PyOSError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use zeroize::Zeroizing;

use crate::errors::InvalidTag;
use crate::secret::SecretBytes;

/// RFC 5297 AES-SIV with ordered associated data.
#[pyclass(
    name = "AES_SIV",
    module = "oxcrypto.aead.aes_siv",
    frozen,
    eq,
    hash,
    rename_all = "SCREAMING_SNAKE_CASE"
)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum AesSiv {
    Aes128,
    Aes256,
}

impl AesSiv {
    fn key_size(self) -> usize {
        match self {
            Self::Aes128 => 32,
            Self::Aes256 => 64,
        }
    }
}

#[pymethods]
impl AesSiv {
    fn generate(&self) -> PyResult<AesSivKey> {
        let mut key = Zeroizing::new(vec![0; self.key_size()]);
        getrandom::fill(&mut key).map_err(|error| PyOSError::new_err(error.to_string()))?;
        Ok(AesSivKey {
            algorithm: *self,
            key,
        })
    }

    #[allow(clippy::wrong_self_convention)]
    #[pyo3(signature = (key, /))]
    fn from_bytes(&self, key: &[u8]) -> PyResult<AesSivKey> {
        if key.len() != self.key_size() {
            return Err(super::template::length_error("key", self.key_size()));
        }
        Ok(AesSivKey {
            algorithm: *self,
            key: Zeroizing::new(key.to_vec()),
        })
    }

    #[allow(clippy::wrong_self_convention)]
    #[pyo3(signature = (key, /))]
    fn from_secret(&self, key: &SecretBytes) -> PyResult<AesSivKey> {
        self.from_bytes(&key.0)
    }
}

/// Key for deterministic SIV encryption. A nonce can be supplied as the final associated-data item.
#[pyclass(name = "AESSIVKey", module = "oxcrypto.aead.aes_siv", frozen)]
pub(super) struct AesSivKey {
    algorithm: AesSiv,
    key: Zeroizing<Vec<u8>>,
}

impl AesSivKey {
    fn crypt(
        &self,
        py: Python<'_>,
        data: &[u8],
        associated_data: &[Bound<'_, PyAny>],
        decrypt: bool,
    ) -> PyResult<Zeroizing<Vec<u8>>> {
        let associated_data = crate::data::Data::list(associated_data)?;
        macro_rules! run_siv {
            ($siv:ty, $buffer:expr) => {{
                let mut cipher =
                    <$siv>::new_from_slice(&self.key).expect("key length checked at construction");
                if decrypt {
                    cipher.decrypt_in_place(&associated_data, $buffer)
                } else {
                    cipher.encrypt_in_place(&associated_data, $buffer)
                }
            }};
        }
        py.detach(|| {
            let mut buffer = Zeroizing::new(Vec::with_capacity(data.len() + IV_SIZE));
            buffer.extend_from_slice(data);
            let result = match self.algorithm {
                AesSiv::Aes128 => run_siv!(Aes128Siv, &mut *buffer),
                AesSiv::Aes256 => run_siv!(Aes256Siv, &mut *buffer),
            };
            result.map_err(|_| {
                if decrypt {
                    InvalidTag::new_err("authentication failed")
                } else {
                    PyValueError::new_err("associated data or plaintext length is not supported")
                }
            })?;
            Ok(buffer)
        })
    }
}

#[pymethods]
impl AesSivKey {
    #[getter]
    fn algorithm(&self) -> AesSiv {
        self.algorithm
    }

    /// Return the raw key material.
    fn to_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.key)
    }

    /// Return the RFC 5297 synthetic IV followed by ciphertext.
    #[pyo3(signature = (plaintext, /, *, associated_data = Vec::new()))]
    fn encrypt<'py>(
        &self,
        py: Python<'py>,
        plaintext: crate::data::Data<'_>,
        associated_data: Vec<Bound<'py, PyAny>>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        Ok(PyBytes::new(
            py,
            &self.crypt(py, &plaintext, &associated_data, false)?,
        ))
    }

    /// Authenticate and decrypt the synthetic IV and ciphertext.
    #[pyo3(signature = (ciphertext, /, *, associated_data = Vec::new()))]
    fn decrypt<'py>(
        &self,
        py: Python<'py>,
        ciphertext: crate::data::Data<'_>,
        associated_data: Vec<Bound<'py, PyAny>>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        Ok(PyBytes::new(
            py,
            &self.crypt(py, &ciphertext, &associated_data, true)?,
        ))
    }
}
