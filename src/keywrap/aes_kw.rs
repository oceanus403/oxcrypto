use aes_kw::{Error, KwAes128, KwAes192, KwAes256, KwpAes128, KwpAes192, KwpAes256};
use cipher::KeyInit;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use zeroize::Zeroizing;

use crate::errors::InvalidTag;
use crate::secret::SecretBytes;

use super::key_material;

/// AES key wrap (RFC 3394) and key wrap with padding (RFC 5649).
#[pyclass(name = "AES_KW", module = "oxcrypto.keywrap.aes_kw", frozen, eq)]
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum AesKw {
    #[pyo3(name = "KW_AES128")]
    KwAes128,
    #[pyo3(name = "KW_AES192")]
    KwAes192,
    #[pyo3(name = "KW_AES256")]
    KwAes256,
    #[pyo3(name = "KWP_AES128")]
    KwpAes128,
    #[pyo3(name = "KWP_AES192")]
    KwpAes192,
    #[pyo3(name = "KWP_AES256")]
    KwpAes256,
}

fn error(error: Error) -> PyErr {
    match error {
        Error::IntegrityCheckFailed => InvalidTag::new_err("key unwrap integrity check failed"),
        _ => PyValueError::new_err("invalid key or wrapped key length"),
    }
}

fn new<C: KeyInit>(kek: &[u8]) -> PyResult<C> {
    C::new_from_slice(kek).map_err(|_| PyValueError::new_err("invalid key-encryption key length"))
}

macro_rules! run {
    ($self:expr, $kek:expr, |$kw:ident| $body:expr) => {
        match $self {
            Self::KwAes128 => {
                let $kw = new::<KwAes128>($kek)?;
                $body
            }
            Self::KwAes192 => {
                let $kw = new::<KwAes192>($kek)?;
                $body
            }
            Self::KwAes256 => {
                let $kw = new::<KwAes256>($kek)?;
                $body
            }
            Self::KwpAes128 => {
                let $kw = new::<KwpAes128>($kek)?;
                $body
            }
            Self::KwpAes192 => {
                let $kw = new::<KwpAes192>($kek)?;
                $body
            }
            Self::KwpAes256 => {
                let $kw = new::<KwpAes256>($kek)?;
                $body
            }
        }
    };
}

impl AesKw {
    /// SP 800-38F minimum key length: two semiblocks for KW, one byte for KWP.
    fn min_key_len(self) -> usize {
        match self {
            Self::KwAes128 | Self::KwAes192 | Self::KwAes256 => 16,
            Self::KwpAes128 | Self::KwpAes192 | Self::KwpAes256 => 1,
        }
    }
}

#[pymethods]
impl AesKw {
    /// Wrap key material under a key-encryption key.
    #[pyo3(signature = (kek, key, /))]
    fn wrap<'py>(
        &self,
        py: Python<'py>,
        kek: &Bound<'_, PyAny>,
        key: &Bound<'_, PyAny>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let key = key_material(key)?;
        let kek = key_material(kek)?;
        if key.len() < self.min_key_len() {
            return Err(error(Error::InvalidDataSize));
        }
        // KWP pads to 8 bytes; both variants add one 8-byte integrity block.
        let mut output = vec![0; key.len().div_ceil(8) * 8 + 8];
        let length = run!(*self, kek, |kw| kw
            .wrap_key(key, &mut output)
            .map_err(error)?
            .len());
        Ok(PyBytes::new(py, &output[..length]))
    }

    /// Unwrap key material into Python bytes.
    #[pyo3(signature = (kek, wrapped, /))]
    fn unwrap<'py>(
        &self,
        py: Python<'py>,
        kek: &Bound<'_, PyAny>,
        wrapped: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        Ok(PyBytes::new(py, &self.unwrap_secret(kek, wrapped)?.0))
    }

    /// Unwrap key material; raises `oxcrypto.InvalidTag` if the integrity check fails.
    #[pyo3(signature = (kek, wrapped, /))]
    fn unwrap_secret(&self, kek: &Bound<'_, PyAny>, wrapped: &[u8]) -> PyResult<SecretBytes> {
        let kek = key_material(kek)?;
        if wrapped.len() < self.min_key_len().div_ceil(8) * 8 + 8 {
            return Err(error(Error::InvalidDataSize));
        }
        let mut output = Zeroizing::new(vec![0; wrapped.len()]);
        let length = run!(*self, kek, |kw| kw
            .unwrap_key(wrapped, &mut output)
            .map_err(error)?
            .len());
        // A KWP blob that encodes an empty key passes upstream's check.
        if length < self.min_key_len() {
            return Err(error(Error::IntegrityCheckFailed));
        }
        output.truncate(length);
        Ok(SecretBytes(output))
    }
}
