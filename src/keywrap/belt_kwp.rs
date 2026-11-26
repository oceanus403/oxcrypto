use belt_kwp::{BeltKwp as Backend, Error};
use cipher::KeyInit;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use zeroize::Zeroizing;

use crate::errors::InvalidTag;
use crate::secret::SecretBytes;

use super::key_material;

/// BelT key wrap (STB 34.101.31) with a 16-byte header.
#[pyclass(name = "BELT_KWP", module = "oxcrypto.keywrap.belt_kwp", frozen, eq)]
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum BeltKwp {
    #[pyo3(name = "BELT_KWP")]
    BeltKwp,
}

fn error(error: Error) -> PyErr {
    match error {
        Error::IntegrityCheckFailed => InvalidTag::new_err("key unwrap integrity check failed"),
        _ => PyValueError::new_err("invalid key or wrapped key length"),
    }
}

fn setup(kek: &[u8], header: &[u8]) -> PyResult<(Backend, [u8; 16])> {
    let kw = Backend::new_from_slice(kek)
        .map_err(|_| PyValueError::new_err("key-encryption key must be 32 bytes"))?;
    let header = header
        .try_into()
        .map_err(|_| PyValueError::new_err("header must be 16 bytes"))?;
    Ok((kw, header))
}

#[pymethods]
impl BeltKwp {
    /// Wrap key material of at least 16 bytes under a 32-byte key-encryption key.
    #[pyo3(signature = (kek, key, /, *, header = [0; 16].as_slice()))]
    fn wrap<'py>(
        &self,
        py: Python<'py>,
        kek: &Bound<'_, PyAny>,
        key: &Bound<'_, PyAny>,
        header: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        let key = key_material(key)?;
        let (kw, header) = setup(key_material(kek)?, header)?;
        let mut output = vec![0; key.len() + 16];
        let wrapped = kw.wrap_key(key, &header, &mut output).map_err(error)?;
        Ok(PyBytes::new(py, wrapped))
    }

    /// Unwrap key material into Python bytes.
    #[pyo3(signature = (kek, wrapped, /, *, header = [0; 16].as_slice()))]
    fn unwrap<'py>(
        &self,
        py: Python<'py>,
        kek: &Bound<'_, PyAny>,
        wrapped: &[u8],
        header: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        Ok(PyBytes::new(
            py,
            &self.unwrap_secret(kek, wrapped, header)?.0,
        ))
    }

    /// Unwrap key material; raises `oxcrypto.InvalidTag` if the header does not verify.
    #[pyo3(signature = (kek, wrapped, /, *, header = [0; 16].as_slice()))]
    fn unwrap_secret(
        &self,
        kek: &Bound<'_, PyAny>,
        wrapped: &[u8],
        header: &[u8],
    ) -> PyResult<SecretBytes> {
        let (kw, header) = setup(key_material(kek)?, header)?;
        let mut output = Zeroizing::new(vec![0; wrapped.len()]);
        let length = kw
            .unwrap_key(wrapped, &header, &mut output)
            .map_err(error)?
            .len();
        output.truncate(length);
        Ok(SecretBytes(output))
    }
}
