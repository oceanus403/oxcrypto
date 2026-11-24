use bake_kdf::{bake_kdf, belt_keyrep};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;

use super::support;

/// bake-kdf (STB 34.101.66-2014 section 8.1.4).
#[pyclass(name = "BAKE_KDF", module = "oxcrypto.kdf.bake_kdf", frozen, eq)]
#[derive(PartialEq)]
pub(super) enum BakeKdf {
    #[pyo3(name = "BAKE_KDF")]
    BakeKdf,
}

#[pymethods]
impl BakeKdf {
    /// Derive a 32-byte key from `secret`, the public `info` and the key `number`.
    #[pyo3(signature = (secret, /, *, info = b"" as &[u8], number = support::Int(Some(0))))]
    fn derive<'py>(
        &self,
        py: Python<'py>,
        secret: &[u8],
        info: &[u8],
        number: support::Int,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let number = number
            .0
            .ok_or_else(|| PyValueError::new_err("number must be between 0 and 2**128 - 1"))?;
        Ok(PyBytes::new(
            py,
            &py.detach(|| bake_kdf(secret, info, number)),
        ))
    }
}

/// belt-keyrep (STB 34.101.31-2020 section 8.1.3).
#[pyclass(name = "BELT_KEYREP", module = "oxcrypto.kdf.bake_kdf", frozen, eq)]
#[derive(PartialEq)]
pub(super) enum BeltKeyrep {
    #[pyo3(name = "BELT_KEYREP")]
    BeltKeyrep,
}

fn sized<const N: usize>(name: &str, value: &[u8]) -> PyResult<[u8; N]> {
    value
        .try_into()
        .map_err(|_| PyValueError::new_err(format!("{name} must be {N} bytes")))
}

#[pymethods]
impl BeltKeyrep {
    /// Transform a 16, 24 or 32-byte `key` into a `length`-byte key of the same or lower size.
    #[pyo3(signature = (key, /, *, level, header, length))]
    fn derive<'py>(
        &self,
        py: Python<'py>,
        key: &[u8],
        level: &[u8],
        header: &[u8],
        length: support::Int,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let d = &sized::<12>("level", level)?;
        let i = &sized::<16>("header", header)?;
        let output: &[u8] = match (key.len(), length.0) {
            (16, Some(16)) => &belt_keyrep::<16, 16>(&sized("key", key)?, d, i),
            (24, Some(16)) => &belt_keyrep::<24, 16>(&sized("key", key)?, d, i),
            (24, Some(24)) => &belt_keyrep::<24, 24>(&sized("key", key)?, d, i),
            (32, Some(16)) => &belt_keyrep::<32, 16>(&sized("key", key)?, d, i),
            (32, Some(24)) => &belt_keyrep::<32, 24>(&sized("key", key)?, d, i),
            (32, Some(32)) => &belt_keyrep::<32, 32>(&sized("key", key)?, d, i),
            (16 | 24 | 32, _) => {
                return Err(PyValueError::new_err(
                    "length must be 16, 24 or 32 and at most the key length",
                ));
            }
            _ => return Err(PyValueError::new_err("key must be 16, 24 or 32 bytes")),
        };
        Ok(PyBytes::new(py, output))
    }
}
