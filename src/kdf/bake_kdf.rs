use bake_kdf::{bake_kdf, belt_keyrep};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use zeroize::Zeroizing;

use crate::secret::SecretBytes;

/// bake-kdf (STB 34.101.66-2014 section 8.1.4).
#[pyclass(name = "BAKE_KDF", module = "oxcrypto.kdf.bake_kdf", frozen, eq, hash)]
#[derive(PartialEq, Eq, Hash)]
pub(super) enum BakeKdf {
    #[pyo3(name = "BAKE_KDF")]
    BakeKdf,
}

#[pymethods]
impl BakeKdf {
    /// Derive a 32-byte key from `secret`, the public `info` and the key `number`.
    #[pyo3(signature = (secret, /, *, info = b"" as &[u8], number = 0))]
    fn derive<'py>(
        &self,
        py: Python<'py>,
        secret: &[u8],
        info: &[u8],
        #[pyo3(from_py_with = crate::int::number)] number: u128,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let output = Zeroizing::new(py.detach(|| bake_kdf(secret, info, number)));
        Ok(PyBytes::new(py, output.as_slice()))
    }

    /// Derive a 32-byte secret without exporting it to Python bytes.
    #[pyo3(signature = (secret, /, *, info = b"" as &[u8], number = 0))]
    fn derive_secret(
        &self,
        py: Python<'_>,
        secret: &SecretBytes,
        info: &[u8],
        #[pyo3(from_py_with = crate::int::number)] number: u128,
    ) -> SecretBytes {
        let output = Zeroizing::new(py.detach(|| bake_kdf(&secret.0, info, number)));
        SecretBytes(Zeroizing::new(output.to_vec()))
    }
}

/// belt-keyrep (STB 34.101.31-2020 section 8.1.3).
#[pyclass(
    name = "BELT_KEYREP",
    module = "oxcrypto.kdf.bake_kdf",
    frozen,
    eq,
    hash
)]
#[derive(PartialEq, Eq, Hash)]
pub(super) enum BeltKeyrep {
    #[pyo3(name = "BELT_KEYREP")]
    BeltKeyrep,
}

fn sized<const N: usize>(name: &str, value: &[u8]) -> PyResult<[u8; N]> {
    value
        .try_into()
        .map_err(|_| PyValueError::new_err(format!("{name} must be {N} bytes")))
}

fn keyrep<const N: usize, const M: usize>(
    key: &[u8],
    d: &[u8; 12],
    i: &[u8; 16],
) -> PyResult<SecretBytes> {
    let key = Zeroizing::new(sized::<N>("key", key)?);
    let output = Zeroizing::new(belt_keyrep::<N, M>(&key, d, i));
    Ok(SecretBytes(Zeroizing::new(output.to_vec())))
}

#[pymethods]
impl BeltKeyrep {
    /// Transform a 16, 24 or 32-byte `key` into a `length`-byte key of the same or lower size.
    #[pyo3(signature = (secret, /, *, level, header, length))]
    fn derive<'py>(
        &self,
        py: Python<'py>,
        secret: &[u8],
        level: &[u8],
        header: &[u8],
        #[pyo3(from_py_with = crate::int::length)] length: u128,
    ) -> PyResult<Bound<'py, PyBytes>> {
        Ok(PyBytes::new(
            py,
            &transform(secret, level, header, length)?.0,
        ))
    }

    /// Transform Rust-held key material into another secret.
    #[pyo3(signature = (secret, /, *, level, header, length))]
    fn derive_secret(
        &self,
        secret: &SecretBytes,
        level: &[u8],
        header: &[u8],
        #[pyo3(from_py_with = crate::int::length)] length: u128,
    ) -> PyResult<SecretBytes> {
        transform(&secret.0, level, header, length)
    }
}

fn transform(key: &[u8], level: &[u8], header: &[u8], length: u128) -> PyResult<SecretBytes> {
    let d = &sized::<12>("level", level)?;
    let i = &sized::<16>("header", header)?;
    match (key.len(), length) {
        (16, 16) => keyrep::<16, 16>(key, d, i),
        (24, 16) => keyrep::<24, 16>(key, d, i),
        (24, 24) => keyrep::<24, 24>(key, d, i),
        (32, 16) => keyrep::<32, 16>(key, d, i),
        (32, 24) => keyrep::<32, 24>(key, d, i),
        (32, 32) => keyrep::<32, 32>(key, d, i),
        (16 | 24 | 32, _) => Err(PyValueError::new_err(
            "length must be 16, 24 or 32 and at most the key length",
        )),
        _ => Err(PyValueError::new_err("key must be 16, 24 or 32 bytes")),
    }
}
