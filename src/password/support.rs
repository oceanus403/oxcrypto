use std::fmt::Display;

use password_hash::{Error, PasswordHasher};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use zeroize::Zeroizing;

use crate::secret::SecretBytes;

pub(super) fn value_error(error: impl Display) -> PyErr {
    PyValueError::new_err(error.to_string())
}

pub(super) fn hash<H: Display>(
    password: &Bound<'_, PyBytes>,
    hasher: impl PasswordHasher<H> + Sync,
) -> PyResult<String> {
    let bytes = password.as_bytes();
    password.py().detach(|| {
        hasher
            .hash_password(bytes)
            .map(|encoded| encoded.to_string())
            .map_err(value_error)
    })
}

pub(super) fn verify(
    password: &Bound<'_, PyBytes>,
    verify: impl FnOnce(&[u8]) -> password_hash::Result<()> + Send,
) -> PyResult<bool> {
    let bytes = password.as_bytes();
    match password.py().detach(|| verify(bytes)) {
        Ok(()) => Ok(true),
        Err(
            Error::PasswordInvalid
            | Error::Algorithm
            | Error::EncodingInvalid
            | Error::OutputSize
            | Error::ParamInvalid { .. }
            | Error::ParamsInvalid
            | Error::SaltInvalid
            | Error::Version,
        ) => Ok(false),
        Err(error) => Err(value_error(error)),
    }
}

pub(super) fn derive<'py, E: Display>(
    password: &Bound<'py, PyBytes>,
    salt: &Bound<'py, PyBytes>,
    length: usize,
    derive: impl FnOnce(&[u8], &[u8], &mut [u8]) -> Result<(), E> + Send,
) -> PyResult<Bound<'py, PyBytes>> {
    let bytes = password.as_bytes();
    let salt = salt.as_bytes();
    let py = password.py();
    PyBytes::new_with(py, length, |output| {
        py.detach(|| derive(bytes, salt, output).map_err(value_error))
    })
}

pub(super) fn derive_secret<E: Display>(
    password: &Bound<'_, PyBytes>,
    salt: &Bound<'_, PyBytes>,
    length: usize,
    derive: impl FnOnce(&[u8], &[u8], &mut [u8]) -> Result<(), E> + Send,
) -> PyResult<SecretBytes> {
    let bytes = password.as_bytes();
    let salt = salt.as_bytes();
    let mut output = Zeroizing::new(vec![0; length]);
    password
        .py()
        .detach(|| derive(bytes, salt, &mut output).map_err(value_error))?;
    Ok(SecretBytes(output))
}
