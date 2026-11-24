use std::fmt::Display;

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;

pub(super) fn length(length: isize, min: usize, max: u64) -> PyResult<usize> {
    usize::try_from(length)
        .ok()
        .filter(|&length| length >= min && length as u64 <= max)
        .ok_or_else(|| PyValueError::new_err(format!("length must be between {min} and {max}")))
}

pub(super) fn derive<'py, E: Display>(
    py: Python<'py>,
    length: usize,
    derive: impl FnOnce(&mut [u8]) -> Result<(), E> + Send,
) -> PyResult<Bound<'py, PyBytes>> {
    PyBytes::new_with(py, length, |output| {
        py.detach(|| derive(output).map_err(|error| PyValueError::new_err(error.to_string())))
    })
}
