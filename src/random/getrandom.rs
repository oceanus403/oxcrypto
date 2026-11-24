use pyo3::exceptions::{PyOSError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::PyBytes;

/// Return n bytes from the operating system CSPRNG.
#[pyfunction]
#[pyo3(signature = (n, /))]
pub(super) fn bytes(
    py: Python<'_>,
    #[pyo3(from_py_with = crate::int::extract)] n: isize,
) -> PyResult<Bound<'_, PyBytes>> {
    let n = usize::try_from(n).map_err(|_| PyValueError::new_err("n must be non-negative"))?;
    PyBytes::new_with(py, n, |output| {
        py.detach(|| getrandom::fill(output))
            .map_err(|error| PyOSError::new_err(error.to_string()))
    })
}
