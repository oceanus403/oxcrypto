use pyo3::exceptions::{PyOverflowError, PyValueError};
use pyo3::prelude::*;

/// Extract an integer argument with `#[pyo3(from_py_with = crate::int::extract)]`, raising
/// `ValueError` rather than `OverflowError` when it does not fit the Rust type.
pub(crate) fn extract<'a, 'py, T>(obj: &'a Bound<'py, PyAny>) -> PyResult<T>
where
    T: FromPyObject<'a, 'py, Error = PyErr>,
{
    obj.extract().map_err(|error: PyErr| {
        if error.is_instance_of::<PyOverflowError>(obj.py()) {
            PyValueError::new_err(error.value(obj.py()).to_string())
        } else {
            error
        }
    })
}
