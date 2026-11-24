use pyo3::create_exception;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;

create_exception!(
    oxcrypto,
    InvalidTag,
    PyValueError,
    "An authentication tag or MAC did not verify."
);

pub(crate) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add("InvalidTag", module.py().get_type::<InvalidTag>())
}
