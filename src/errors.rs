use pyo3::create_exception;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;

create_exception!(
    oxcrypto,
    InvalidTag,
    PyValueError,
    "An authentication tag or MAC did not verify."
);

create_exception!(
    oxcrypto,
    PathValidationError,
    PyValueError,
    "An X.509 certification path failed validation."
);

pub(crate) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add("InvalidTag", module.py().get_type::<InvalidTag>())?;
    module.add(
        "PathValidationError",
        module.py().get_type::<PathValidationError>(),
    )
}
