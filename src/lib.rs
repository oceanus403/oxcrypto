use pyo3::prelude::*;

mod errors;
mod hash;
mod password;
mod random;
mod xof;

#[pymodule]
fn _native(module: &Bound<'_, PyModule>) -> PyResult<()> {
    errors::register(module)?;
    hash::register(module)?;
    password::register(module)?;
    random::register(module)?;
    xof::register(module)
}
