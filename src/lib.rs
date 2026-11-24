use pyo3::prelude::*;

mod hash;
mod password;
mod xof;

#[pymodule]
fn _native(module: &Bound<'_, PyModule>) -> PyResult<()> {
    hash::register(module)?;
    password::register(module)?;
    xof::register(module)
}
