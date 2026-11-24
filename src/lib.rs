use pyo3::prelude::*;

mod hash;
mod xof;

#[pymodule]
fn _native(module: &Bound<'_, PyModule>) -> PyResult<()> {
    hash::register(module)?;
    xof::register(module)
}
