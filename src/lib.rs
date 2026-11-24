use pyo3::prelude::*;

mod hash;

#[pymodule]
fn _native(module: &Bound<'_, PyModule>) -> PyResult<()> {
    hash::register(module)
}
