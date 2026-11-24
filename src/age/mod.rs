use pyo3::prelude::*;
use pyo3::types::PyModule;

mod x25519;

pub(crate) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    let age = PyModule::new(module.py(), "age")?;
    age.add_class::<x25519::Variant>()?;
    module.add_submodule(&age)
}
