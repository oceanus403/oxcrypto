use pyo3::prelude::*;
use pyo3::types::PyModule;

mod argon2;

pub(crate) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    let password = PyModule::new(module.py(), "password")?;
    password.add_class::<argon2::Argon2Variant>()?;
    password.add_class::<argon2::Parameters>()?;
    module.add_submodule(&password)
}
