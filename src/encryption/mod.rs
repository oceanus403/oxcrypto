use pyo3::prelude::*;
use pyo3::types::PyModule;

pub(crate) mod rsa;

pub(crate) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    let encryption = PyModule::new(module.py(), "encryption")?;
    encryption.add_class::<rsa::Rsa>()?;
    module.add_submodule(&encryption)
}
