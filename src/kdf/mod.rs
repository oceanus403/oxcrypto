use pyo3::prelude::*;
use pyo3::types::PyModule;

mod hkdf;
mod support;

pub(crate) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    let kdf = PyModule::new(module.py(), "kdf")?;
    kdf.add_class::<hkdf::Hkdf>()?;
    module.add_submodule(&kdf)
}
