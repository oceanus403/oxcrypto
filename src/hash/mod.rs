use pyo3::prelude::*;
use pyo3::types::PyModule;

mod sha2;
mod template;

pub(crate) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    let hash = PyModule::new(module.py(), "hash")?;
    hash.add_class::<sha2::Sha2>()?;
    module.add_submodule(&hash)
}
