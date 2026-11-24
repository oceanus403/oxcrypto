use pyo3::prelude::*;
use pyo3::types::PyModule;

mod shake;
mod template;

pub(crate) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    let xof = PyModule::new(module.py(), "xof")?;
    xof.add_class::<shake::Shake>()?;
    module.add_submodule(&xof)
}
