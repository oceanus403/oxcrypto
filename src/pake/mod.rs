use pyo3::prelude::*;
use pyo3::types::PyModule;

mod opaque;

pub(crate) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    let pake = PyModule::new(module.py(), "pake")?;
    pake.add_class::<opaque::Opaque>()?;
    pake.add_class::<opaque::ServerSetup>()?;
    pake.add_class::<opaque::ClientRegistration>()?;
    pake.add_class::<opaque::ClientLogin>()?;
    pake.add_class::<opaque::ServerLogin>()?;
    module.add_submodule(&pake)
}
