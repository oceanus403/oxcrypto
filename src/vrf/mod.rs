use pyo3::prelude::*;
use pyo3::types::PyModule;

mod ecvrf;

pub(crate) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    let family = PyModule::new(module.py(), "vrf")?;
    family.add_class::<ecvrf::Ecvrf>()?;
    family.add_class::<ecvrf::EcvrfPrivateKey>()?;
    family.add_class::<ecvrf::EcvrfPublicKey>()?;
    module.add_submodule(&family)
}
