use pyo3::prelude::*;
use pyo3::types::PyModule;

mod base;
mod poprf;
mod template;
mod voprf;

pub(crate) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    let family = PyModule::new(module.py(), "oprf")?;
    family.add_class::<base::Oprf>()?;
    family.add_class::<base::OprfPrivateKey>()?;
    family.add_class::<base::OprfClient>()?;
    family.add_class::<voprf::Voprf>()?;
    family.add_class::<voprf::VoprfPrivateKey>()?;
    family.add_class::<voprf::VoprfPublicKey>()?;
    family.add_class::<voprf::VoprfClient>()?;
    family.add_class::<poprf::Poprf>()?;
    family.add_class::<poprf::PoprfPrivateKey>()?;
    family.add_class::<poprf::PoprfPublicKey>()?;
    family.add_class::<poprf::PoprfClient>()?;
    module.add_submodule(&family)
}
