use pyo3::prelude::*;
use pyo3::types::PyModule;

mod frost;

pub(crate) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    let threshold = PyModule::new(module.py(), "threshold")?;
    threshold.add_class::<frost::Suite>()?;
    threshold.add_class::<frost::KeyPackageObject>()?;
    threshold.add_class::<frost::PublicKeyPackageObject>()?;
    threshold.add_class::<frost::SigningNoncesObject>()?;
    threshold.add_class::<frost::DkgRound1>()?;
    threshold.add_class::<frost::DkgRound2>()?;
    module.add_submodule(&threshold)
}
