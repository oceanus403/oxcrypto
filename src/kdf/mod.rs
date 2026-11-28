use pyo3::prelude::*;
use pyo3::types::PyModule;

mod ansi_x963_kdf;
mod bake_kdf;
mod hkdf;
mod kbkdf;
mod one_step_kdf;
mod support;

pub(crate) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    let kdf = PyModule::new(module.py(), "kdf")?;
    kdf.add_class::<ansi_x963_kdf::AnsiX963Kdf>()?;
    kdf.add_class::<bake_kdf::BakeKdf>()?;
    kdf.add_class::<bake_kdf::BeltKeyrep>()?;
    kdf.add_class::<hkdf::Hkdf>()?;
    kdf.add_class::<kbkdf::Kbkdf>()?;
    kdf.add_class::<kbkdf::CounterKbkdf>()?;
    kdf.add_class::<kbkdf::FeedbackKbkdf>()?;
    kdf.add_class::<kbkdf::DoublePipelineKbkdf>()?;
    kdf.add_class::<one_step_kdf::OneStepKdf>()?;
    module.add_submodule(&kdf)
}
