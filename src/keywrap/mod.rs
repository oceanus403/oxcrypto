use pyo3::prelude::*;
use pyo3::types::PyModule;

mod aes_kw;
mod belt_kwp;

pub(crate) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    let keywrap = PyModule::new(module.py(), "keywrap")?;
    keywrap.add_class::<aes_kw::AesKw>()?;
    keywrap.add_class::<belt_kwp::BeltKwp>()?;
    module.add_submodule(&keywrap)
}
