use pyo3::prelude::*;
use pyo3::types::PyModule;

mod crypto_box;
mod crypto_secretbox;
mod support;

pub(crate) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    let nacl = PyModule::new(module.py(), "nacl")?;
    nacl.add_class::<crypto_box::Variant>()?;
    nacl.add_class::<crypto_box::PrivateKey>()?;
    nacl.add_class::<crypto_box::PublicKey>()?;
    nacl.add_class::<crypto_secretbox::Variant>()?;
    module.add_submodule(&nacl)
}
