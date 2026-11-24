use pyo3::prelude::*;
use pyo3::types::PyModule;

mod bip32;
mod bip39;

pub(crate) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    let hd = PyModule::new(module.py(), "hd")?;
    hd.add_class::<bip39::Bip39>()?;
    hd.add_class::<bip39::Mnemonic>()?;
    hd.add_class::<bip32::Bip32>()?;
    hd.add_class::<bip32::ExtendedPrivateKey>()?;
    hd.add_class::<bip32::ExtendedPublicKey>()?;
    module.add_submodule(&hd)
}
