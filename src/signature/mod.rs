use pyo3::prelude::*;
use pyo3::types::PyModule;

mod dsa;
pub(crate) mod rsa;
pub(crate) mod support;

pub(crate) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    let signature = PyModule::new(module.py(), "signature")?;
    signature.add_class::<dsa::Dsa>()?;
    signature.add_class::<dsa::DsaPrivateKey>()?;
    signature.add_class::<dsa::DsaPublicKey>()?;
    signature.add_class::<rsa::Rsa>()?;
    signature.add_class::<rsa::RsaPrivateKey>()?;
    signature.add_class::<rsa::RsaPublicKey>()?;
    module.add_submodule(&signature)
}
