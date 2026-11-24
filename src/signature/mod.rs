use pyo3::prelude::*;
use pyo3::types::PyModule;

mod dsa;
mod ecdsa;
pub(crate) mod rsa;
mod schnorr;
pub(crate) mod support;
pub(crate) mod template;

pub(crate) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    let signature = PyModule::new(module.py(), "signature")?;
    signature.add_class::<dsa::Dsa>()?;
    signature.add_class::<dsa::DsaPrivateKey>()?;
    signature.add_class::<dsa::DsaPublicKey>()?;
    signature.add_class::<rsa::Rsa>()?;
    signature.add_class::<rsa::RsaPrivateKey>()?;
    signature.add_class::<rsa::RsaPublicKey>()?;
    signature.add_class::<ecdsa::Ecdsa>()?;
    signature.add_class::<ecdsa::EcdsaPrivateKey>()?;
    signature.add_class::<ecdsa::EcdsaPublicKey>()?;
    signature.add_class::<schnorr::Schnorr>()?;
    signature.add_class::<schnorr::SchnorrPrivateKey>()?;
    signature.add_class::<schnorr::SchnorrPublicKey>()?;
    module.add_submodule(&signature)
}
