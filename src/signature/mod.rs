use pyo3::prelude::*;
use pyo3::types::PyModule;

mod blind_rsa;
mod bls;
mod dsa;
mod ecdsa;
mod fn_dsa;
mod ml_dsa;
pub(crate) mod rsa;
mod schnorr;
mod slh_dsa;
mod sr25519;
pub(crate) mod support;
pub(crate) mod template;
mod xmss;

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
    signature.add_class::<fn_dsa::Variant>()?;
    signature.add_class::<fn_dsa::PrivateKey>()?;
    signature.add_class::<fn_dsa::PublicKey>()?;
    signature.add_class::<ml_dsa::Variant>()?;
    signature.add_class::<ml_dsa::PrivateKey>()?;
    signature.add_class::<ml_dsa::PublicKey>()?;
    signature.add_class::<slh_dsa::Variant>()?;
    signature.add_class::<slh_dsa::PrivateKey>()?;
    signature.add_class::<slh_dsa::PublicKey>()?;
    signature.add_class::<xmss::Variant>()?;
    signature.add_class::<xmss::PrivateKey>()?;
    signature.add_class::<xmss::PublicKey>()?;
    signature.add_class::<bls::Variant>()?;
    signature.add_class::<bls::PrivateKey>()?;
    signature.add_class::<bls::PublicKey>()?;
    signature.add_class::<sr25519::Variant>()?;
    signature.add_class::<sr25519::PrivateKey>()?;
    signature.add_class::<sr25519::PublicKey>()?;
    signature.add_class::<blind_rsa::Variant>()?;
    signature.add_class::<blind_rsa::PrivateKey>()?;
    signature.add_class::<blind_rsa::PublicKey>()?;
    signature.add_class::<blind_rsa::Blinding>()?;
    module.add_submodule(&signature)
}
