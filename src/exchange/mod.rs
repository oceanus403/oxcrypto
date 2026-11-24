use pyo3::prelude::*;
use pyo3::types::PyModule;

mod bign;
mod ecdh;
pub(crate) mod x25519;
mod x448;

pub(crate) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    let exchange = PyModule::new(module.py(), "exchange")?;
    exchange.add_class::<ecdh::Ecdh>()?;
    exchange.add_class::<ecdh::EcdhPrivateKey>()?;
    exchange.add_class::<ecdh::EcdhPublicKey>()?;
    exchange.add_class::<bign::Bign>()?;
    exchange.add_class::<bign::BignPrivateKey>()?;
    exchange.add_class::<bign::BignPublicKey>()?;
    exchange.add_class::<x25519::Variant>()?;
    exchange.add_class::<x25519::PrivateKey>()?;
    exchange.add_class::<x25519::PublicKey>()?;
    exchange.add_class::<x448::Variant>()?;
    exchange.add_class::<x448::PrivateKey>()?;
    exchange.add_class::<x448::PublicKey>()?;
    module.add_submodule(&exchange)
}
