use pyo3::prelude::*;
use pyo3::types::PyModule;

mod ecdh;

pub(crate) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    let exchange = PyModule::new(module.py(), "exchange")?;
    exchange.add_class::<ecdh::Ecdh>()?;
    exchange.add_class::<ecdh::EcdhPrivateKey>()?;
    exchange.add_class::<ecdh::EcdhPublicKey>()?;
    module.add_submodule(&exchange)
}
