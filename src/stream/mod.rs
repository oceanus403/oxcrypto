use pyo3::prelude::*;
use pyo3::types::PyModule;

mod chacha20;
mod hc_256;
mod rabbit;
mod rc4;
mod salsa20;
mod template;

pub(crate) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    let stream = PyModule::new(module.py(), "stream")?;
    stream.add_class::<chacha20::ChaChaKey>()?;
    stream.add_class::<chacha20::ChaCha>()?;
    stream.add_class::<chacha20::ChaChaCipher>()?;
    stream.add_class::<hc_256::Hc256Key>()?;
    stream.add_class::<hc_256::Hc256>()?;
    stream.add_class::<hc_256::Hc256Cipher>()?;
    stream.add_class::<rabbit::RabbitKey>()?;
    stream.add_class::<rabbit::Rabbit>()?;
    stream.add_class::<rabbit::RabbitCipher>()?;
    stream.add_class::<rc4::Rc4Key>()?;
    stream.add_class::<rc4::Rc4>()?;
    stream.add_class::<rc4::Rc4Cipher>()?;
    stream.add_class::<salsa20::SalsaKey>()?;
    stream.add_class::<salsa20::Salsa>()?;
    stream.add_class::<salsa20::SalsaCipher>()?;
    module.add_submodule(&stream)
}
