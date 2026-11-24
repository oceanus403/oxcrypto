use pyo3::prelude::*;
use pyo3::types::PyModule;

mod base16;
mod base32;
mod base64;
mod pem;
mod template;

pub(crate) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    let encoding = PyModule::new(module.py(), "encoding")?;
    encoding.add_class::<base16::Base16>()?;
    encoding.add_class::<base32::Base32>()?;
    encoding.add_class::<base64::Base64>()?;
    encoding.add_class::<pem::Pem>()?;
    module.add_submodule(&encoding)
}
