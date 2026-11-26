use pyo3::exceptions::PyTypeError;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyModule};

use crate::secret::SecretBytes;

mod aes_kw;
mod belt_kwp;

fn key_material<'a>(key: &'a Bound<'_, PyAny>) -> PyResult<&'a [u8]> {
    if let Ok(secret) = key.cast::<SecretBytes>() {
        Ok(&secret.get().0)
    } else {
        key.cast::<PyBytes>()
            .map(|bytes| bytes.as_bytes())
            .map_err(|_| PyTypeError::new_err("key material must be bytes or SecretBytes"))
    }
}

pub(crate) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    let keywrap = PyModule::new(module.py(), "keywrap")?;
    keywrap.add_class::<aes_kw::AesKw>()?;
    keywrap.add_class::<belt_kwp::BeltKwp>()?;
    module.add_submodule(&keywrap)
}
