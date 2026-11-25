use pyo3::prelude::*;
use zeroize::Zeroizing;

/// Secret material held in a zeroizing Rust buffer.
#[pyclass(module = "oxcrypto", frozen)]
pub(crate) struct SecretBytes(pub(crate) Zeroizing<Vec<u8>>);
