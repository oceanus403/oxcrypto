use pyo3::prelude::*;

mod encoding;
mod errors;
mod hash;
mod hazmat;
mod kdf;
mod mac;
mod password;
mod random;
mod stream;
mod xof;

#[pymodule]
fn _native(module: &Bound<'_, PyModule>) -> PyResult<()> {
    encoding::register(module)?;
    errors::register(module)?;
    hash::register(module)?;
    hazmat::register(module)?;
    kdf::register(module)?;
    mac::register(module)?;
    password::register(module)?;
    random::register(module)?;
    stream::register(module)?;
    xof::register(module)
}
