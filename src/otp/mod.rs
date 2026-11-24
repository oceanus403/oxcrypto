use pyo3::prelude::*;
use pyo3::types::PyModule;

mod totp;

pub(crate) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    let otp = PyModule::new(module.py(), "otp")?;
    otp.add_class::<totp::Hotp>()?;
    otp.add_class::<totp::TotpFunction>()?;
    module.add_submodule(&otp)
}
