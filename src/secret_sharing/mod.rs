use pyo3::prelude::*;
use pyo3::types::PyModule;

mod shamir;
mod vss;

pub(crate) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    let secret_sharing = PyModule::new(module.py(), "secret_sharing")?;
    secret_sharing.add_class::<shamir::Shamir>()?;
    secret_sharing.add_class::<vss::Feldman>()?;
    secret_sharing.add_class::<vss::Pedersen>()?;
    module.add_submodule(&secret_sharing)
}

fn error(error: vsss_rs::Error) -> PyErr {
    pyo3::exceptions::PyValueError::new_err(error.to_string())
}

fn rng() -> rand_core::UnwrapErr<getrandom::SysRng> {
    rand_core::UnwrapErr(getrandom::SysRng)
}
