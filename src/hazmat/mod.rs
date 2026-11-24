use pyo3::prelude::*;
use pyo3::types::PyModule;

mod ascon;
mod bash_f;
mod decaf448;
mod hash_to_curve;
mod keccak;
mod ristretto255;
mod template;

pub(crate) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    let hazmat = PyModule::new(module.py(), "hazmat")?;
    hazmat.add_class::<ascon::Ascon>()?;
    hazmat.add_class::<bash_f::BashF>()?;
    hazmat.add_class::<decaf448::Decaf448>()?;
    hazmat.add_class::<hash_to_curve::HashToCurve>()?;
    hazmat.add_class::<keccak::Keccak>()?;
    hazmat.add_class::<ristretto255::Ristretto255>()?;
    module.add_submodule(&hazmat)
}
