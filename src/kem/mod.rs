use pyo3::prelude::*;
use pyo3::types::PyModule;

mod dhkem;
mod frodo_kem;
mod hqc_kem;
mod ml_kem;
mod sntrup_kem;
mod template;
mod x_wing;

pub(crate) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    let kem = PyModule::new(module.py(), "kem")?;
    kem.add_class::<dhkem::DhKem>()?;
    kem.add_class::<dhkem::DhKemPrivateKey>()?;
    kem.add_class::<dhkem::DhKemPublicKey>()?;
    kem.add_class::<frodo_kem::FrodoKem>()?;
    kem.add_class::<frodo_kem::FrodoKemPrivateKey>()?;
    kem.add_class::<frodo_kem::FrodoKemPublicKey>()?;
    kem.add_class::<hqc_kem::Hqc>()?;
    kem.add_class::<hqc_kem::HqcPrivateKey>()?;
    kem.add_class::<hqc_kem::HqcPublicKey>()?;
    kem.add_class::<ml_kem::MlKem>()?;
    kem.add_class::<ml_kem::MlKemPrivateKey>()?;
    kem.add_class::<ml_kem::MlKemPublicKey>()?;
    kem.add_class::<sntrup_kem::Sntrup>()?;
    kem.add_class::<sntrup_kem::SntrupPrivateKey>()?;
    kem.add_class::<sntrup_kem::SntrupPublicKey>()?;
    kem.add_class::<x_wing::XWing>()?;
    kem.add_class::<x_wing::XWingPrivateKey>()?;
    kem.add_class::<x_wing::XWingPublicKey>()?;
    module.add_submodule(&kem)
}
