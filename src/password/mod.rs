use pyo3::prelude::*;
use pyo3::types::PyModule;

mod argon2;
mod balloon;
mod bcrypt;
mod bcrypt_pbkdf;
mod legacy_crypt;
mod password_auth;
mod pbkdf2;
mod scrypt;
mod sha_crypt;
mod support;
mod yescrypt;

pub(crate) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    let password = PyModule::new(module.py(), "password")?;
    password.add_class::<argon2::Argon2Variant>()?;
    password.add_class::<argon2::Parameters>()?;
    password.add_class::<balloon::Variant>()?;
    password.add_class::<bcrypt::Variant>()?;
    password.add_class::<bcrypt_pbkdf::Variant>()?;
    password.add_class::<legacy_crypt::Variant>()?;
    password.add_class::<password_auth::Variant>()?;
    password.add_class::<pbkdf2::Variant>()?;
    password.add_class::<scrypt::Variant>()?;
    password.add_class::<sha_crypt::Variant>()?;
    password.add_class::<yescrypt::Variant>()?;
    module.add_submodule(&password)
}
