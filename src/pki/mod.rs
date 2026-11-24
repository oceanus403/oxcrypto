use pyo3::prelude::*;
use pyo3::types::PyModule;

mod cms;
mod keys;
mod path;
mod x509;

pub(crate) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    let pki = PyModule::new(module.py(), "pki")?;
    pki.add_class::<x509::X509>()?;
    pki.add_class::<x509::Certificate>()?;
    pki.add_class::<x509::CertificateSigningRequest>()?;
    pki.add_class::<x509::CertificateRevocationList>()?;
    pki.add_class::<path::WebPki>()?;
    pki.add_class::<cms::Cms>()?;
    module.add_submodule(&pki)
}
