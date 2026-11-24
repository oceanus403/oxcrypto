use pyo3::prelude::*;
use pyo3::types::PyModule;

mod aegis;
mod aes_gcm;
mod aes_gcm_siv;
mod aes_siv;
mod belt_dwp;
mod ccm;
mod chacha20poly1305;
mod deoxys;
mod eax;
mod ocb3;
pub(crate) mod stream;
mod template;
mod xaes_256_gcm;
mod xoodyak;

pub(crate) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    let aead = PyModule::new(module.py(), "aead")?;
    aead.add_class::<aegis::Aegis>()?;
    aead.add_class::<aegis::AegisKey>()?;
    aead.add_class::<aes_gcm::AesGcm>()?;
    aead.add_class::<aes_gcm::AesGcmKey>()?;
    aead.add_class::<aes_gcm_siv::AesGcmSiv>()?;
    aead.add_class::<aes_gcm_siv::AesGcmSivKey>()?;
    aead.add_class::<aes_siv::AesSiv>()?;
    aead.add_class::<aes_siv::AesSivKey>()?;
    aead.add_class::<belt_dwp::BeltDwpFamily>()?;
    aead.add_class::<belt_dwp::BeltDwpKey>()?;
    aead.add_class::<ccm::AesCcm>()?;
    aead.add_class::<ccm::AesCcmKey>()?;
    aead.add_class::<chacha20poly1305::ChaCha20Poly1305>()?;
    aead.add_class::<chacha20poly1305::ChaCha20Poly1305Key>()?;
    aead.add_class::<deoxys::DeoxysFamily>()?;
    aead.add_class::<deoxys::DeoxysKey>()?;
    aead.add_class::<eax::AesEax>()?;
    aead.add_class::<eax::EaxKey>()?;
    aead.add_class::<ocb3::AesOcb3>()?;
    aead.add_class::<ocb3::AesOcb3Key>()?;
    aead.add_class::<xaes_256_gcm::Xaes256GcmFamily>()?;
    aead.add_class::<xaes_256_gcm::Xaes256GcmKey>()?;
    aead.add_class::<xoodyak::XoodyakFamily>()?;
    aead.add_class::<xoodyak::XoodyakKey>()?;
    stream::register(&aead)?;
    module.add_submodule(&aead)
}
