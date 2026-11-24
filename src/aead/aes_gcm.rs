use super::template::aead_family;

aead_family! {
    /// AES-GCM (NIST SP 800-38D) with a 96-bit nonce and a 128-bit tag.
    AesGcm, "AES_GCM", AesGcmKey, "AesGcmKey", "oxcrypto.aead.aes_gcm" {
        Aes128 => aes_gcm::Aes128Gcm,
        Aes192 => aes_gcm::AesGcm<aes::Aes192, aead::consts::U12>,
        Aes256 => aes_gcm::Aes256Gcm,
    }
}
