use super::template::aead_family;

aead_family! {
    /// AES-GCM-SIV (RFC 8452), nonce-misuse resistant.
    AesGcmSiv, "AES_GCM_SIV", AesGcmSivKey, "AesGcmSivKey", "oxcrypto.aead.aes_gcm_siv" {
        Aes128 => aes_gcm_siv::Aes128GcmSiv,
        Aes256 => aes_gcm_siv::Aes256GcmSiv,
    }
}
