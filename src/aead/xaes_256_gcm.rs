use super::template::aead_family;

aead_family! {
    /// XAES-256-GCM (C2SP) with a 192-bit nonce.
    Xaes256GcmFamily, "XAES_256_GCM", Xaes256GcmKey, "XAES256GCMKey",
        "oxcrypto.aead.xaes_256_gcm" {
        #[pyo3(name = "XAES_256_GCM")]
        Xaes256Gcm => xaes_256_gcm::Xaes256Gcm,
    }
}
