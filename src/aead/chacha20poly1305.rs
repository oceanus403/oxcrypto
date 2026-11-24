use super::template::aead_family;

aead_family! {
    /// ChaCha20-Poly1305 (RFC 8439), XChaCha20-Poly1305 and their reduced-round variants.
    ChaCha20Poly1305, "CHACHA20_POLY1305", ChaCha20Poly1305Key, "ChaCha20Poly1305Key",
        "oxcrypto.aead.chacha20poly1305" {
        #[pyo3(name = "CHACHA20")]
        ChaCha20 => chacha20poly1305::ChaCha20Poly1305,
        #[pyo3(name = "XCHACHA20")]
        XChaCha20 => chacha20poly1305::XChaCha20Poly1305,
        #[pyo3(name = "CHACHA8")]
        ChaCha8 => chacha20poly1305::ChaCha8Poly1305,
        #[pyo3(name = "CHACHA12")]
        ChaCha12 => chacha20poly1305::ChaCha12Poly1305,
        #[pyo3(name = "XCHACHA8")]
        XChaCha8 => chacha20poly1305::XChaCha8Poly1305,
        #[pyo3(name = "XCHACHA12")]
        XChaCha12 => chacha20poly1305::XChaCha12Poly1305,
    }
}
