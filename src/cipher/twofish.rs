use super::block::block_cipher;

block_cipher! {
    /// Twofish block cipher.
    Twofish, "TWOFISH", "oxcrypto.cipher.twofish" {
        Twofish = "TWOFISH" => ::twofish::Twofish,
    }
}
