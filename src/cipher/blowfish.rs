use super::block::block_cipher;

block_cipher! {
    /// Blowfish block cipher (legacy).
    Blowfish, "BLOWFISH", "oxcrypto.cipher.blowfish" {
        Blowfish = "BLOWFISH" => ::blowfish::Blowfish,
    }
}
