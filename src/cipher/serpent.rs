use super::block::block_cipher;

block_cipher! {
    /// Serpent block cipher.
    Serpent, "SERPENT", "oxcrypto.cipher.serpent" {
        Serpent = "SERPENT" => ::serpent::Serpent,
    }
}
