use super::block::block_cipher;

block_cipher! {
    /// AES block cipher (FIPS 197).
    Aes, "AES", "oxcrypto.cipher.aes" {
        Aes128 = "AES128" => ::aes::Aes128,
        Aes192 = "AES192" => ::aes::Aes192,
        Aes256 = "AES256" => ::aes::Aes256,
    }
}
