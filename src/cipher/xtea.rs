use super::block::block_cipher;

block_cipher! {
    /// XTEA block cipher (legacy).
    Xtea, "XTEA", "oxcrypto.cipher.xtea" {
        Xtea = "XTEA" => ::xtea::Xtea,
    }
}
