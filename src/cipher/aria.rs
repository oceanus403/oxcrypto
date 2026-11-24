use super::block::block_cipher;

block_cipher! {
    /// ARIA block cipher (RFC 5794).
    Aria, "ARIA", "oxcrypto.cipher.aria" {
        Aria128 = "ARIA128" => ::aria::Aria128,
        Aria192 = "ARIA192" => ::aria::Aria192,
        Aria256 = "ARIA256" => ::aria::Aria256,
    }
}
