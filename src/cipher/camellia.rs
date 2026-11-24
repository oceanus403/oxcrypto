use super::block::block_cipher;

block_cipher! {
    /// Camellia block cipher (RFC 3713).
    Camellia, "CAMELLIA", "oxcrypto.cipher.camellia" {
        Camellia128 = "CAMELLIA128" => ::camellia::Camellia128,
        Camellia192 = "CAMELLIA192" => ::camellia::Camellia192,
        Camellia256 = "CAMELLIA256" => ::camellia::Camellia256,
    }
}
