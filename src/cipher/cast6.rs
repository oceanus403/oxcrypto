use super::block::block_cipher;

block_cipher! {
    /// CAST6 block cipher (RFC 2612).
    Cast6, "CAST6", "oxcrypto.cipher.cast6" {
        Cast6 = "CAST6" => ::cast6::Cast6,
    }
}
