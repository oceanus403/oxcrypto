use super::block::block_cipher;

block_cipher! {
    /// CAST5 block cipher (RFC 2144, legacy).
    Cast5, "CAST5", "oxcrypto.cipher.cast5" {
        Cast5 = "CAST5" => ::cast5::Cast5,
    }
}
