use super::block::block_cipher;

block_cipher! {
    /// RC2 block cipher (RFC 2268, legacy).
    Rc2, "RC2", "oxcrypto.cipher.rc2" {
        Rc2 = "RC2" => ::rc2::Rc2,
    }
}
