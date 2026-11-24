use super::context::block_mode;

block_mode! {
    /// Cipher block chaining (NIST SP 800-38A).
    Cbc, "CBC", "oxcrypto.cipher.cbc", Cbc
}
