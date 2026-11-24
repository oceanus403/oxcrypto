use super::context::block_mode;

block_mode! {
    /// Propagating cipher block chaining.
    Pcbc, "PCBC", "oxcrypto.cipher.pcbc", Pcbc
}
