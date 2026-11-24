use super::context::stream_mode;

stream_mode! {
    /// Full-block cipher feedback (NIST SP 800-38A).
    Cfb, "CFB", "oxcrypto.cipher.cfb", Cfb
}
