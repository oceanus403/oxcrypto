use super::context::stream_mode;

stream_mode! {
    /// 8-bit cipher feedback (NIST SP 800-38A).
    Cfb8, "CFB8", "oxcrypto.cipher.cfb8", Cfb8
}
