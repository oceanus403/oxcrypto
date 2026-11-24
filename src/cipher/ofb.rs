use super::context::stream_mode;

stream_mode! {
    /// Output feedback (NIST SP 800-38A).
    Ofb, "OFB", "oxcrypto.cipher.ofb", Ofb
}
