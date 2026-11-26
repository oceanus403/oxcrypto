use super::template::{forward, stream_cipher};

stream_cipher! { forward
    /// HC-256 from the eSTREAM software portfolio.
    Hc256, "HC256", Hc256Key, "Hc256Key", 32, 32..=32, Hc256Cipher, "Hc256Cipher", "oxcrypto.stream.hc_256" {
        Hc256 => forward::<hc_256::Hc256>,
    }
}
