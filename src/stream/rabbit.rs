use super::template::{forward, forward_key_only, stream_cipher};

stream_cipher! { forward
    /// Rabbit (RFC 4503), with or without IV setup.
    Rabbit, "RABBIT", RabbitCipher, "RabbitCipher", "oxcrypto.stream.rabbit" {
        Rabbit => forward::<rabbit::Rabbit>,
        RabbitKeyOnly => |key, nonce| {
            forward_key_only::<rabbit::RabbitKeyOnly>(key, nonce, "key must be 16 bytes")
        },
    }
}
