use super::template::{forward, forward_key_only, stream_cipher};

stream_cipher! { forward
    /// Rabbit (RFC 4503), with or without IV setup.
    Rabbit, "RABBIT", RabbitKey, "RabbitKey", 16, 16..=16, RabbitCipher, "RabbitCipher", "oxcrypto.stream.rabbit" {
        Rabbit => forward::<rabbit::Rabbit>,
        RabbitKeyOnly => forward_key_only::<rabbit::RabbitKeyOnly>,
    }
}
