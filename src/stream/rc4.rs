use super::template::{forward_key_only, stream_cipher};

stream_cipher! { forward
    /// RC4 (legacy). It takes no nonce, so `nonce` must be empty.
    Rc4, "RC4", Rc4Cipher, "Rc4Cipher", "oxcrypto.stream.rc4" {
        Rc4 => |key, nonce| forward_key_only::<rc4::Rc4>(key, nonce, "key must be 1 to 256 bytes"),
    }
}
