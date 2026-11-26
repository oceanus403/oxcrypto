use chacha20::{ChaCha8, ChaCha12, ChaCha20, ChaCha20Legacy, XChaCha8, XChaCha12, XChaCha20};

use super::template::{seekable, stream_cipher};

stream_cipher! { seekable
    /// ChaCha stream ciphers: RFC 8439 (96-bit nonce), XChaCha (192-bit nonce), and the
    /// original 64-bit-nonce ChaCha20.
    ChaCha, "CHACHA", ChaChaKey, "ChaChaKey", 32, 32..=32, ChaChaCipher, "ChaChaCipher", "oxcrypto.stream.chacha20" {
        Chacha8 => seekable::<ChaCha8>,
        Chacha12 => seekable::<ChaCha12>,
        Chacha20 => seekable::<ChaCha20>,
        Xchacha8 => seekable::<XChaCha8>,
        Xchacha12 => seekable::<XChaCha12>,
        Xchacha20 => seekable::<XChaCha20>,
        Chacha20Legacy => seekable::<ChaCha20Legacy>,
    }
}
