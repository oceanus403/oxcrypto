use salsa20::{Salsa8, Salsa12, Salsa20, XSalsa8, XSalsa12, XSalsa20};

use super::template::{seekable, stream_cipher};

stream_cipher! { seekable
    /// Salsa20 and its reduced-round and 192-bit-nonce (XSalsa) variants.
    Salsa, "SALSA", SalsaKey, "SalsaKey", 32, 32..=32, SalsaCipher, "SalsaCipher", "oxcrypto.stream.salsa20" {
        Salsa8 => seekable::<Salsa8>,
        Salsa12 => seekable::<Salsa12>,
        Salsa20 => seekable::<Salsa20>,
        Xsalsa8 => seekable::<XSalsa8>,
        Xsalsa12 => seekable::<XSalsa12>,
        Xsalsa20 => seekable::<XSalsa20>,
    }
}
