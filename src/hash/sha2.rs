use sha2::{Sha224, Sha256, Sha384, Sha512, Sha512_224, Sha512_256};

use super::template::fixed_digest;

fixed_digest! {
    /// SHA-2 algorithms provided by RustCrypto.
    Sha2, "SHA2", "oxcrypto.hash.sha2" {
        Sha224 => Sha224,
        Sha256 => Sha256,
        Sha384 => Sha384,
        Sha512 => Sha512,
        Sha512_224 => Sha512_224,
        Sha512_256 => Sha512_256,
    }
}
