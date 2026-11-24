use sha3::{Keccak224, Keccak256, Keccak256Full, Keccak384, Keccak512};

use super::template::fixed_digest;

fixed_digest! {
    /// Pre-standard Keccak hash algorithms.
    Keccak, "KECCAK", "oxcrypto.hash.keccak" {
        Keccak224 => Keccak224,
        Keccak256 => Keccak256,
        Keccak384 => Keccak384,
        Keccak512 => Keccak512,
        Keccak256Full => Keccak256Full,
    }
}
