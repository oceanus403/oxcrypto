use sha3::{Keccak224, Keccak256, Keccak256Full, Keccak384, Keccak512};

use super::template::fixed_digest;

fixed_digest! {
    /// Pre-standard Keccak hash algorithms.
    Keccak, "KECCAK", "oxcrypto.hash.keccak" {
        Keccak224 => HashSpec::of::<Keccak224>(),
        Keccak256 => HashSpec::of::<Keccak256>(),
        Keccak384 => HashSpec::of::<Keccak384>(),
        Keccak512 => HashSpec::of::<Keccak512>(),
        Keccak256Full => HashSpec::of::<Keccak256Full>(),
    }
}
