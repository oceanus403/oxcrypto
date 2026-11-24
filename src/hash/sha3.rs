use sha3::{Sha3_224, Sha3_256, Sha3_384, Sha3_512};

use super::template::fixed_digest;

fixed_digest! {
    /// Fixed-output SHA-3 algorithms.
    Sha3, "SHA3", "oxcrypto.hash.sha3" {
        Sha3_224 => HashSpec::with_oid::<Sha3_224>(),
        Sha3_256 => HashSpec::with_oid::<Sha3_256>(),
        Sha3_384 => HashSpec::with_oid::<Sha3_384>(),
        Sha3_512 => HashSpec::with_oid::<Sha3_512>(),
    }
}
