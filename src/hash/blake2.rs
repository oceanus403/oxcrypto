use super::template::fixed_digest;

fixed_digest! {
    /// BLAKE2 digest algorithms.
    Blake2, "BLAKE2", "oxcrypto.hash.blake2" {
        Blake2b128 => HashSpec::of::<blake2::Blake2b128>(),
        Blake2b256 => HashSpec::of::<blake2::Blake2b256>(),
        Blake2b512 => HashSpec::of::<blake2::Blake2b512>(),
        Blake2s128 => HashSpec::of::<blake2::Blake2s128>(),
        Blake2s256 => HashSpec::of::<blake2::Blake2s256>(),
    }
}
