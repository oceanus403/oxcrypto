use super::template::fixed_digest;

fixed_digest! {
    /// Ascon-Hash256 digest algorithms.
    AsconHash256Family, "ASCON_HASH256", "oxcrypto.hash.ascon_hash256" {
        AsconHash256 => HashSpec::of::<ascon_hash256::AsconHash256>(),
    }
}
