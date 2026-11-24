use super::template::fixed_digest;

fixed_digest! {
    /// BelT digest algorithms.
    BeltHashFamily, "BELT_HASH", "oxcrypto.hash.belt_hash" {
        BeltHash => belt_hash::BeltHash,
    }
}
