use super::template::fixed_digest;

fixed_digest! {
    /// Tiger digest algorithms.
    TigerFamily, "TIGER", "oxcrypto.hash.tiger" {
        Tiger => tiger::Tiger,
        Tiger2 => tiger::Tiger2,
    }
}
