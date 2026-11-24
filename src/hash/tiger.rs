use super::template::fixed_digest;

fixed_digest! {
    /// Tiger digest algorithms.
    TigerFamily, "TIGER", "oxcrypto.hash.tiger" {
        Tiger => HashSpec::of::<tiger::Tiger>(),
        Tiger2 => HashSpec::of::<tiger::Tiger2>(),
    }
}
