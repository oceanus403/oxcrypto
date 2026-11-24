use super::template::fixed_digest;

fixed_digest! {
    /// MD4 digest algorithms.
    Md4, "MD4", "oxcrypto.hash.md4" {
        Md4 => md4::Md4,
    }
}
