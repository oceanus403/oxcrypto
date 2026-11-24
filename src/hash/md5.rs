use super::template::fixed_digest;

fixed_digest! {
    /// MD5 digest algorithms.
    Md5, "MD5", "oxcrypto.hash.md5" {
        Md5 => md5::Md5,
    }
}
