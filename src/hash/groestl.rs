use super::template::fixed_digest;

fixed_digest! {
    /// Grøstl digest algorithms.
    Groestl, "GROESTL", "oxcrypto.hash.groestl" {
        Groestl224 => groestl::Groestl224,
        Groestl256 => groestl::Groestl256,
        Groestl384 => groestl::Groestl384,
        Groestl512 => groestl::Groestl512,
    }
}
