use super::template::fixed_digest;

fixed_digest! {
    /// FSB digest algorithms.
    Fsb, "FSB", "oxcrypto.hash.fsb" {
        Fsb160 => fsb::Fsb160,
        Fsb224 => fsb::Fsb224,
        Fsb256 => fsb::Fsb256,
        Fsb384 => fsb::Fsb384,
        Fsb512 => fsb::Fsb512,
    }
}
