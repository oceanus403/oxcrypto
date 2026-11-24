use super::support::digest_kdf;

digest_kdf! {
    /// One-step KDF (NIST SP 800-56C Rev. 2 section 4.1, option 1) over SHA-1, SHA-2 and SHA-3.
    OneStepKdf, "ONE_STEP_KDF", "oxcrypto.kdf.one_step_kdf", one_step_kdf, other_info {
        Sha1 => sha1::Sha1,
        Sha224 => sha2::Sha224,
        Sha256 => sha2::Sha256,
        Sha384 => sha2::Sha384,
        Sha512 => sha2::Sha512,
        Sha512_224 => sha2::Sha512_224,
        Sha512_256 => sha2::Sha512_256,
        Sha3_224 => sha3::Sha3_224,
        Sha3_256 => sha3::Sha3_256,
        Sha3_384 => sha3::Sha3_384,
        Sha3_512 => sha3::Sha3_512,
    }
}
