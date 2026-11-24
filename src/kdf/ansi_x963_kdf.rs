use super::support::digest_kdf;

digest_kdf! {
    /// ANSI X9.63 KDF (SEC 1 v2.0 section 3.6.1) over SHA-1, SHA-2 and SHA-3.
    AnsiX963Kdf, "ANSI_X963_KDF", "oxcrypto.kdf.ansi_x963_kdf", ansi_x963_kdf, shared_info {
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
