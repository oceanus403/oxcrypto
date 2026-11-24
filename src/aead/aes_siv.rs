use super::template::aead_family;

aead_family! {
    /// AES-SIV (RFC 5297) with CMAC or PMAC, a 128-bit nonce and a 128-bit synthetic IV.
    AesSiv, "AES_SIV", AesSivKey, "AesSivKey", "oxcrypto.aead.aes_siv" {
        Aes128Cmac => aes_siv::Aes128SivAead,
        Aes256Cmac => aes_siv::Aes256SivAead,
        Aes128Pmac => aes_siv::Aes128PmacSivAead,
        Aes256Pmac => aes_siv::Aes256PmacSivAead,
    }
}
