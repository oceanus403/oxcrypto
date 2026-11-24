use super::block::block_cipher;

block_cipher! {
    /// Magma and GOST 28147-89 block ciphers.
    Magma, "MAGMA", "oxcrypto.cipher.magma" {
        Magma = "MAGMA" => ::magma::Magma,
        Gost89CryptoProA = "GOST89_CRYPTOPRO_A" => ::magma::Gost89CryptoProA,
        Gost89CryptoProB = "GOST89_CRYPTOPRO_B" => ::magma::Gost89CryptoProB,
        Gost89CryptoProC = "GOST89_CRYPTOPRO_C" => ::magma::Gost89CryptoProC,
        Gost89CryptoProD = "GOST89_CRYPTOPRO_D" => ::magma::Gost89CryptoProD,
    }
}
