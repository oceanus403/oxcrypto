use super::block::block_cipher;

block_cipher! {
    /// Speck block cipher family.
    Speck, "SPECK", "oxcrypto.cipher.speck" {
        Speck32_64 = "SPECK32_64" => ::speck_cipher::Speck32_64,
        Speck48_72 = "SPECK48_72" => ::speck_cipher::Speck48_72,
        Speck48_96 = "SPECK48_96" => ::speck_cipher::Speck48_96,
        Speck64_96 = "SPECK64_96" => ::speck_cipher::Speck64_96,
        Speck64_128 = "SPECK64_128" => ::speck_cipher::Speck64_128,
        Speck96_96 = "SPECK96_96" => ::speck_cipher::Speck96_96,
        Speck96_144 = "SPECK96_144" => ::speck_cipher::Speck96_144,
        Speck128_128 = "SPECK128_128" => ::speck_cipher::Speck128_128,
        Speck128_192 = "SPECK128_192" => ::speck_cipher::Speck128_192,
        Speck128_256 = "SPECK128_256" => ::speck_cipher::Speck128_256,
    }
}
