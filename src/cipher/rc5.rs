use super::block::block_cipher;

block_cipher! {
    /// RC5 block cipher.
    Rc5, "RC5", "oxcrypto.cipher.rc5" {
        Rc5_8_12_4 = "RC5_8_12_4" => ::rc5::RC5<u8, ::cipher::typenum::U12, ::cipher::typenum::U4>,
        Rc5_16_16_8 = "RC5_16_16_8" => ::rc5::RC5<u16, ::cipher::typenum::U16, ::cipher::typenum::U8>,
        Rc5_32_12_16 = "RC5_32_12_16" => ::rc5::RC5<u32, ::cipher::typenum::U12, ::cipher::typenum::U16>,
        Rc5_32_16_16 = "RC5_32_16_16" => ::rc5::RC5<u32, ::cipher::typenum::U16, ::cipher::typenum::U16>,
        Rc5_64_24_24 = "RC5_64_24_24" => ::rc5::RC5<u64, ::cipher::typenum::U24, ::cipher::typenum::U24>,
    }
}
