use digest::consts::{U12, U16};

use super::template::mac_family;

mac_family! {
    /// CMAC (OMAC1) from NIST SP 800-38B over RustCrypto block ciphers.
    Cmac, "CMAC", "oxcrypto.mac.cmac" {
        Aes128 => cmac::Cmac<aes::Aes128>,
        Aes192 => cmac::Cmac<aes::Aes192>,
        Aes256 => cmac::Cmac<aes::Aes256>,
        Aria128 => cmac::Cmac<aria::Aria128>,
        Aria192 => cmac::Cmac<aria::Aria192>,
        Aria256 => cmac::Cmac<aria::Aria256>,
        BeltBlock => cmac::Cmac<belt_block::BeltBlock>,
        Blowfish => cmac::Cmac<blowfish::Blowfish>,
        BlowfishLe => cmac::Cmac<blowfish::BlowfishLE>,
        Camellia128 => cmac::Cmac<camellia::Camellia128>,
        Camellia192 => cmac::Cmac<camellia::Camellia192>,
        Camellia256 => cmac::Cmac<camellia::Camellia256>,
        Cast5 => cmac::Cmac<cast5::Cast5>,
        Cast6 => cmac::Cmac<cast6::Cast6>,
        Des => cmac::Cmac<des::Des>,
        Gift128 => cmac::Cmac<gift_cipher::Gift128>,
        Gost89CryptoProA => cmac::Cmac<magma::Gost89CryptoProA>,
        Gost89CryptoProB => cmac::Cmac<magma::Gost89CryptoProB>,
        Gost89CryptoProC => cmac::Cmac<magma::Gost89CryptoProC>,
        Gost89CryptoProD => cmac::Cmac<magma::Gost89CryptoProD>,
        Gost89Test => cmac::Cmac<magma::Gost89Test>,
        Idea => cmac::Cmac<idea::Idea>,
        Kuznyechik => cmac::Cmac<kuznyechik::Kuznyechik>,
        Magma => cmac::Cmac<magma::Magma>,
        Rc2 => cmac::Cmac<rc2::Rc2>,
        Rc5_32_12_16 => cmac::Cmac<rc5::RC5<u32, U12, U16>>,
        Serpent => cmac::Cmac<serpent::Serpent>,
        Sm4 => cmac::Cmac<sm4::Sm4>,
        Speck128_128 => cmac::Cmac<speck_cipher::Speck128_128>,
        Speck128_192 => cmac::Cmac<speck_cipher::Speck128_192>,
        Speck128_256 => cmac::Cmac<speck_cipher::Speck128_256>,
        Speck64_128 => cmac::Cmac<speck_cipher::Speck64_128>,
        Speck64_96 => cmac::Cmac<speck_cipher::Speck64_96>,
        TdesEde2 => cmac::Cmac<des::TdesEde2>,
        TdesEde3 => cmac::Cmac<des::TdesEde3>,
        TdesEee2 => cmac::Cmac<des::TdesEee2>,
        TdesEee3 => cmac::Cmac<des::TdesEee3>,
        Threefish256 => cmac::Cmac<threefish::Threefish256>,
        Twofish => cmac::Cmac<twofish::Twofish>,
    }
}
