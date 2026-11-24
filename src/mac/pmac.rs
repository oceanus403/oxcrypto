use digest::consts::{U12, U16};

use super::template::mac_family;

mac_family! {
    /// PMAC (Black and Rogaway) over RustCrypto block ciphers.
    Pmac, "PMAC", "oxcrypto.mac.pmac" {
        Aes128 => pmac::Pmac<aes::Aes128>,
        Aes192 => pmac::Pmac<aes::Aes192>,
        Aes256 => pmac::Pmac<aes::Aes256>,
        Aria128 => pmac::Pmac<aria::Aria128>,
        Aria192 => pmac::Pmac<aria::Aria192>,
        Aria256 => pmac::Pmac<aria::Aria256>,
        BeltBlock => pmac::Pmac<belt_block::BeltBlock>,
        Blowfish => pmac::Pmac<blowfish::Blowfish>,
        BlowfishLe => pmac::Pmac<blowfish::BlowfishLE>,
        Camellia128 => pmac::Pmac<camellia::Camellia128>,
        Camellia192 => pmac::Pmac<camellia::Camellia192>,
        Camellia256 => pmac::Pmac<camellia::Camellia256>,
        Cast5 => pmac::Pmac<cast5::Cast5>,
        Cast6 => pmac::Pmac<cast6::Cast6>,
        Des => pmac::Pmac<des::Des>,
        Gift128 => pmac::Pmac<gift_cipher::Gift128>,
        Gost89CryptoProA => pmac::Pmac<magma::Gost89CryptoProA>,
        Gost89CryptoProB => pmac::Pmac<magma::Gost89CryptoProB>,
        Gost89CryptoProC => pmac::Pmac<magma::Gost89CryptoProC>,
        Gost89CryptoProD => pmac::Pmac<magma::Gost89CryptoProD>,
        Gost89Test => pmac::Pmac<magma::Gost89Test>,
        Idea => pmac::Pmac<idea::Idea>,
        Kuznyechik => pmac::Pmac<kuznyechik::Kuznyechik>,
        Magma => pmac::Pmac<magma::Magma>,
        Rc2 => pmac::Pmac<rc2::Rc2>,
        Rc5_32_12_16 => pmac::Pmac<rc5::RC5<u32, U12, U16>>,
        Serpent => pmac::Pmac<serpent::Serpent>,
        Sm4 => pmac::Pmac<sm4::Sm4>,
        Speck128_128 => pmac::Pmac<speck_cipher::Speck128_128>,
        Speck128_192 => pmac::Pmac<speck_cipher::Speck128_192>,
        Speck128_256 => pmac::Pmac<speck_cipher::Speck128_256>,
        Speck64_128 => pmac::Pmac<speck_cipher::Speck64_128>,
        Speck64_96 => pmac::Pmac<speck_cipher::Speck64_96>,
        TdesEde2 => pmac::Pmac<des::TdesEde2>,
        TdesEde3 => pmac::Pmac<des::TdesEde3>,
        TdesEee2 => pmac::Pmac<des::TdesEee2>,
        TdesEee3 => pmac::Pmac<des::TdesEee3>,
        Threefish256 => pmac::Pmac<threefish::Threefish256>,
        Twofish => pmac::Pmac<twofish::Twofish>,
    }
}
