use digest::common::{Key, KeySizeUser};
use digest::consts::U8;
use digest::{FixedOutput, KeyInit, MacMarker, Output, OutputSizeUser, Update};

use super::template::mac_family;

/// belt-mac truncated to the 64-bit tag defined by STB 34.101.31-2020;
/// `belt_mac::BeltMac` returns the full 128-bit block.
#[derive(Clone)]
pub(super) struct BeltMac64(belt_mac::BeltMac);

impl KeySizeUser for BeltMac64 {
    type KeySize = <belt_mac::BeltMac as KeySizeUser>::KeySize;
}

impl KeyInit for BeltMac64 {
    fn new(key: &Key<Self>) -> Self {
        Self(belt_mac::BeltMac::new(key))
    }
}

impl OutputSizeUser for BeltMac64 {
    type OutputSize = U8;
}

impl MacMarker for BeltMac64 {}

impl Update for BeltMac64 {
    fn update(&mut self, data: &[u8]) {
        Update::update(&mut self.0, data);
    }
}

impl FixedOutput for BeltMac64 {
    fn finalize_into(self, out: &mut Output<Self>) {
        out.copy_from_slice(&self.0.finalize_fixed()[..8]);
    }
}

mac_family! {
    /// belt-mac from STB 34.101.31-2020.
    BeltMac, "BELT_MAC", "oxcrypto.mac.belt_mac" {
        BeltMac => BeltMac64,
    }
}
