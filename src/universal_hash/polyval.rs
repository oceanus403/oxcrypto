use polyval::Polyval;
use universal_hash::UniversalHash;

use super::template::{Finish, OneTime};
use crate::mac::template::mac_family;

impl Finish for Polyval {
    fn finish(mut self, tail: &[u8]) -> universal_hash::Block<Self> {
        self.update_padded(tail);
        self.finalize()
    }
}

mac_family! {
    /// POLYVAL universal hash from RFC 8452 (AES-GCM-SIV), zero-padded.
    PolyvalFamily, "POLYVAL", "oxcrypto.universal_hash.polyval" {
        Polyval => OneTime<Polyval>,
    }
}
