use ghash::GHash;
use universal_hash::UniversalHash;

use super::template::{Finish, OneTime};
use crate::mac::template::mac_family;

impl Finish for GHash {
    fn finish(mut self, tail: &[u8]) -> universal_hash::Block<Self> {
        self.update_padded(tail);
        self.finalize()
    }
}

mac_family! {
    /// GHASH universal hash from NIST SP 800-38D (GCM), zero-padded.
    GHashFamily, "GHASH", "oxcrypto.universal_hash.ghash" {
        Ghash => OneTime<GHash>,
    }
}
