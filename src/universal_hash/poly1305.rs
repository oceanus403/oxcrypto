use poly1305::Poly1305;

use super::template::{Finish, OneTime};
use crate::mac::template::mac_family;

impl Finish for Poly1305 {
    fn finish(self, tail: &[u8]) -> universal_hash::Block<Self> {
        self.compute_unpadded(tail)
    }
}

mac_family! {
    /// Poly1305 one-time authenticator from RFC 8439.
    Poly1305Family, "POLY1305", "oxcrypto.universal_hash.poly1305" {
        Poly1305 => OneTime<Poly1305>,
    }
}
