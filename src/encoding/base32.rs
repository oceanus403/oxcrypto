use base32ct::{Base32 as Lower, Base32Unpadded, Base32Upper, Base32UpperUnpadded};

use super::template::rfc4648_encoding;

rfc4648_encoding! {
    /// Constant-time Base32 encodings from RFC 4648.
    Base32, "BASE32", "oxcrypto.encoding.base32", base32ct::Encoding {
        Upper => Base32Upper,
        UpperUnpadded => Base32UpperUnpadded,
        Lower => Lower,
        LowerUnpadded => Base32Unpadded,
    }
}
