// `Base64Crypt` is deprecated upstream but still decodes legacy big-endian crypt(3) data.
#![allow(deprecated)]

use base64ct::{
    Base64 as Standard, Base64Bcrypt, Base64Crypt, Base64Pbkdf2, Base64ShaCrypt, Base64Unpadded,
    Base64Url, Base64UrlUnpadded,
};

use super::template::rfc4648_encoding;

rfc4648_encoding! {
    /// Constant-time Base64 encodings from RFC 4648 and password-hash formats.
    Base64, "BASE64", "oxcrypto.encoding.base64", base64ct::Encoding {
        Standard => Standard,
        StandardUnpadded => Base64Unpadded,
        UrlSafe => Base64Url,
        UrlSafeUnpadded => Base64UrlUnpadded,
        Bcrypt => Base64Bcrypt,
        ShaCrypt => Base64ShaCrypt,
        Crypt => Base64Crypt,
        Pbkdf2 => Base64Pbkdf2,
    }
}
