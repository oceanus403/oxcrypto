use aead::consts::{U4, U6, U7, U8, U9, U10, U11, U12, U13, U14, U16};
use ccm::Ccm;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;

use super::template::{Backend, aead_family};

aead_family! {
    /// AES-CCM (NIST SP 800-38C, RFC 3610) with 7 to 13 byte nonces and 4 to 16 byte tags.
    AesCcm, "AES_CCM", AesCcmKey, "AesCcmKey", "oxcrypto.aead.ccm" options(tag_length = 16) {
        Aes128,
        Aes192,
        Aes256,
    }
}

macro_rules! nonce {
    ($cipher:ty, $tag:ty, $nonce:expr) => {
        match $nonce {
            7 => Backend::of::<Ccm<$cipher, $tag, U7>>(),
            8 => Backend::of::<Ccm<$cipher, $tag, U8>>(),
            9 => Backend::of::<Ccm<$cipher, $tag, U9>>(),
            10 => Backend::of::<Ccm<$cipher, $tag, U10>>(),
            11 => Backend::of::<Ccm<$cipher, $tag, U11>>(),
            12 => Backend::of::<Ccm<$cipher, $tag, U12>>(),
            13 => Backend::of::<Ccm<$cipher, $tag, U13>>(),
            _ => return Err(PyValueError::new_err("nonce must be 7 to 13 bytes")),
        }
    };
}

macro_rules! tag {
    ($cipher:ty, $tag:expr, $nonce:expr) => {
        match $tag {
            4 => nonce!($cipher, U4, $nonce),
            6 => nonce!($cipher, U6, $nonce),
            8 => nonce!($cipher, U8, $nonce),
            10 => nonce!($cipher, U10, $nonce),
            12 => nonce!($cipher, U12, $nonce),
            14 => nonce!($cipher, U14, $nonce),
            16 => nonce!($cipher, U16, $nonce),
            _ => {
                return Err(PyValueError::new_err(
                    "tag length must be 4, 6, 8, 10, 12, 14 or 16 bytes",
                ));
            }
        }
    };
}

impl AesCcm {
    fn backend(&self, tag_length: Option<usize>, nonce_length: Option<usize>) -> PyResult<Backend> {
        let (tag, nonce) = (tag_length.unwrap_or(16), nonce_length.unwrap_or(13));
        Ok(match self {
            Self::Aes128 => tag!(aes::Aes128, tag, nonce),
            Self::Aes192 => tag!(aes::Aes192, tag, nonce),
            Self::Aes256 => tag!(aes::Aes256, tag, nonce),
        })
    }
}
