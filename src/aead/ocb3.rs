use aead::consts::{U8, U12, U16};
use ocb3::Ocb3;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;

use super::template::{Backend, aead_family};

aead_family! {
    /// AES-OCB3 (RFC 7253) with a 96-bit nonce and a 64, 96 or 128-bit tag.
    AesOcb3, "AES_OCB3", AesOcb3Key, "AesOcb3Key", "oxcrypto.aead.ocb3" options(tag_length = 16) {
        Aes128,
        Aes192,
        Aes256,
    }
}

macro_rules! tag {
    ($cipher:ty, $tag:expr) => {
        match $tag {
            8 => Backend::of::<Ocb3<$cipher, U12, U8>>(),
            12 => Backend::of::<Ocb3<$cipher, U12, U12>>(),
            16 => Backend::of::<Ocb3<$cipher, U12, U16>>(),
            _ => {
                return Err(PyValueError::new_err(
                    "tag length must be 8, 12 or 16 bytes",
                ))
            }
        }
    };
}

impl AesOcb3 {
    fn backend(
        &self,
        tag_length: Option<usize>,
        _nonce_length: Option<usize>,
    ) -> PyResult<Backend> {
        let tag = tag_length.unwrap_or(16);
        Ok(match self {
            Self::Aes128 => tag!(aes::Aes128, tag),
            Self::Aes192 => tag!(aes::Aes192, tag),
            Self::Aes256 => tag!(aes::Aes256, tag),
        })
    }
}
