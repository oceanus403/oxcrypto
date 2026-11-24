use aead::consts::{U4, U5, U6, U7, U8, U9, U10, U11, U12, U13, U14, U15, U16};
use eax::Eax;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;

use super::template::{Backend, aead_family};

aead_family! {
    /// EAX mode with AES, a 128-bit nonce and 4 to 16 byte tags.
    AesEax, "EAX", EaxKey, "EaxKey", "oxcrypto.aead.eax" options(tag_length = 16) {
        Aes128,
        Aes192,
        Aes256,
    }
}

macro_rules! tag {
    ($cipher:ty, $tag:expr) => {
        match $tag {
            4 => Backend::of::<Eax<$cipher, U4>>(),
            5 => Backend::of::<Eax<$cipher, U5>>(),
            6 => Backend::of::<Eax<$cipher, U6>>(),
            7 => Backend::of::<Eax<$cipher, U7>>(),
            8 => Backend::of::<Eax<$cipher, U8>>(),
            9 => Backend::of::<Eax<$cipher, U9>>(),
            10 => Backend::of::<Eax<$cipher, U10>>(),
            11 => Backend::of::<Eax<$cipher, U11>>(),
            12 => Backend::of::<Eax<$cipher, U12>>(),
            13 => Backend::of::<Eax<$cipher, U13>>(),
            14 => Backend::of::<Eax<$cipher, U14>>(),
            15 => Backend::of::<Eax<$cipher, U15>>(),
            16 => Backend::of::<Eax<$cipher, U16>>(),
            _ => return Err(PyValueError::new_err("tag length must be 4 to 16 bytes")),
        }
    };
}

impl AesEax {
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
