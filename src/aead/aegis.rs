use aegis::compat::rustcrypto_traits_06::{
    Aegis128L, Aegis128X2, Aegis128X4, Aegis256, Aegis256X2, Aegis256X4,
};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;

use super::template::{Backend, aead_family};

aead_family! {
    /// AEGIS-128L, AEGIS-256 and their X2/X4 variants (RFC 10032) with 16 or 32 byte tags.
    Aegis, "AEGIS", AegisKey, "AegisKey", "oxcrypto.aead.aegis" options(tag_length = 16) {
        #[pyo3(name = "AEGIS128L")]
        Aegis128L,
        #[pyo3(name = "AEGIS128X2")]
        Aegis128X2,
        #[pyo3(name = "AEGIS128X4")]
        Aegis128X4,
        #[pyo3(name = "AEGIS256")]
        Aegis256,
        #[pyo3(name = "AEGIS256X2")]
        Aegis256X2,
        #[pyo3(name = "AEGIS256X4")]
        Aegis256X4,
    }
}

macro_rules! tag {
    ($cipher:ident, $tag:expr) => {
        match $tag {
            16 => Backend::of::<$cipher<16>>(),
            32 => Backend::of::<$cipher<32>>(),
            _ => return Err(PyValueError::new_err("tag length must be 16 or 32 bytes")),
        }
    };
}

impl Aegis {
    fn backend(
        &self,
        tag_length: Option<usize>,
        _nonce_length: Option<usize>,
    ) -> PyResult<Backend> {
        let tag = tag_length.unwrap_or(16);
        Ok(match self {
            Self::Aegis128L => tag!(Aegis128L, tag),
            Self::Aegis128X2 => tag!(Aegis128X2, tag),
            Self::Aegis128X4 => tag!(Aegis128X4, tag),
            Self::Aegis256 => tag!(Aegis256, tag),
            Self::Aegis256X2 => tag!(Aegis256X2, tag),
            Self::Aegis256X4 => tag!(Aegis256X4, tag),
        })
    }
}
