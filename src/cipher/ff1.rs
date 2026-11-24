use aes::{Aes128, Aes192, Aes256};
use cipher::{BlockCipherEncrypt, KeyInit, typenum::Unsigned};
use fpe::ff1::{FF1, FlexibleNumeralString};
use pyo3::prelude::*;

use super::block::value_error;

/// FF1 format-preserving encryption (NIST SP 800-38G) over AES.
#[pyclass(name = "FF1", module = "oxcrypto.cipher.ff1", frozen, eq)]
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Ff1 {
    #[pyo3(name = "AES128")]
    Aes128,
    #[pyo3(name = "AES192")]
    Aes192,
    #[pyo3(name = "AES256")]
    Aes256,
}

fn apply<C: BlockCipherEncrypt + KeyInit + Clone>(
    decrypt: bool,
    key: &[u8],
    numerals: Vec<u16>,
    radix: u32,
    tweak: &[u8],
) -> PyResult<Vec<u16>> {
    if key.len() != C::KeySize::USIZE {
        return Err(value_error("invalid key length"));
    }
    let ff1 = FF1::<C>::new(key, radix).map_err(|_| value_error("radix must be 2 to 65536"))?;
    let numerals = FlexibleNumeralString::from(numerals);
    if decrypt {
        ff1.decrypt(tweak, &numerals)
    } else {
        ff1.encrypt(tweak, &numerals)
    }
    .map(Vec::from)
    .map_err(|error| value_error(&error.to_string()))
}

impl Ff1 {
    fn apply(
        self,
        py: Python<'_>,
        decrypt: bool,
        key: &[u8],
        numerals: Vec<u16>,
        radix: u32,
        tweak: &[u8],
    ) -> PyResult<Vec<u16>> {
        py.detach(|| match self {
            Self::Aes128 => apply::<Aes128>(decrypt, key, numerals, radix, tweak),
            Self::Aes192 => apply::<Aes192>(decrypt, key, numerals, radix, tweak),
            Self::Aes256 => apply::<Aes256>(decrypt, key, numerals, radix, tweak),
        })
    }
}

#[pymethods]
impl Ff1 {
    /// Encrypt a numeral string (each numeral below radix) under a tweak.
    #[pyo3(signature = (key, numerals, /, *, radix, tweak = b"".as_slice()))]
    fn encrypt(
        &self,
        py: Python<'_>,
        key: &[u8],
        numerals: Vec<u16>,
        radix: u32,
        tweak: &[u8],
    ) -> PyResult<Vec<u16>> {
        self.apply(py, false, key, numerals, radix, tweak)
    }

    /// Decrypt a numeral string (each numeral below radix) under a tweak.
    #[pyo3(signature = (key, numerals, /, *, radix, tweak = b"".as_slice()))]
    fn decrypt(
        &self,
        py: Python<'_>,
        key: &[u8],
        numerals: Vec<u16>,
        radix: u32,
        tweak: &[u8],
    ) -> PyResult<Vec<u16>> {
        self.apply(py, true, key, numerals, radix, tweak)
    }
}
