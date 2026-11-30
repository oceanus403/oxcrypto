use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;

use super::template;

/// Constant-time Base16 (hex) encodings from RFC 4648.
#[pyclass(
    name = "BASE16",
    module = "oxcrypto.encoding.base16",
    frozen,
    eq,
    hash,
    rename_all = "SCREAMING_SNAKE_CASE"
)]
#[derive(PartialEq, Eq, Hash)]
pub(super) enum Base16 {
    Lower,
    Upper,
    Mixed,
}

#[pymethods]
impl Base16 {
    /// Encode bytes and return the ASCII encoding as bytes.
    #[pyo3(signature = (data, /))]
    fn encode<'py>(&self, data: &Bound<'py, PyBytes>) -> PyResult<Bound<'py, PyBytes>> {
        let encode = match self {
            Self::Lower => base16ct::lower::encode,
            Self::Upper => base16ct::upper::encode,
            Self::Mixed => {
                return Err(PyValueError::new_err(
                    "MIXED only decodes; encode with LOWER or UPPER",
                ));
            }
        };
        let length = base16ct::encoded_len(data.as_bytes());
        template::encode(data, length, |src, dst| encode(src, dst).map(drop))
    }

    /// Decode an ASCII encoding in constant time; invalid input raises `ValueError`.
    #[pyo3(signature = (data, /))]
    fn decode<'py>(&self, data: &Bound<'py, PyBytes>) -> PyResult<Bound<'py, PyBytes>> {
        match self {
            Self::Lower => template::decode(data, |src, dst| base16ct::lower::decode(src, dst)),
            Self::Upper => template::decode(data, |src, dst| base16ct::upper::decode(src, dst)),
            Self::Mixed => template::decode(data, |src, dst| base16ct::mixed::decode(src, dst)),
        }
    }
}
