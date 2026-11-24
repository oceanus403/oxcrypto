use ctutils::CtEq;
use pyo3::prelude::*;
use pyo3::types::PyBytes;

use super::block::{Block, Cipher, Sizes, Visit, new_cipher, value_error};

/// XTS mode (IEEE 1619, NIST SP 800-38E) for 128-bit block ciphers.
#[pyclass(name = "XTS", module = "oxcrypto.cipher.xts", frozen, eq)]
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Xts {
    #[pyo3(name = "XTS")]
    Mode,
}

struct Apply<'a> {
    decrypt: bool,
    key: &'a [u8],
    tweak: &'a [u8],
    data: &'a mut [u8],
}

impl Visit for Apply<'_> {
    type Output = PyResult<()>;

    fn visit<C: Block>(self) -> Self::Output {
        let (first, second) = self.key.split_at(self.key.len() / 2);
        if !self.key.len().is_multiple_of(2) || first.ct_eq(second).to_bool() {
            return Err(value_error("XTS key must be two distinct halves"));
        }
        let ciphers = (new_cipher::<C>(first)?, new_cipher::<C>(second)?);
        C::BlockSize::xts(self.decrypt, ciphers, self.data, self.tweak)
    }
}

impl Xts {
    fn apply<'py>(
        decrypt: bool,
        py: Python<'py>,
        key: &[u8],
        data: &[u8],
        cipher: &Bound<'py, PyAny>,
        tweak: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        let cipher = Cipher::extract(cipher)?;
        let mut output = zeroize::Zeroizing::new(data.to_vec());
        py.detach(|| {
            cipher.visit(Apply {
                decrypt,
                key,
                tweak,
                data: &mut output,
            })
        })?;
        Ok(PyBytes::new(py, &output))
    }
}

#[pymethods]
impl Xts {
    /// Encrypt one data unit (sector) with a 16-byte tweak.
    #[pyo3(signature = (key, data, /, *, cipher, tweak))]
    fn encrypt<'py>(
        &self,
        py: Python<'py>,
        key: &[u8],
        data: &[u8],
        cipher: &Bound<'py, PyAny>,
        tweak: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        Self::apply(false, py, key, data, cipher, tweak)
    }

    /// Decrypt one data unit (sector) with a 16-byte tweak.
    #[pyo3(signature = (key, data, /, *, cipher, tweak))]
    fn decrypt<'py>(
        &self,
        py: Python<'py>,
        key: &[u8],
        data: &[u8],
        cipher: &Bound<'py, PyAny>,
        tweak: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        Self::apply(true, py, key, data, cipher, tweak)
    }
}
