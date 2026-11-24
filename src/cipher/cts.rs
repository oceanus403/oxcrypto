use cipher::common::InnerInit;
use cts::{CbcCs1, CbcCs2, CbcCs3, Decrypt, EcbCs1, EcbCs2, EcbCs3, Encrypt};
use pyo3::prelude::*;
use pyo3::types::PyBytes;

use super::block::{Block, Cipher, Visit, inner_iv, new_cipher, value_error};

/// Ciphertext stealing (NIST SP 800-38A Addendum) over CBC or ECB.
#[pyclass(name = "CTS", module = "oxcrypto.cipher.cts", frozen, eq)]
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Cts {
    #[pyo3(name = "CBC_CS1")]
    CbcCs1,
    #[pyo3(name = "CBC_CS2")]
    CbcCs2,
    #[pyo3(name = "CBC_CS3")]
    CbcCs3,
    #[pyo3(name = "ECB_CS1")]
    EcbCs1,
    #[pyo3(name = "ECB_CS2")]
    EcbCs2,
    #[pyo3(name = "ECB_CS3")]
    EcbCs3,
}

struct Apply<'a> {
    variant: Cts,
    decrypt: bool,
    key: &'a [u8],
    iv: Option<&'a [u8]>,
    data: &'a mut [u8],
}

fn run<M: Encrypt + Decrypt>(mode: M, decrypt: bool, data: &mut [u8]) -> PyResult<()> {
    if decrypt {
        mode.decrypt(data)
    } else {
        mode.encrypt(data)
    }
    .map_err(|_| value_error("data must be at least one block long"))
}

impl Visit for Apply<'_> {
    type Output = PyResult<()>;

    fn visit<C: Block>(self) -> Self::Output {
        let cipher = new_cipher::<C>(self.key)?;
        let (decrypt, data) = (self.decrypt, self.data);
        let iv = match (self.variant, self.iv) {
            (Cts::CbcCs1 | Cts::CbcCs2 | Cts::CbcCs3, Some(iv)) => iv,
            (Cts::CbcCs1 | Cts::CbcCs2 | Cts::CbcCs3, None) => {
                return Err(value_error("CBC ciphertext stealing requires an IV"));
            }
            (_, Some(_)) => return Err(value_error("ECB ciphertext stealing takes no IV")),
            (_, None) => &[],
        };
        match self.variant {
            Cts::CbcCs1 => run(inner_iv::<CbcCs1<C>>(cipher, iv)?, decrypt, data),
            Cts::CbcCs2 => run(inner_iv::<CbcCs2<C>>(cipher, iv)?, decrypt, data),
            Cts::CbcCs3 => run(inner_iv::<CbcCs3<C>>(cipher, iv)?, decrypt, data),
            Cts::EcbCs1 => run(EcbCs1::<C>::inner_init(cipher), decrypt, data),
            Cts::EcbCs2 => run(EcbCs2::<C>::inner_init(cipher), decrypt, data),
            Cts::EcbCs3 => run(EcbCs3::<C>::inner_init(cipher), decrypt, data),
        }
    }
}

impl Cts {
    fn apply<'py>(
        self,
        py: Python<'py>,
        decrypt: bool,
        key: &[u8],
        data: &[u8],
        cipher: &Bound<'py, PyAny>,
        iv: Option<&[u8]>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let cipher = Cipher::extract(cipher)?;
        let mut output = zeroize::Zeroizing::new(data.to_vec());
        py.detach(|| {
            cipher.visit(Apply {
                variant: self,
                decrypt,
                key,
                iv,
                data: &mut output,
            })
        })?;
        Ok(PyBytes::new(py, &output))
    }
}

#[pymethods]
impl Cts {
    /// Encrypt data of at least one block without padding.
    #[pyo3(signature = (key, data, /, *, cipher, iv = None))]
    fn encrypt<'py>(
        &self,
        py: Python<'py>,
        key: &[u8],
        data: &[u8],
        cipher: &Bound<'py, PyAny>,
        iv: Option<&[u8]>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        self.apply(py, false, key, data, cipher, iv)
    }

    /// Decrypt data of at least one block without padding.
    #[pyo3(signature = (key, data, /, *, cipher, iv = None))]
    fn decrypt<'py>(
        &self,
        py: Python<'py>,
        key: &[u8],
        data: &[u8],
        cipher: &Bound<'py, PyAny>,
        iv: Option<&[u8]>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        self.apply(py, true, key, data, cipher, iv)
    }
}
