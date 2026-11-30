use crypto_secretbox::aead::generic_array::GenericArray;
use crypto_secretbox::aead::{Aead, KeyInit};
use crypto_secretbox::{XChaCha20Poly1305, XSalsa20Poly1305};
use pyo3::prelude::*;
use pyo3::types::PyBytes;

use crate::secret::key_material;
use zeroize::Zeroizing;

use super::support::{KEY_SIZE, aead_error, array};

const NONCE_SIZE: usize = 24;

/// crypto_secretbox authenticated secret-key encryption.
#[pyclass(
    name = "CRYPTO_SECRETBOX",
    module = "oxcrypto.nacl.crypto_secretbox",
    frozen,
    eq,
    hash
)]
#[derive(PartialEq, Eq, Hash)]
pub(super) enum Variant {
    #[pyo3(name = "XSALSA20POLY1305")]
    XSalsa20Poly1305,
    #[pyo3(name = "XCHACHA20POLY1305")]
    XChaCha20Poly1305,
}

fn cipher<C: KeyInit>(key: &[u8]) -> PyResult<C> {
    let key = Zeroizing::new(array::<KEY_SIZE>(key, "key")?);
    Ok(C::new(GenericArray::from_slice(key.as_ref())))
}

fn run<C: KeyInit + Aead + Sync>(
    py: Python<'_>,
    key: &[u8],
    nonce: &[u8],
    data: &[u8],
    encrypt: bool,
) -> PyResult<Zeroizing<Vec<u8>>> {
    let cipher = cipher::<C>(key)?;
    let nonce = GenericArray::clone_from_slice(&array::<NONCE_SIZE>(nonce, "nonce")?);
    py.detach(|| {
        if encrypt {
            cipher.encrypt(&nonce, data)
        } else {
            cipher.decrypt(&nonce, data)
        }
    })
    .map(Zeroizing::new)
    .map_err(|error| aead_error(error, encrypt))
}

impl Variant {
    fn run<'py>(
        &self,
        py: Python<'py>,
        key: &[u8],
        nonce: &[u8],
        data: &[u8],
        encrypt: bool,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let output = match self {
            Self::XSalsa20Poly1305 => run::<XSalsa20Poly1305>(py, key, nonce, data, encrypt),
            Self::XChaCha20Poly1305 => run::<XChaCha20Poly1305>(py, key, nonce, data, encrypt),
        }?;
        Ok(PyBytes::new(py, &output))
    }
}

#[pymethods]
impl Variant {
    /// Encrypt and return the 16-byte tag followed by the ciphertext.
    #[pyo3(signature = (key, nonce, plaintext, /))]
    fn encrypt<'py>(
        &self,
        py: Python<'py>,
        key: &Bound<'_, PyAny>,
        nonce: &[u8],
        plaintext: crate::data::Data<'_>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        self.run(py, key_material(key)?, nonce, &plaintext, true)
    }

    /// Verify and decrypt a tag followed by a ciphertext.
    #[pyo3(signature = (key, nonce, ciphertext, /))]
    fn decrypt<'py>(
        &self,
        py: Python<'py>,
        key: &Bound<'_, PyAny>,
        nonce: &[u8],
        ciphertext: crate::data::Data<'_>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        self.run(py, key_material(key)?, nonce, &ciphertext, false)
    }
}
