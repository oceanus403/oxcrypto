use crypto_box::aead::Aead;
use crypto_box::aead::generic_array::GenericArray;
use crypto_box::aead::rand_core::OsRng;
use crypto_box::{ChaChaBox, SalsaBox, SecretKey};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use zeroize::Zeroizing;

use super::support::{self, KEY_SIZE, aead_error, array, x25519_keys};

const NONCE_SIZE: usize = 24;

fn public_bytes(secret: &[u8; KEY_SIZE]) -> [u8; KEY_SIZE] {
    SecretKey::from_bytes(*secret).public_key().to_bytes()
}

x25519_keys!(
    "oxcrypto.nacl.crypto_box",
    "CryptoBoxPrivateKey",
    "CryptoBoxPublicKey",
    public_bytes
);

/// crypto_box authenticated public-key encryption.
#[pyclass(
    name = "CRYPTO_BOX",
    module = "oxcrypto.nacl.crypto_box",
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

impl Variant {
    fn run<'py>(
        &self,
        py: Python<'py>,
        private_key: &PrivateKey,
        public_key: &PublicKey,
        nonce: &[u8],
        data: &[u8],
        encrypt: bool,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let nonce = GenericArray::clone_from_slice(&array::<NONCE_SIZE>(nonce, "nonce")?);
        let secret = SecretKey::from_bytes(*private_key.secret);
        let public = crypto_box::PublicKey::from_bytes(public_key.0);
        let output = py.detach(|| {
            let output = match (self, encrypt) {
                (Self::XSalsa20Poly1305, true) => {
                    SalsaBox::new(&public, &secret).encrypt(&nonce, data)
                }
                (Self::XSalsa20Poly1305, false) => {
                    SalsaBox::new(&public, &secret).decrypt(&nonce, data)
                }
                (Self::XChaCha20Poly1305, true) => {
                    ChaChaBox::new(&public, &secret).encrypt(&nonce, data)
                }
                (Self::XChaCha20Poly1305, false) => {
                    ChaChaBox::new(&public, &secret).decrypt(&nonce, data)
                }
            };
            output.map(Zeroizing::new)
        });
        Ok(PyBytes::new(
            py,
            &output.map_err(|error| aead_error(error, encrypt))?,
        ))
    }

    fn require_seal(&self) -> PyResult<()> {
        match self {
            Self::XSalsa20Poly1305 => Ok(()),
            Self::XChaCha20Poly1305 => Err(PyValueError::new_err(
                "sealed boxes are only available for XSALSA20POLY1305",
            )),
        }
    }
}

#[pymethods]
impl Variant {
    /// Generate a private key from the operating system CSPRNG.
    fn generate(&self) -> PyResult<PrivateKey> {
        Ok(PrivateKey::new(support::random_key()?))
    }

    /// Load a raw 32-byte private key.
    #[pyo3(signature = (data, /))]
    fn load_private_bytes(&self, data: &[u8]) -> PyResult<PrivateKey> {
        Ok(PrivateKey::new(support::secret_key(data)?))
    }

    /// Load a raw 32-byte public key.
    #[pyo3(signature = (data, /))]
    fn load_public_bytes(&self, data: &[u8]) -> PyResult<PublicKey> {
        Ok(PublicKey(array(data, "public key")?))
    }

    /// Encrypt to `public_key` and return the 16-byte tag followed by the ciphertext.
    #[pyo3(signature = (private_key, public_key, nonce, plaintext, /))]
    fn encrypt<'py>(
        &self,
        py: Python<'py>,
        private_key: &PrivateKey,
        public_key: &PublicKey,
        nonce: &[u8],
        plaintext: crate::data::Data<'_>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        self.run(py, private_key, public_key, nonce, &plaintext, true)
    }

    /// Verify and decrypt a tag followed by a ciphertext from `public_key`.
    #[pyo3(signature = (private_key, public_key, nonce, ciphertext, /))]
    fn decrypt<'py>(
        &self,
        py: Python<'py>,
        private_key: &PrivateKey,
        public_key: &PublicKey,
        nonce: &[u8],
        ciphertext: crate::data::Data<'_>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        self.run(py, private_key, public_key, nonce, &ciphertext, false)
    }

    /// Encrypt anonymously to `public_key` (crypto_box_seal).
    #[pyo3(signature = (public_key, plaintext, /))]
    fn encrypt_sealed<'py>(
        &self,
        py: Python<'py>,
        public_key: &PublicKey,
        plaintext: crate::data::Data<'_>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        self.require_seal()?;
        let public = crypto_box::PublicKey::from_bytes(public_key.0);
        let output = py
            .detach(|| public.seal(&mut OsRng, &plaintext))
            .map_err(|error| aead_error(error, true))?;
        Ok(PyBytes::new(py, &output))
    }

    /// Decrypt a sealed box (crypto_box_seal_open).
    #[pyo3(signature = (private_key, ciphertext, /))]
    fn decrypt_sealed<'py>(
        &self,
        py: Python<'py>,
        private_key: &PrivateKey,
        ciphertext: crate::data::Data<'_>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        self.require_seal()?;
        let secret = SecretKey::from_bytes(*private_key.secret);
        let output = py
            .detach(|| secret.unseal(&ciphertext).map(Zeroizing::new))
            .map_err(|error| aead_error(error, false))?;
        Ok(PyBytes::new(py, &output))
    }
}
