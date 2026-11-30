use pyo3::exceptions::{PyOSError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use schnorrkel::{ExpansionMode, Keypair, MiniSecretKey, SecretKey, Signature};
use zeroize::Zeroizing;

/// sr25519 Schnorr signatures over ristretto255 (schnorrkel).
#[pyclass(
    name = "SR25519",
    module = "oxcrypto.signature.sr25519",
    frozen,
    eq,
    hash
)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Variant {
    #[pyo3(name = "SR25519")]
    Sr25519,
}

fn from_seed(seed: &[u8]) -> PyResult<PrivateKey> {
    let mini = MiniSecretKey::from_bytes(seed).map_err(|e| PyValueError::new_err(e.to_string()))?;
    // Substrate and polkadot-js expand seeds in Ed25519 mode.
    Ok(PrivateKey {
        key: mini.expand_to_keypair(ExpansionMode::Ed25519),
    })
}

#[pymethods]
impl Variant {
    /// Generate a private key from a 32-byte seed read from the operating system CSPRNG.
    fn generate(&self) -> PyResult<PrivateKey> {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(seed.as_mut()).map_err(|error| PyOSError::new_err(error.to_string()))?;
        from_seed(seed.as_ref())
    }

    /// Load a 32-byte seed (Ed25519 expansion) or a 64-byte schnorrkel secret key.
    #[pyo3(signature = (data, /))]
    fn load_private_bytes(&self, data: &[u8]) -> PyResult<PrivateKey> {
        match data.len() {
            32 => from_seed(data),
            64 => {
                let secret = SecretKey::from_bytes(data)
                    .map_err(|e| PyValueError::new_err(e.to_string()))?;
                Ok(PrivateKey { key: secret.into() })
            }
            _ => Err(PyValueError::new_err(
                "sr25519 private keys are a 32-byte seed or a 64-byte secret key",
            )),
        }
    }

    /// Load a public key from its 32-byte ristretto255 encoding.
    #[pyo3(signature = (data, /))]
    fn load_public_bytes(&self, data: &[u8]) -> PyResult<PublicKey> {
        let key = schnorrkel::PublicKey::from_bytes(data)
            .map_err(|e| PyValueError::new_err(e.to_string()))?;
        Ok(PublicKey { key })
    }
}

/// An sr25519 private key; schnorrkel's `Keypair` drop zeroizes the secret
/// (`SecretKey` uses the legacy `#[zeroize(drop)]`, so no `ZeroizeOnDrop` bound).
#[pyclass(
    name = "Sr25519PrivateKey",
    module = "oxcrypto.signature.sr25519",
    frozen
)]
pub(super) struct PrivateKey {
    key: Keypair,
}

#[pymethods]
impl PrivateKey {
    #[getter]
    fn algorithm(&self) -> Variant {
        Variant::Sr25519
    }

    fn public_key(&self) -> PublicKey {
        PublicKey {
            key: self.key.public,
        }
    }

    /// Sign `message` under the signing `context` (Substrate uses `b"substrate"`).
    #[pyo3(signature = (message, /, *, context))]
    fn sign<'py>(
        &self,
        py: Python<'py>,
        message: crate::data::Data<'_>,
        context: &[u8],
    ) -> Bound<'py, PyBytes> {
        let signature = py.detach(|| self.key.sign_simple(context, &message));
        PyBytes::new(py, &signature.to_bytes())
    }

    /// Return the 64-byte schnorrkel secret key (scalar and nonce seed).
    fn to_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, Zeroizing::new(self.key.secret.to_bytes()).as_ref())
    }

    /// Compare in constant time (`SecretKey::eq` uses `subtle`).
    fn __eq__(&self, other: &Self) -> bool {
        self.key.secret == other.key.secret
    }

    fn __repr__(&self) -> &'static str {
        "Sr25519PrivateKey(algorithm=SR25519.SR25519)"
    }
}

/// An sr25519 public key.
#[pyclass(
    name = "Sr25519PublicKey",
    module = "oxcrypto.signature.sr25519",
    frozen,
    eq
)]
#[derive(PartialEq)]
pub(super) struct PublicKey {
    key: schnorrkel::PublicKey,
}

#[pymethods]
impl PublicKey {
    #[getter]
    fn algorithm(&self) -> Variant {
        Variant::Sr25519
    }

    /// Return whether `signature` is valid for `message` under `context`.
    #[pyo3(signature = (signature, message, /, *, context))]
    fn verify(
        &self,
        py: Python<'_>,
        signature: &[u8],
        message: crate::data::Data<'_>,
        context: &[u8],
    ) -> bool {
        let Ok(signature) = Signature::from_bytes(signature) else {
            return false;
        };
        py.detach(|| {
            self.key
                .verify_simple(context, &message, &signature)
                .is_ok()
        })
    }

    fn to_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.key.to_bytes())
    }

    fn __hash__(&self) -> u64 {
        crate::signature::template::key_hash(&self.key.to_bytes())
    }

    fn __repr__(&self) -> &'static str {
        "Sr25519PublicKey(algorithm=SR25519.SR25519)"
    }
}
