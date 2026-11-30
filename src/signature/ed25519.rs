use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use pyo3::exceptions::{PyOSError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use sha2::{Digest, Sha512};
use zeroize::Zeroizing;

use super::pkcs8::{self, ED25519 as OID};

/// Ed25519 signatures (RFC 8032).
#[pyclass(
    name = "ED25519",
    module = "oxcrypto.signature.ed25519",
    frozen,
    eq,
    hash
)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Variant {
    #[pyo3(name = "ED25519")]
    Pure,
    #[pyo3(name = "ED25519PH")]
    Prehash,
}

impl Variant {
    fn name(self) -> &'static str {
        match self {
            Self::Pure => "ED25519.ED25519",
            Self::Prehash => "ED25519.ED25519PH",
        }
    }

    pub(crate) fn private_key(
        self,
        secret: &[u8],
        public: Option<Vec<u8>>,
    ) -> PyResult<PrivateKey> {
        let key = SigningKey::try_from(secret)
            .map_err(|_| PyValueError::new_err("Ed25519 private keys are 32 bytes"))?;
        if public.is_some_and(|public| public != key.verifying_key().as_bytes()) {
            return Err(PyValueError::new_err(
                "public key does not match private key",
            ));
        }
        Ok(PrivateKey { variant: self, key })
    }

    pub(crate) fn public_key(self, public: &[u8]) -> PyResult<PublicKey> {
        // Small-order keys are rejected (as Ed448 does); mixed-order keys stay accepted.
        let key = VerifyingKey::try_from(public)
            .ok()
            .filter(|key| !key.is_weak())
            .ok_or_else(|| PyValueError::new_err("invalid or small-order Ed25519 public key"))?;
        Ok(PublicKey { variant: self, key })
    }
}

#[pymethods]
impl Variant {
    /// Generate a private key from the operating system CSPRNG.
    pub(crate) fn generate(&self) -> PyResult<PrivateKey> {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(seed.as_mut()).map_err(|error| PyOSError::new_err(error.to_string()))?;
        Ok(PrivateKey {
            variant: *self,
            key: SigningKey::from_bytes(&seed),
        })
    }

    /// Load a private key from its 32-byte seed.
    #[pyo3(signature = (data, /))]
    fn load_private_bytes(&self, data: &[u8]) -> PyResult<PrivateKey> {
        self.private_key(data, None)
    }

    /// Load a public key from its 32-byte encoding.
    #[pyo3(signature = (data, /))]
    fn load_public_bytes(&self, data: &[u8]) -> PyResult<PublicKey> {
        self.public_key(data)
    }

    /// Load a private key from PKCS#8 DER, decrypting it if `password` is given.
    #[pyo3(signature = (data, /, *, password = None))]
    fn load_private_der(
        &self,
        py: Python<'_>,
        data: &[u8],
        password: Option<&[u8]>,
    ) -> PyResult<PrivateKey> {
        let (secret, public) = pkcs8::private_from_der(py, OID, data, password)?;
        self.private_key(&secret, public)
    }

    /// Load a private key from PKCS#8 PEM, decrypting it if `password` is given.
    #[pyo3(signature = (data, /, *, password = None))]
    fn load_private_pem(
        &self,
        py: Python<'_>,
        data: &[u8],
        password: Option<&[u8]>,
    ) -> PyResult<PrivateKey> {
        let (secret, public) = pkcs8::private_from_pem(py, OID, data, password)?;
        self.private_key(&secret, public)
    }

    /// Load a public key from SPKI DER.
    #[pyo3(signature = (data, /))]
    fn load_public_der(&self, data: &[u8]) -> PyResult<PublicKey> {
        self.public_key(&pkcs8::public_from_der(OID, data)?)
    }

    /// Load a public key from SPKI PEM.
    #[pyo3(signature = (data, /))]
    fn load_public_pem(&self, data: &[u8]) -> PyResult<PublicKey> {
        self.public_key(&pkcs8::public_from_pem(OID, data)?)
    }
}

fn check_context(variant: Variant, context: Option<&[u8]>) -> PyResult<()> {
    match (variant, context) {
        (Variant::Pure, Some(_)) => Err(PyValueError::new_err("context requires ED25519PH")),
        (_, Some(context)) if context.len() > 255 => {
            Err(PyValueError::new_err("context must be at most 255 bytes"))
        }
        _ => Ok(()),
    }
}

const _: () = {
    const fn zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    zeroize_on_drop::<SigningKey>();
};

/// An Ed25519 private key.
#[pyclass(
    name = "Ed25519PrivateKey",
    module = "oxcrypto.signature.ed25519",
    frozen
)]
pub(crate) struct PrivateKey {
    pub(crate) variant: Variant,
    pub(crate) key: SigningKey,
}

#[pymethods]
impl PrivateKey {
    #[getter]
    fn algorithm(&self) -> Variant {
        self.variant
    }

    pub(crate) fn public_key(&self) -> PublicKey {
        PublicKey {
            variant: self.variant,
            key: self.key.verifying_key(),
        }
    }

    /// Sign `message`; ED25519PH accepts an optional context of up to 255 bytes.
    #[pyo3(signature = (message, /, *, context = None))]
    pub(crate) fn sign<'py>(
        &self,
        py: Python<'py>,
        message: crate::data::Data<'_>,
        context: Option<&[u8]>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        check_context(self.variant, context)?;
        let signature = py.detach(|| match self.variant {
            Variant::Pure => Ok(self.key.sign(&message)),
            Variant::Prehash => self
                .key
                .sign_prehashed(Sha512::new_with_prefix(message), context),
        });
        let signature = signature.map_err(|error| PyValueError::new_err(error.to_string()))?;
        Ok(PyBytes::new(py, &signature.to_bytes()))
    }

    /// Return the 32-byte seed.
    fn to_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, self.key.as_bytes())
    }

    #[pyo3(signature = (*, format = "pkcs8", password = None))]
    fn to_der<'py>(
        &self,
        py: Python<'py>,
        format: &str,
        password: Option<&[u8]>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let der = pkcs8::private_to_der(py, OID, self.key.as_bytes(), format, password)?;
        Ok(PyBytes::new(py, &der))
    }

    #[pyo3(signature = (*, format = "pkcs8", password = None))]
    fn to_pem<'py>(
        &self,
        py: Python<'py>,
        format: &str,
        password: Option<&[u8]>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let pem = pkcs8::private_to_pem(py, OID, self.key.as_bytes(), format, password)?;
        Ok(PyBytes::new(py, pem.as_bytes()))
    }

    /// Compare in constant time (`SigningKey::eq` uses `subtle`).
    fn __eq__(&self, other: &Self) -> bool {
        self.variant == other.variant && self.key == other.key
    }

    fn __repr__(&self) -> String {
        format!("Ed25519PrivateKey(algorithm={})", self.variant.name())
    }
}

/// An Ed25519 public key.
#[pyclass(
    name = "Ed25519PublicKey",
    module = "oxcrypto.signature.ed25519",
    frozen
)]
pub(crate) struct PublicKey {
    pub(crate) variant: Variant,
    pub(crate) key: VerifyingKey,
}

#[pymethods]
impl PublicKey {
    #[getter]
    fn algorithm(&self) -> Variant {
        self.variant
    }

    /// Return whether `signature` is valid for `message` (RFC 8032 cofactorless check).
    #[pyo3(signature = (signature, message, /, *, context = None))]
    pub(crate) fn verify(
        &self,
        py: Python<'_>,
        signature: &[u8],
        message: crate::data::Data<'_>,
        context: Option<&[u8]>,
    ) -> PyResult<bool> {
        check_context(self.variant, context)?;
        let Ok(signature) = Signature::from_slice(signature) else {
            return Ok(false);
        };
        Ok(py
            .detach(|| match self.variant {
                Variant::Pure => self.key.verify(&message, &signature),
                Variant::Prehash => {
                    self.key
                        .verify_prehashed(Sha512::new_with_prefix(message), context, &signature)
                }
            })
            .is_ok())
    }

    /// Return the 32-byte encoding.
    fn to_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, self.key.as_bytes())
    }

    #[pyo3(signature = (*, format = "spki"))]
    fn to_der<'py>(&self, py: Python<'py>, format: &str) -> PyResult<Bound<'py, PyBytes>> {
        Ok(PyBytes::new(
            py,
            &pkcs8::public_to_der(OID, self.key.as_bytes(), format)?,
        ))
    }

    #[pyo3(signature = (*, format = "spki"))]
    fn to_pem<'py>(&self, py: Python<'py>, format: &str) -> PyResult<Bound<'py, PyBytes>> {
        let pem = pkcs8::public_to_pem(OID, self.key.as_bytes(), format)?;
        Ok(PyBytes::new(py, pem.as_bytes()))
    }

    fn __eq__(&self, other: &Self) -> bool {
        self.variant == other.variant && self.key == other.key
    }

    fn __hash__(&self) -> u64 {
        crate::signature::template::key_hash(self.key.as_bytes())
    }

    fn __repr__(&self) -> String {
        format!("Ed25519PublicKey(algorithm={})", self.variant.name())
    }
}
