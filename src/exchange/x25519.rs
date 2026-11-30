use pyo3::exceptions::{PyOSError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as Point, StaticSecret};
use zeroize::Zeroizing;

use crate::signature::pkcs8::{self, X25519 as OID};

/// X25519 Diffie-Hellman key agreement (RFC 7748).
#[pyclass(name = "X25519", module = "oxcrypto.exchange.x25519", frozen, eq, hash)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Variant {
    #[pyo3(name = "X25519")]
    X25519,
}

pub(crate) fn private_key(secret: &[u8], public: Option<Vec<u8>>) -> PyResult<PrivateKey> {
    let secret = Zeroizing::new(
        <[u8; 32]>::try_from(secret)
            .map_err(|_| PyValueError::new_err("X25519 private keys are 32 bytes"))?,
    );
    let key = StaticSecret::from(*secret);
    if public.is_some_and(|public| public != Point::from(&key).as_bytes()) {
        return Err(PyValueError::new_err(
            "public key does not match private key",
        ));
    }
    Ok(PrivateKey { key })
}

pub(crate) fn public_key(public: &[u8]) -> PyResult<PublicKey> {
    let public = <[u8; 32]>::try_from(public)
        .map_err(|_| PyValueError::new_err("X25519 public keys are 32 bytes"))?;
    Ok(PublicKey {
        key: Point::from(public),
    })
}

#[pymethods]
impl Variant {
    /// Generate a private key from the operating system CSPRNG.
    pub(crate) fn generate(&self) -> PyResult<PrivateKey> {
        let mut secret = Zeroizing::new([0u8; 32]);
        getrandom::fill(secret.as_mut()).map_err(|error| PyOSError::new_err(error.to_string()))?;
        private_key(secret.as_ref(), None)
    }

    /// Load a private key from its 32-byte scalar.
    #[pyo3(signature = (data, /))]
    fn load_private_bytes(&self, data: &[u8]) -> PyResult<PrivateKey> {
        private_key(data, None)
    }

    /// Load a public key from its 32-byte u-coordinate.
    #[pyo3(signature = (data, /))]
    fn load_public_bytes(&self, data: &[u8]) -> PyResult<PublicKey> {
        public_key(data)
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
        private_key(&secret, public)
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
        private_key(&secret, public)
    }

    /// Load a public key from SPKI DER.
    #[pyo3(signature = (data, /))]
    fn load_public_der(&self, data: &[u8]) -> PyResult<PublicKey> {
        public_key(&pkcs8::public_from_der(OID, data)?)
    }

    /// Load a public key from SPKI PEM.
    #[pyo3(signature = (data, /))]
    fn load_public_pem(&self, data: &[u8]) -> PyResult<PublicKey> {
        public_key(&pkcs8::public_from_pem(OID, data)?)
    }
}

const _: () = {
    const fn zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    zeroize_on_drop::<StaticSecret>();
};

/// An X25519 private key.
#[pyclass(name = "X25519PrivateKey", module = "oxcrypto.exchange.x25519", frozen)]
pub(crate) struct PrivateKey {
    pub(crate) key: StaticSecret,
}

impl PrivateKey {
    pub(crate) fn shared(&self, peer: &PublicKey) -> PyResult<x25519_dalek::SharedSecret> {
        let shared = self.key.diffie_hellman(&peer.key);
        if !shared.was_contributory() {
            return Err(PyValueError::new_err("X25519 shared secret is all zero"));
        }
        Ok(shared)
    }
}

#[pymethods]
impl PrivateKey {
    #[getter]
    fn algorithm(&self) -> Variant {
        Variant::X25519
    }

    pub(crate) fn public_key(&self) -> PublicKey {
        PublicKey {
            key: Point::from(&self.key),
        }
    }

    /// Return the shared secret with `peer`; raises `ValueError` if it is all zero.
    #[pyo3(signature = (peer, /))]
    fn exchange<'py>(&self, py: Python<'py>, peer: &PublicKey) -> PyResult<Bound<'py, PyBytes>> {
        Ok(PyBytes::new(py, self.shared(peer)?.as_bytes()))
    }

    /// Compute the shared secret into a Rust-owned buffer.
    #[pyo3(signature = (peer, /))]
    fn exchange_secret(&self, peer: &PublicKey) -> PyResult<crate::secret::SecretBytes> {
        Ok(crate::secret::SecretBytes(Zeroizing::new(
            self.shared(peer)?.as_bytes().to_vec(),
        )))
    }

    /// Return the 32-byte scalar as given, before clamping.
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

    fn __eq__(&self, other: &Self) -> bool {
        self.key.as_bytes().ct_eq(other.key.as_bytes()).into()
    }

    fn __repr__(&self) -> &'static str {
        "X25519PrivateKey(algorithm=X25519.X25519)"
    }
}

/// An X25519 public key.
#[pyclass(name = "X25519PublicKey", module = "oxcrypto.exchange.x25519", frozen)]
pub(crate) struct PublicKey {
    pub(crate) key: Point,
}

#[pymethods]
impl PublicKey {
    #[getter]
    fn algorithm(&self) -> Variant {
        Variant::X25519
    }

    /// Return the 32-byte u-coordinate.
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
        self.key == other.key
    }

    fn __hash__(&self) -> u64 {
        crate::signature::template::key_hash(&self.key)
    }

    fn __repr__(&self) -> &'static str {
        "X25519PublicKey(algorithm=X25519.X25519)"
    }
}
