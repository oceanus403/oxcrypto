use pyo3::exceptions::{PyOSError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use subtle::ConstantTimeEq;
use x448::{PublicKey as Point, X448_BASEPOINT_BYTES, x448};
use zeroize::Zeroizing;

use crate::signature::pkcs8::{self, X448 as OID};

/// X448 Diffie-Hellman key agreement (RFC 7748).
#[pyclass(name = "X448", module = "oxcrypto.exchange.x448", frozen, eq, hash)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Variant {
    #[pyo3(name = "X448")]
    X448,
}

pub(crate) fn private_key(secret: &[u8], public: Option<Vec<u8>>) -> PyResult<PrivateKey> {
    let secret = Zeroizing::new(
        <[u8; 56]>::try_from(secret)
            .map_err(|_| PyValueError::new_err("X448 private keys are 56 bytes"))?,
    );
    // A scalar that clamps to a multiple of the group order (e.g. 4q) maps to the identity.
    let derived = derive_public(&secret)
        .ok_or_else(|| PyValueError::new_err("X448 private key derives a low-order public key"))?;
    if public.is_some_and(|public| public != derived.as_bytes()) {
        return Err(PyValueError::new_err(
            "public key does not match private key",
        ));
    }
    Ok(PrivateKey { key: secret })
}

pub(crate) fn derive_public(secret: &[u8; 56]) -> Option<Point> {
    x448(*secret, X448_BASEPOINT_BYTES).and_then(|public| Point::from_bytes(&public))
}

pub(crate) fn public_key(public: &[u8]) -> PyResult<PublicKey> {
    let key = Point::from_bytes(public)
        .ok_or_else(|| PyValueError::new_err("invalid or low-order X448 public key"))?;
    Ok(PublicKey { key })
}

#[pymethods]
impl Variant {
    /// Generate a private key from the operating system CSPRNG.
    pub(crate) fn generate(&self) -> PyResult<PrivateKey> {
        let mut secret = Zeroizing::new([0u8; 56]);
        getrandom::fill(secret.as_mut()).map_err(|error| PyOSError::new_err(error.to_string()))?;
        private_key(secret.as_ref(), None)
    }

    /// Load a private key from its 56-byte scalar.
    #[pyo3(signature = (data, /))]
    fn load_private_bytes(&self, data: &[u8]) -> PyResult<PrivateKey> {
        private_key(data, None)
    }

    /// Load a public key from its 56-byte u-coordinate.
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

/// An X448 private key.
#[pyclass(name = "X448PrivateKey", module = "oxcrypto.exchange.x448", frozen)]
pub(crate) struct PrivateKey {
    // x448::StaticSecret clamps on load, which would break `to_bytes` round trips.
    pub(crate) key: Zeroizing<[u8; 56]>,
}

impl PrivateKey {
    pub(crate) fn shared(&self, peer: &PublicKey) -> PyResult<Zeroizing<[u8; 56]>> {
        x448(*self.key, *peer.key.as_bytes())
            .map(Zeroizing::new)
            // Upstream only rejects canonical low-order encodings; p and p + 1 reduce to 0 and 1.
            .filter(|shared| !bool::from(shared.as_slice().ct_eq(&[0u8; 56])))
            .ok_or_else(|| PyValueError::new_err("X448 shared secret is all zero"))
    }
}

#[pymethods]
impl PrivateKey {
    #[getter]
    fn algorithm(&self) -> Variant {
        Variant::X448
    }

    pub(crate) fn public_key(&self) -> PublicKey {
        PublicKey {
            key: derive_public(&self.key).expect("checked when the key was loaded"),
        }
    }

    /// Return the shared secret with `peer`.
    #[pyo3(signature = (peer, /))]
    fn exchange<'py>(&self, py: Python<'py>, peer: &PublicKey) -> PyResult<Bound<'py, PyBytes>> {
        Ok(PyBytes::new(py, self.shared(peer)?.as_ref()))
    }

    /// Compute the shared secret into a Rust-owned buffer.
    #[pyo3(signature = (peer, /))]
    fn exchange_secret(&self, peer: &PublicKey) -> PyResult<crate::secret::SecretBytes> {
        Ok(crate::secret::SecretBytes(Zeroizing::new(
            self.shared(peer)?.to_vec(),
        )))
    }

    /// Return the 56-byte scalar as given, before clamping.
    fn to_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, self.key.as_ref())
    }

    #[pyo3(signature = (*, format = "pkcs8", password = None))]
    fn to_der<'py>(
        &self,
        py: Python<'py>,
        format: &str,
        password: Option<&[u8]>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let der = pkcs8::private_to_der(py, OID, self.key.as_ref(), format, password)?;
        Ok(PyBytes::new(py, &der))
    }

    #[pyo3(signature = (*, format = "pkcs8", password = None))]
    fn to_pem<'py>(
        &self,
        py: Python<'py>,
        format: &str,
        password: Option<&[u8]>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let pem = pkcs8::private_to_pem(py, OID, self.key.as_ref(), format, password)?;
        Ok(PyBytes::new(py, pem.as_bytes()))
    }

    fn __eq__(&self, other: &Self) -> bool {
        self.key.as_slice().ct_eq(other.key.as_slice()).into()
    }

    fn __repr__(&self) -> &'static str {
        "X448PrivateKey(algorithm=X448.X448)"
    }
}

/// An X448 public key.
#[pyclass(name = "X448PublicKey", module = "oxcrypto.exchange.x448", frozen)]
pub(crate) struct PublicKey {
    pub(crate) key: Point,
}

#[pymethods]
impl PublicKey {
    #[getter]
    fn algorithm(&self) -> Variant {
        Variant::X448
    }

    /// Return the 56-byte u-coordinate.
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
        crate::signature::template::key_hash(self.key.as_bytes().as_slice())
    }

    fn __repr__(&self) -> &'static str {
        "X448PublicKey(algorithm=X448.X448)"
    }
}
