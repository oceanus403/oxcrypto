use bignp256::{PublicKey, SecretKey};
use elliptic_curve::Generate;
use pkcs8::{DecodePrivateKey, EncodePrivateKey};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use spki::EncodePublicKey;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::signature::template::{
    check_pbes2, invalid, pem, public_from_der, public_from_pem, unpem,
};

/// Diffie-Hellman over the STB 34.101.45 bign-curve256v1 curve (`bignp256` crate).
#[pyclass(
    name = "BIGN",
    module = "oxcrypto.exchange.bign",
    frozen,
    eq,
    rename_all = "SCREAMING_SNAKE_CASE"
)]
#[derive(Clone, Copy, PartialEq)]
pub(super) enum Bign {
    P256,
}

fn check_format(format: &str, expected: &'static str) -> PyResult<()> {
    if format == expected {
        Ok(())
    } else {
        Err(PyValueError::new_err(format!(
            "format must be '{expected}'"
        )))
    }
}

fn private_from_der(der: &[u8], password: Option<&[u8]>) -> PyResult<BignPrivateKey> {
    match password {
        None => SecretKey::from_pkcs8_der(der),
        Some(password) => {
            check_pbes2(der)?;
            SecretKey::from_pkcs8_encrypted_der(der, password)
        }
    }
    .map(BignPrivateKey)
    .map_err(invalid("invalid or wrong-curve private key"))
}

#[pymethods]
impl Bign {
    /// Generate a private key from the operating system CSPRNG.
    fn generate(&self) -> BignPrivateKey {
        BignPrivateKey(SecretKey::generate())
    }

    /// Load a private key from its 32-byte little-endian scalar (STB 34.101.45 encoding).
    #[pyo3(signature = (data, /))]
    fn load_private_bytes(&self, data: &[u8]) -> PyResult<BignPrivateKey> {
        self.private_key_from_bytes(data)
    }

    fn private_key_from_bytes(&self, data: &[u8]) -> PyResult<BignPrivateKey> {
        if data.len() != 32 {
            return Err(PyValueError::new_err("invalid private key length"));
        }
        SecretKey::from_slice(data)
            .map(BignPrivateKey)
            .map_err(invalid("invalid private key"))
    }

    /// Load a public key from its 64-byte untagged point encoding (STB 34.101.45).
    #[pyo3(signature = (data, /))]
    fn load_public_bytes(&self, data: &[u8]) -> PyResult<BignPublicKey> {
        self.public_key_from_bytes(data)
    }

    fn public_key_from_bytes(&self, data: &[u8]) -> PyResult<BignPublicKey> {
        PublicKey::from_bytes(data)
            .map(BignPublicKey)
            .map_err(invalid("invalid public key"))
    }

    /// Load a DER PKCS#8 private key, encrypted with PBES2 when `password` is given.
    #[pyo3(signature = (data, /, *, format = "pkcs8", password = None))]
    fn load_private_key_der(
        &self,
        py: Python<'_>,
        data: &[u8],
        format: &str,
        password: Option<&[u8]>,
    ) -> PyResult<BignPrivateKey> {
        check_format(format, "pkcs8")?;
        py.detach(|| private_from_der(data, password))
    }

    /// Load a PEM PKCS#8 or encrypted PKCS#8 private key.
    #[pyo3(signature = (data, /, *, password = None))]
    fn load_private_key_pem(
        &self,
        py: Python<'_>,
        data: &[u8],
        password: Option<&[u8]>,
    ) -> PyResult<BignPrivateKey> {
        let (label, der) = unpem(data)?;
        match (label.as_str(), password) {
            ("PRIVATE KEY", None) | ("ENCRYPTED PRIVATE KEY", Some(_)) => {
                py.detach(|| private_from_der(&der, password))
            }
            _ => Err(PyValueError::new_err(format!(
                "unexpected PEM label {label:?} for the given password"
            ))),
        }
    }

    /// Load a DER SubjectPublicKeyInfo public key.
    #[pyo3(signature = (data, /, *, format = "spki"))]
    fn load_public_key_der(&self, data: &[u8], format: &str) -> PyResult<BignPublicKey> {
        public_from_der(data, format).map(BignPublicKey)
    }

    /// Load a PEM SubjectPublicKeyInfo public key.
    #[pyo3(signature = (data, /))]
    fn load_public_key_pem(&self, data: &[u8]) -> PyResult<BignPublicKey> {
        public_from_pem(data).map(BignPublicKey)
    }
}

/// A BIGN-256 private key. Its scalar is zeroized on drop by the `bignp256` crate.
#[pyclass(name = "BIGNPrivateKey", module = "oxcrypto.exchange.bign", frozen)]
pub(super) struct BignPrivateKey(SecretKey);

impl BignPrivateKey {
    fn der(
        &self,
        format: &str,
        password: Option<&[u8]>,
    ) -> PyResult<(&'static str, Zeroizing<Vec<u8>>)> {
        check_format(format, "pkcs8")?;
        let (label, document) = match password {
            None => ("PRIVATE KEY", self.0.to_pkcs8_der()),
            Some(password) => (
                "ENCRYPTED PRIVATE KEY",
                self.0.to_pkcs8_encrypted_der(password),
            ),
        };
        let document = document.map_err(|error| PyValueError::new_err(error.to_string()))?;
        Ok((label, Zeroizing::new(document.as_bytes().to_vec())))
    }
}

#[pymethods]
impl BignPrivateKey {
    #[getter]
    fn curve(&self) -> Bign {
        Bign::P256
    }

    fn public_key(&self) -> BignPublicKey {
        BignPublicKey(self.0.public_key())
    }

    /// Return the shared secret: the x-coordinate of the shared point, little-endian.
    #[pyo3(signature = (peer, /))]
    fn exchange<'py>(
        &self,
        py: Python<'py>,
        peer: &Bound<'py, BignPublicKey>,
    ) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.exchange_secret(py, peer).0)
    }

    /// Compute the shared secret into a Rust-owned buffer.
    #[pyo3(signature = (peer, /))]
    fn exchange_secret(
        &self,
        py: Python<'_>,
        peer: &Bound<'_, BignPublicKey>,
    ) -> crate::secret::SecretBytes {
        let peer = peer.get().0;
        py.detach(|| {
            let scalar = Zeroizing::new(self.0.to_nonzero_scalar());
            let shared = bignp256::ecdh::diffie_hellman(&*scalar, peer.as_affine());
            crate::secret::SecretBytes(Zeroizing::new(shared.raw_secret_bytes().to_vec()))
        })
    }

    /// Return the 32-byte little-endian private scalar.
    fn to_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &Zeroizing::new(self.0.to_bytes()))
    }

    #[pyo3(signature = (*, format = "pkcs8", password = None))]
    fn to_der<'py>(
        &self,
        py: Python<'py>,
        format: &str,
        password: Option<&[u8]>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let (_, der) = py.detach(|| self.der(format, password))?;
        Ok(PyBytes::new(py, &der))
    }

    #[pyo3(signature = (*, format = "pkcs8", password = None))]
    fn to_pem<'py>(
        &self,
        py: Python<'py>,
        format: &str,
        password: Option<&[u8]>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let (label, der) = py.detach(|| self.der(format, password))?;
        pem(py, label, &der)
    }

    fn __eq__(&self, other: &Bound<'_, PyAny>) -> bool {
        other.cast::<Self>().is_ok_and(|other| {
            self.0
                .as_scalar_value()
                .ct_eq(other.get().0.as_scalar_value())
                .into()
        })
    }

    fn __repr__(&self) -> &'static str {
        "BIGNPrivateKey(curve=BIGN.P256)"
    }
}

/// A BIGN-256 public key.
#[pyclass(name = "BIGNPublicKey", module = "oxcrypto.exchange.bign", frozen, eq)]
#[derive(PartialEq)]
pub(super) struct BignPublicKey(PublicKey);

#[pymethods]
impl BignPublicKey {
    #[getter]
    fn curve(&self) -> Bign {
        Bign::P256
    }

    /// Return the 64-byte untagged point encoding (STB 34.101.45).
    fn to_bytes(&self) -> Vec<u8> {
        self.0.to_bytes().into()
    }

    #[pyo3(signature = (*, format = "spki"))]
    fn to_der(&self, format: &str) -> PyResult<Vec<u8>> {
        check_format(format, "spki")?;
        self.0
            .to_public_key_der()
            .map(|document| document.into_vec())
            .map_err(|error| PyValueError::new_err(error.to_string()))
    }

    #[pyo3(signature = (*, format = "spki"))]
    fn to_pem<'py>(&self, py: Python<'py>, format: &str) -> PyResult<Bound<'py, PyBytes>> {
        pem(py, "PUBLIC KEY", &self.to_der(format)?)
    }

    fn __repr__(&self) -> &'static str {
        "BIGNPublicKey(curve=BIGN.P256)"
    }
}
