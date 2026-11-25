use elliptic_curve::Generate;
use k256::schnorr::{Signature, SigningKey, VerifyingKey};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::template::{invalid, os_error};

/// Schnorr signatures over elliptic curves.
#[pyclass(
    name = "SCHNORR",
    module = "oxcrypto.signature.schnorr",
    frozen,
    eq,
    rename_all = "SCREAMING_SNAKE_CASE"
)]
#[derive(Clone, Copy, PartialEq)]
pub(super) enum Schnorr {
    /// BIP 340 Schnorr signatures over secp256k1.
    Bip340,
}

#[pymethods]
impl Schnorr {
    /// Generate a private key from the operating system CSPRNG.
    fn generate(&self) -> SchnorrPrivateKey {
        SchnorrPrivateKey(SigningKey::generate())
    }

    /// Load a private key from its 32-byte big-endian scalar.
    #[pyo3(signature = (data, /))]
    fn load_private_bytes(&self, data: &[u8]) -> PyResult<SchnorrPrivateKey> {
        self.private_key_from_bytes(data)
    }

    fn private_key_from_bytes(&self, data: &[u8]) -> PyResult<SchnorrPrivateKey> {
        if data.len() != 32 {
            return Err(PyValueError::new_err("private key must be 32 bytes"));
        }
        SigningKey::from_slice(data)
            .map(SchnorrPrivateKey)
            .map_err(invalid("invalid private key"))
    }

    /// Load a public key from its 32-byte x-only encoding.
    #[pyo3(signature = (data, /))]
    fn load_public_bytes(&self, data: &[u8]) -> PyResult<SchnorrPublicKey> {
        self.public_key_from_bytes(data)
    }

    fn public_key_from_bytes(&self, data: &[u8]) -> PyResult<SchnorrPublicKey> {
        if data.len() != 32 {
            return Err(PyValueError::new_err("public key must be 32 bytes"));
        }
        VerifyingKey::from_slice(data)
            .map(SchnorrPublicKey)
            .map_err(invalid("invalid public key"))
    }
}

/// A BIP 340 private key. Its scalar is zeroized on drop by the `k256` crate.
#[pyclass(
    name = "SchnorrPrivateKey",
    module = "oxcrypto.signature.schnorr",
    frozen
)]
pub(crate) struct SchnorrPrivateKey(pub(crate) SigningKey);

#[pymethods]
impl SchnorrPrivateKey {
    #[getter]
    fn algorithm(&self) -> Schnorr {
        Schnorr::Bip340
    }

    fn public_key(&self) -> SchnorrPublicKey {
        SchnorrPublicKey(*self.0.verifying_key())
    }

    /// Sign a message. `aux_rand` defaults to 32 fresh bytes from the OS CSPRNG.
    #[pyo3(signature = (data, /, *, aux_rand = None))]
    fn sign<'py>(
        &self,
        py: Python<'py>,
        data: &[u8],
        aux_rand: Option<&[u8]>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let mut aux = Zeroizing::new([0u8; 32]);
        match aux_rand {
            Some(value) if value.len() == 32 => aux.copy_from_slice(value),
            Some(_) => return Err(PyValueError::new_err("aux_rand must be 32 bytes")),
            None => getrandom::fill(aux.as_mut_slice()).map_err(os_error)?,
        }
        let signature = py
            .detach(|| self.0.sign_raw(data, &aux))
            .map_err(invalid("signing failed"))?;
        Ok(PyBytes::new(py, &signature.to_bytes()))
    }

    /// Return the 32-byte big-endian private scalar.
    fn to_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &Zeroizing::new(self.0.to_bytes()))
    }

    fn __eq__(&self, other: &Bound<'_, PyAny>) -> bool {
        other.cast::<Self>().is_ok_and(|other| {
            self.0
                .as_nonzero_scalar()
                .ct_eq(other.get().0.as_nonzero_scalar())
                .into()
        })
    }

    fn __repr__(&self) -> &'static str {
        "SchnorrPrivateKey(algorithm=SCHNORR.BIP340)"
    }
}

/// A BIP 340 x-only public key.
#[pyclass(
    name = "SchnorrPublicKey",
    module = "oxcrypto.signature.schnorr",
    frozen,
    eq
)]
#[derive(PartialEq)]
pub(crate) struct SchnorrPublicKey(pub(crate) VerifyingKey);

#[pymethods]
impl SchnorrPublicKey {
    #[getter]
    fn algorithm(&self) -> Schnorr {
        Schnorr::Bip340
    }

    /// Verify a 64-byte signature over a message.
    #[pyo3(signature = (signature, data, /))]
    fn verify(&self, py: Python<'_>, signature: &[u8], data: &[u8]) -> bool {
        Signature::try_from(signature)
            .is_ok_and(|signature| py.detach(|| self.0.verify_raw(data, &signature).is_ok()))
    }

    /// Return the 32-byte x-only public key.
    fn to_bytes(&self) -> Vec<u8> {
        self.0.to_bytes().to_vec()
    }

    fn __repr__(&self) -> &'static str {
        "SchnorrPublicKey(algorithm=SCHNORR.BIP340)"
    }
}
