use pyo3::exceptions::{PyOSError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use subtle::ConstantTimeEq;
use vrf_r255::{Proof, PublicKey, SecretKey};
use zeroize::Zeroizing;

/// RFC 9381 ECVRF ciphersuites.
#[pyclass(name = "ECVRF", module = "oxcrypto.vrf.ecvrf", frozen, eq)]
#[derive(Clone, Copy, PartialEq)]
pub(super) enum Ecvrf {
    /// ECVRF-RISTRETTO255-SHA512 (`vrf-r255`).
    #[pyo3(name = "RISTRETTO255_SHA512")]
    Ristretto255Sha512,
}

fn invalid_private() -> PyErr {
    PyValueError::new_err("private key must be a canonical nonzero 32-byte scalar")
}

fn array<const N: usize>(data: &[u8], what: &str) -> PyResult<[u8; N]> {
    data.try_into()
        .map_err(|_| PyValueError::new_err(format!("{what} must be {N} bytes")))
}

#[pymethods]
#[allow(clippy::wrong_self_convention)]
impl Ecvrf {
    /// Generate a private key from the operating system RNG.
    fn generate(&self) -> PyResult<EcvrfPrivateKey> {
        let mut bytes = Zeroizing::new([0u8; 32]);
        loop {
            getrandom::fill(&mut *bytes).map_err(|e| PyOSError::new_err(e.to_string()))?;
            // Rejection-sample below 2^253 so the accepted scalar is uniform in [1, l).
            bytes[31] &= 0x1f;
            if let Ok(key) = EcvrfPrivateKey::new(&bytes[..]) {
                return Ok(key);
            }
        }
    }

    /// Load a private key from its 32-byte canonical scalar encoding.
    #[pyo3(signature = (data, /))]
    fn load_private_bytes(&self, data: &[u8]) -> PyResult<EcvrfPrivateKey> {
        EcvrfPrivateKey::new(data)
    }

    /// Load a public key from its 32-byte ristretto255 encoding.
    #[pyo3(signature = (data, /))]
    fn load_public_bytes(&self, data: &[u8]) -> PyResult<EcvrfPublicKey> {
        PublicKey::from_bytes(array(data, "public key")?)
            .map(EcvrfPublicKey)
            .ok_or_else(|| PyValueError::new_err("invalid ristretto255 public key"))
    }
}

/// ECVRF private key; it cannot be copied or pickled.
///
/// `vrf_r255::SecretKey` is `Copy` and does not zeroize, so only the scalar bytes are kept
/// (wiped on drop) and the upstream key is rebuilt for each call.
#[pyclass(name = "EcvrfPrivateKey", module = "oxcrypto.vrf.ecvrf", frozen)]
pub(super) struct EcvrfPrivateKey {
    scalar: Zeroizing<[u8; 32]>,
    public: PublicKey,
}

impl EcvrfPrivateKey {
    fn new(data: &[u8]) -> PyResult<Self> {
        let scalar = Zeroizing::new(array::<32>(data, "private key")?);
        let key = Option::<SecretKey>::from(SecretKey::from_bytes(*scalar))
            .ok_or_else(invalid_private)?;
        Ok(Self {
            scalar,
            public: key.into(),
        })
    }

    fn key(&self) -> SecretKey {
        SecretKey::from_bytes(*self.scalar).expect("validated on load")
    }
}

#[pymethods]
impl EcvrfPrivateKey {
    #[getter]
    fn algorithm(&self) -> Ecvrf {
        Ecvrf::Ristretto255Sha512
    }

    /// The 32-byte scalar encoding.
    fn to_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.scalar[..])
    }

    fn public_key(&self) -> EcvrfPublicKey {
        EcvrfPublicKey(self.public)
    }

    /// Return the 80-byte proof `pi` for `alpha`.
    #[pyo3(signature = (alpha, /))]
    fn prove<'py>(&self, py: Python<'py>, alpha: &[u8]) -> Bound<'py, PyBytes> {
        let proof = py.detach(|| self.key().prove(alpha).to_bytes());
        PyBytes::new(py, &proof)
    }

    /// Compare in constant time.
    fn __eq__(&self, other: PyRef<'_, Self>) -> bool {
        self.scalar.ct_eq(&*other.scalar).into()
    }

    fn __repr__(&self) -> &'static str {
        "<EcvrfPrivateKey ECVRF.RISTRETTO255_SHA512>"
    }
}

/// ECVRF public key.
#[pyclass(name = "EcvrfPublicKey", module = "oxcrypto.vrf.ecvrf", frozen)]
pub(super) struct EcvrfPublicKey(PublicKey);

impl EcvrfPublicKey {
    fn output(&self, py: Python<'_>, alpha: &[u8], proof: [u8; 80]) -> Option<[u8; 64]> {
        let proof = Proof::from_bytes(proof)?;
        py.detach(|| Option::from(self.0.verify(alpha, &proof)))
    }
}

#[pymethods]
impl EcvrfPublicKey {
    #[getter]
    fn algorithm(&self) -> Ecvrf {
        Ecvrf::Ristretto255Sha512
    }

    /// The 32-byte ristretto255 encoding.
    fn to_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.0.to_bytes())
    }

    /// Verify `proof` for `alpha`; return the 64-byte VRF output `beta`, or `None` if invalid.
    #[pyo3(signature = (alpha, proof, /))]
    fn verify<'py>(
        &self,
        py: Python<'py>,
        alpha: &[u8],
        proof: &[u8],
    ) -> PyResult<Option<Bound<'py, PyBytes>>> {
        Ok(self
            .output(py, alpha, array(proof, "proof")?)
            .map(|beta| PyBytes::new(py, &beta)))
    }

    /// Return whether the proof verifies.
    #[pyo3(signature = (alpha, proof, /))]
    fn check(&self, py: Python<'_>, alpha: &[u8], proof: &[u8]) -> bool {
        proof
            .try_into()
            .ok()
            .and_then(|proof| self.output(py, alpha, proof))
            .is_some()
    }

    /// Verify the proof and return its 64-byte output.
    #[pyo3(signature = (alpha, proof, /))]
    fn verify_and_hash<'py>(
        &self,
        py: Python<'py>,
        alpha: &[u8],
        proof: &[u8],
    ) -> Option<Bound<'py, PyBytes>> {
        self.output(py, alpha, proof.try_into().ok()?)
            .map(|beta| PyBytes::new(py, &beta))
    }

    fn __eq__(&self, other: PyRef<'_, Self>) -> bool {
        self.0 == other.0
    }

    fn __repr__(&self) -> &'static str {
        "<EcvrfPublicKey ECVRF.RISTRETTO255_SHA512>"
    }
}
