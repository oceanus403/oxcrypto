use pyo3::prelude::*;
use pyo3::types::PyBytes;

use super::template::{ClientState, Key, Mode, Source, Suite, selector, validate_public};
use crate::secret::SecretBytes;

selector! {
    /// RFC 9497 VOPRF (verifiable mode) ciphersuites.
    Voprf, "VOPRF", "oxcrypto.oprf.voprf"
}

#[pymethods]
#[allow(clippy::wrong_self_convention)]
impl Voprf {
    /// Generate a server private key from the operating system RNG.
    fn generate(&self, py: Python<'_>) -> PyResult<VoprfPrivateKey> {
        Key::new(py, Mode::Voprf, (*self).into(), Source::Generate).map(VoprfPrivateKey)
    }

    /// Derive a server private key with RFC 9497 `DeriveKeyPair`.
    #[pyo3(signature = (seed, info, /))]
    fn derive_private_key(
        &self,
        py: Python<'_>,
        seed: &[u8],
        info: &[u8],
    ) -> PyResult<VoprfPrivateKey> {
        Key::new(py, Mode::Voprf, (*self).into(), Source::Seed(seed, info)).map(VoprfPrivateKey)
    }

    /// Load a server private key from its serialized scalar.
    #[pyo3(signature = (data, /))]
    fn load_private_bytes(&self, py: Python<'_>, data: &[u8]) -> PyResult<VoprfPrivateKey> {
        Key::new(py, Mode::Voprf, (*self).into(), Source::Key(data)).map(VoprfPrivateKey)
    }

    /// Load a server public key from its serialized element.
    #[pyo3(signature = (data, /))]
    fn load_public_bytes(&self, data: &[u8]) -> PyResult<VoprfPublicKey> {
        validate_public((*self).into(), data)?;
        Ok(VoprfPublicKey {
            suite: (*self).into(),
            bytes: data.to_vec(),
        })
    }

    /// Blind `input` with a random scalar; returns the client state to finalize.
    #[pyo3(signature = (input, /))]
    fn blind(&self, py: Python<'_>, input: &[u8]) -> PyResult<VoprfClient> {
        ClientState::blind(py, Mode::Voprf, (*self).into(), input).map(VoprfClient)
    }
}

/// VOPRF server private key; it cannot be copied or pickled.
#[pyclass(name = "VOPRFPrivateKey", module = "oxcrypto.oprf.voprf", frozen)]
pub(super) struct VoprfPrivateKey(Key);

#[pymethods]
impl VoprfPrivateKey {
    #[getter]
    fn algorithm(&self) -> Voprf {
        self.0.suite.into()
    }

    /// The serialized private scalar.
    fn to_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        self.0.to_bytes(py)
    }

    fn public_key(&self) -> VoprfPublicKey {
        VoprfPublicKey {
            suite: self.0.suite,
            bytes: self
                .0
                .public_bytes()
                .expect("verifiable servers have a public key"),
        }
    }

    /// Evaluate a client's blinded element; returns `(evaluated_element, proof)`.
    #[pyo3(signature = (blinded_element, /))]
    fn blind_evaluate<'py>(
        &self,
        py: Python<'py>,
        blinded_element: &[u8],
    ) -> PyResult<(Bound<'py, PyBytes>, Bound<'py, PyBytes>)> {
        let (evaluated, proof) = self.0.blind_evaluate(py, blinded_element, b"")?;
        Ok((PyBytes::new(py, &evaluated), PyBytes::new(py, &proof)))
    }

    /// Compute the PRF output for `input` directly with the private key.
    #[pyo3(signature = (input, /))]
    fn evaluate<'py>(&self, py: Python<'py>, input: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
        let output = self.0.evaluate(py, input, b"")?;
        Ok(PyBytes::new(py, &output.0))
    }

    /// Compute the PRF output as `SecretBytes` for `input` directly with the private key.
    #[pyo3(signature = (input, /))]
    fn evaluate_secret(&self, py: Python<'_>, input: &[u8]) -> PyResult<SecretBytes> {
        self.0.evaluate(py, input, b"")
    }

    /// Compare in constant time.
    fn __eq__(&self, other: PyRef<'_, Self>) -> bool {
        self.0.ct_eq(&other.0)
    }

    fn __repr__(&self) -> String {
        format!("<VOPRFPrivateKey {}>", Voprf::repr(self.0.suite))
    }
}

/// VOPRF server public key.
#[pyclass(name = "VOPRFPublicKey", module = "oxcrypto.oprf.voprf", frozen)]
pub(super) struct VoprfPublicKey {
    suite: Suite,
    bytes: Vec<u8>,
}

#[pymethods]
impl VoprfPublicKey {
    #[getter]
    fn algorithm(&self) -> Voprf {
        self.suite.into()
    }

    /// The serialized public element.
    fn to_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.bytes)
    }

    fn __eq__(&self, other: PyRef<'_, Self>) -> bool {
        self.suite == other.suite && self.bytes == other.bytes
    }

    fn __hash__(&self) -> u64 {
        crate::signature::template::key_hash(&self.bytes)
    }

    fn __repr__(&self) -> String {
        format!("<VOPRFPublicKey {}>", Voprf::repr(self.suite))
    }
}

/// VOPRF client state after `blind`; `finalize` consumes it.
#[pyclass(name = "VOPRFClient", module = "oxcrypto.oprf.voprf", frozen)]
pub(super) struct VoprfClient(ClientState);

#[pymethods]
impl VoprfClient {
    #[getter]
    fn algorithm(&self) -> Voprf {
        self.0.suite.into()
    }

    /// The blinded element to send to the server.
    #[getter]
    fn blinded_element<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.0.blinded_element)
    }

    /// Verify the server's proof, unblind, and return the PRF output.
    #[pyo3(signature = (evaluated_element, proof, public_key, /))]
    fn finalize<'py>(
        &self,
        py: Python<'py>,
        evaluated_element: &[u8],
        proof: &[u8],
        public_key: PyRef<'_, VoprfPublicKey>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let output = self.0.finalize(
            py,
            public_key.suite,
            evaluated_element,
            proof,
            &public_key.bytes,
            b"",
        )?;
        Ok(PyBytes::new(py, &output.0))
    }

    /// Verify the server's proof, unblind, and return the PRF output as `SecretBytes`.
    #[pyo3(signature = (evaluated_element, proof, public_key, /))]
    fn finalize_secret(
        &self,
        py: Python<'_>,
        evaluated_element: &[u8],
        proof: &[u8],
        public_key: PyRef<'_, VoprfPublicKey>,
    ) -> PyResult<SecretBytes> {
        self.0.finalize(
            py,
            public_key.suite,
            evaluated_element,
            proof,
            &public_key.bytes,
            b"",
        )
    }

    fn __repr__(&self) -> String {
        format!("<VOPRFClient {}>", Voprf::repr(self.0.suite))
    }
}
