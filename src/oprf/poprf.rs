use pyo3::prelude::*;
use pyo3::types::PyBytes;

use super::template::{ClientState, Key, Mode, Source, Suite, selector, validate_public};
use crate::secret::SecretBytes;

selector! {
    /// RFC 9497 POPRF (partially oblivious mode) ciphersuites.
    Poprf, "POPRF", "oxcrypto.oprf.poprf"
}

#[pymethods]
#[allow(clippy::wrong_self_convention)]
impl Poprf {
    /// Generate a server private key from the operating system RNG.
    fn generate(&self, py: Python<'_>) -> PyResult<PoprfPrivateKey> {
        Key::new(py, Mode::Poprf, (*self).into(), Source::Generate).map(PoprfPrivateKey)
    }

    /// Derive a server private key with RFC 9497 `DeriveKeyPair`.
    #[pyo3(signature = (seed, info, /))]
    fn derive_private_key(
        &self,
        py: Python<'_>,
        seed: &[u8],
        info: &[u8],
    ) -> PyResult<PoprfPrivateKey> {
        Key::new(py, Mode::Poprf, (*self).into(), Source::Seed(seed, info)).map(PoprfPrivateKey)
    }

    /// Load a server private key from its serialized scalar.
    #[pyo3(signature = (data, /))]
    fn load_private_bytes(&self, py: Python<'_>, data: &[u8]) -> PyResult<PoprfPrivateKey> {
        Key::new(py, Mode::Poprf, (*self).into(), Source::Key(data)).map(PoprfPrivateKey)
    }

    /// Load a server public key from its serialized element.
    #[pyo3(signature = (data, /))]
    fn load_public_bytes(&self, data: &[u8]) -> PyResult<PoprfPublicKey> {
        validate_public((*self).into(), data)?;
        Ok(PoprfPublicKey {
            suite: (*self).into(),
            bytes: data.to_vec(),
        })
    }

    /// Blind `input` with a random scalar; returns the client state to finalize.
    #[pyo3(signature = (input, /))]
    fn blind(&self, py: Python<'_>, input: &[u8]) -> PyResult<PoprfClient> {
        ClientState::blind(py, Mode::Poprf, (*self).into(), input).map(PoprfClient)
    }
}

/// POPRF server private key; it cannot be copied or pickled.
#[pyclass(name = "POPRFPrivateKey", module = "oxcrypto.oprf.poprf", frozen)]
pub(super) struct PoprfPrivateKey(Key);

#[pymethods]
impl PoprfPrivateKey {
    #[getter]
    fn algorithm(&self) -> Poprf {
        self.0.suite.into()
    }

    /// The serialized private scalar.
    fn to_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        self.0.to_bytes(py)
    }

    fn public_key(&self) -> PoprfPublicKey {
        PoprfPublicKey {
            suite: self.0.suite,
            bytes: self
                .0
                .public_bytes()
                .expect("verifiable servers have a public key"),
        }
    }

    /// Evaluate a client's blinded element under the public `info`; returns `(evaluated_element, proof)`.
    #[pyo3(signature = (blinded_element, /, *, info = b"".as_slice()))]
    fn blind_evaluate<'py>(
        &self,
        py: Python<'py>,
        blinded_element: &[u8],
        info: &[u8],
    ) -> PyResult<(Bound<'py, PyBytes>, Bound<'py, PyBytes>)> {
        let (evaluated, proof) = self.0.blind_evaluate(py, blinded_element, info)?;
        Ok((PyBytes::new(py, &evaluated), PyBytes::new(py, &proof)))
    }

    /// Compute the PRF output for `input` directly with the private key.
    #[pyo3(signature = (input, /, *, info = b"".as_slice()))]
    fn evaluate<'py>(
        &self,
        py: Python<'py>,
        input: &[u8],
        info: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        let output = self.0.evaluate(py, input, info)?;
        Ok(PyBytes::new(py, &output.0))
    }

    /// Compute the PRF output as `SecretBytes` for `input` directly with the private key.
    #[pyo3(signature = (input, /, *, info = b"".as_slice()))]
    fn evaluate_secret(&self, py: Python<'_>, input: &[u8], info: &[u8]) -> PyResult<SecretBytes> {
        self.0.evaluate(py, input, info)
    }

    /// Compare in constant time.
    fn __eq__(&self, other: PyRef<'_, Self>) -> bool {
        self.0.ct_eq(&other.0)
    }

    fn __repr__(&self) -> String {
        format!("<POPRFPrivateKey {}>", Poprf::repr(self.0.suite))
    }
}

/// POPRF server public key.
#[pyclass(name = "POPRFPublicKey", module = "oxcrypto.oprf.poprf", frozen)]
pub(super) struct PoprfPublicKey {
    suite: Suite,
    bytes: Vec<u8>,
}

#[pymethods]
impl PoprfPublicKey {
    #[getter]
    fn algorithm(&self) -> Poprf {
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
        format!("<POPRFPublicKey {}>", Poprf::repr(self.suite))
    }
}

/// POPRF client state after `blind`; `finalize` consumes it.
#[pyclass(name = "POPRFClient", module = "oxcrypto.oprf.poprf", frozen)]
pub(super) struct PoprfClient(ClientState);

#[pymethods]
impl PoprfClient {
    #[getter]
    fn algorithm(&self) -> Poprf {
        self.0.suite.into()
    }

    /// The blinded element to send to the server.
    #[getter]
    fn blinded_element<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.0.blinded_element)
    }

    /// Verify the server's proof, unblind, and return the PRF output.
    #[pyo3(signature = (evaluated_element, proof, public_key, /, *, info = b"".as_slice()))]
    fn finalize<'py>(
        &self,
        py: Python<'py>,
        evaluated_element: &[u8],
        proof: &[u8],
        public_key: PyRef<'_, PoprfPublicKey>,
        info: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        let output = self.0.finalize(
            py,
            public_key.suite,
            evaluated_element,
            proof,
            &public_key.bytes,
            info,
        )?;
        Ok(PyBytes::new(py, &output.0))
    }

    /// Verify the server's proof, unblind, and return the PRF output as `SecretBytes`.
    #[pyo3(signature = (evaluated_element, proof, public_key, /, *, info = b"".as_slice()))]
    fn finalize_secret(
        &self,
        py: Python<'_>,
        evaluated_element: &[u8],
        proof: &[u8],
        public_key: PyRef<'_, PoprfPublicKey>,
        info: &[u8],
    ) -> PyResult<SecretBytes> {
        self.0.finalize(
            py,
            public_key.suite,
            evaluated_element,
            proof,
            &public_key.bytes,
            info,
        )
    }

    fn __repr__(&self) -> String {
        format!("<POPRFClient {}>", Poprf::repr(self.0.suite))
    }
}
