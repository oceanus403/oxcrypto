use pyo3::prelude::*;
use pyo3::types::PyBytes;

use super::template::{ClientState, Key, Mode, Source, selector};
use crate::secret::SecretBytes;

selector! {
    /// RFC 9497 OPRF (base mode) ciphersuites.
    Oprf, "OPRF", "oxcrypto.oprf.oprf"
}

#[pymethods]
#[allow(clippy::wrong_self_convention)]
impl Oprf {
    /// Generate a server private key from the operating system RNG.
    fn generate(&self, py: Python<'_>) -> PyResult<OprfPrivateKey> {
        Key::new(py, Mode::Oprf, (*self).into(), Source::Generate).map(OprfPrivateKey)
    }

    /// Derive a server private key with RFC 9497 `DeriveKeyPair`.
    #[pyo3(signature = (seed, info, /))]
    fn derive_private_key(
        &self,
        py: Python<'_>,
        seed: &[u8],
        info: &[u8],
    ) -> PyResult<OprfPrivateKey> {
        Key::new(py, Mode::Oprf, (*self).into(), Source::Seed(seed, info)).map(OprfPrivateKey)
    }

    /// Load a server private key from its serialized scalar.
    #[pyo3(signature = (data, /))]
    fn load_private_bytes(&self, py: Python<'_>, data: &[u8]) -> PyResult<OprfPrivateKey> {
        Key::new(py, Mode::Oprf, (*self).into(), Source::Key(data)).map(OprfPrivateKey)
    }

    /// Blind `input` with a random scalar; returns the client state to finalize.
    #[pyo3(signature = (input, /))]
    fn blind(&self, py: Python<'_>, input: &[u8]) -> PyResult<OprfClient> {
        ClientState::blind(py, Mode::Oprf, (*self).into(), input).map(OprfClient)
    }
}

/// OPRF server private key; it cannot be copied or pickled.
#[pyclass(name = "OPRFPrivateKey", module = "oxcrypto.oprf.oprf", frozen)]
pub(super) struct OprfPrivateKey(Key);

#[pymethods]
impl OprfPrivateKey {
    #[getter]
    fn algorithm(&self) -> Oprf {
        self.0.suite.into()
    }

    /// The serialized private scalar.
    fn to_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        self.0.to_bytes(py)
    }

    /// Evaluate a client's blinded element; returns the evaluated element.
    #[pyo3(signature = (blinded_element, /))]
    fn blind_evaluate<'py>(
        &self,
        py: Python<'py>,
        blinded_element: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        let (evaluated, _) = self.0.blind_evaluate(py, blinded_element, b"")?;
        Ok(PyBytes::new(py, &evaluated))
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
        format!("<OPRFPrivateKey {}>", Oprf::repr(self.0.suite))
    }
}

/// OPRF client state after `blind`; `finalize` consumes it.
#[pyclass(name = "OPRFClient", module = "oxcrypto.oprf.oprf", frozen)]
pub(super) struct OprfClient(ClientState);

#[pymethods]
impl OprfClient {
    #[getter]
    fn algorithm(&self) -> Oprf {
        self.0.suite.into()
    }

    /// The blinded element to send to the server.
    #[getter]
    fn blinded_element<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.0.blinded_element)
    }

    /// Unblind the server's evaluated element and return the PRF output.
    #[pyo3(signature = (evaluated_element, /))]
    fn finalize<'py>(
        &self,
        py: Python<'py>,
        evaluated_element: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        let output = self
            .0
            .finalize(py, self.0.suite, evaluated_element, b"", b"", b"")?;
        Ok(PyBytes::new(py, &output.0))
    }

    /// Unblind the server's evaluated element and return the PRF output as `SecretBytes`.
    #[pyo3(signature = (evaluated_element, /))]
    fn finalize_secret(&self, py: Python<'_>, evaluated_element: &[u8]) -> PyResult<SecretBytes> {
        self.0
            .finalize(py, self.0.suite, evaluated_element, b"", b"", b"")
    }

    fn __repr__(&self) -> String {
        format!("<OPRFClient {}>", Oprf::repr(self.0.suite))
    }
}
