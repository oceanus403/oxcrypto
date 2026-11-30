use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use ssh_key::{HashAlg, LineEnding, PublicKey, SshSig};

use super::convert::{self, Private, error};

/// SSH signatures (`sshsig`, OpenSSH PROTOCOL.sshsig), selected by message hash.
#[pyclass(name = "SSHSIG", module = "oxcrypto.ssh.sshsig", frozen, eq, hash)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Variant {
    #[pyo3(name = "SHA256")]
    Sha256,
    #[pyo3(name = "SHA512")]
    Sha512,
}

fn check_namespace(namespace: &str) -> PyResult<()> {
    if namespace.is_empty() {
        Err(PyValueError::new_err("namespace must not be empty"))
    } else {
        Ok(())
    }
}

impl Variant {
    fn hash(self) -> HashAlg {
        match self {
            Self::Sha256 => HashAlg::Sha256,
            Self::Sha512 => HashAlg::Sha512,
        }
    }
}

#[pymethods]
impl Variant {
    /// Sign `message` in `namespace`. Returns an armored `SSH SIGNATURE` PEM block.
    #[pyo3(signature = (message, /, *, private_key, namespace))]
    fn sign<'py>(
        &self,
        py: Python<'py>,
        message: &[u8],
        private_key: &Bound<'py, PyAny>,
        namespace: &str,
    ) -> PyResult<Bound<'py, PyBytes>> {
        check_namespace(namespace)?;
        let signer = Private::extract(private_key)?.signer()?;
        let hash = self.hash();
        let signature = py
            .detach(|| SshSig::sign(&signer, namespace, hash, message))
            .map_err(error)?;
        let pem = signature.to_pem(LineEnding::LF).map_err(error)?;
        Ok(PyBytes::new(py, pem.as_bytes()))
    }

    /// Return whether `signature` is a valid signature by `public_key` over `message`
    /// in `namespace` using this variant's hash.
    #[pyo3(signature = (signature, message, /, *, public_key, namespace))]
    fn verify(
        &self,
        py: Python<'_>,
        signature: &[u8],
        message: &[u8],
        public_key: &Bound<'_, PyAny>,
        namespace: &str,
    ) -> PyResult<bool> {
        check_namespace(namespace)?;
        let key = PublicKey::from(convert::public_data(public_key)?);
        let Ok(signature) = SshSig::from_pem(signature) else {
            return Ok(false);
        };
        Ok(signature.hash_alg() == self.hash()
            && py.detach(|| key.verify(namespace, message, &signature).is_ok()))
    }
}
