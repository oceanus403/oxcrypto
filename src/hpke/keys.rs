use std::any::Any;

use hpke::{Deserializable, Kem as KemTrait, Serializable};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;

use super::{Kem, hpke_error, with_kem};

type Key = Box<dyn Any + Send + Sync>;

/// An HPKE private key for one KEM, with its public key.
#[pyclass(name = "HpkePrivateKey", module = "oxcrypto.hpke", frozen)]
pub(crate) struct PrivateKey {
    kem: Kem,
    private: Key,
    public: Key,
}

/// An HPKE public key for one KEM.
#[pyclass(name = "HpkePublicKey", module = "oxcrypto.hpke", frozen)]
pub(crate) struct PublicKey {
    kem: Kem,
    key: Key,
}

fn downcast<T: 'static>(key: &Key, kem: Kem, expected: Kem) -> PyResult<&T> {
    if kem != expected {
        return Err(PyValueError::new_err("key belongs to a different KEM"));
    }
    Ok(key.downcast_ref().expect("key type matches its KEM"))
}

fn to_bytes<'py, T: Serializable>(py: Python<'py>, key: &T) -> PyResult<Bound<'py, PyBytes>> {
    PyBytes::new_with(py, T::size(), |output| {
        key.write_exact(output);
        Ok(())
    })
}

impl PrivateKey {
    fn new<K: KemTrait>(kem: Kem, (private, public): (K::PrivateKey, K::PublicKey)) -> Self
    where
        K::PrivateKey: Send + Sync + 'static,
        K::PublicKey: Send + Sync + 'static,
    {
        Self {
            kem,
            private: Box::new(private),
            public: Box::new(public),
        }
    }

    pub(super) fn keypair<K: KemTrait>(&self, kem: Kem) -> PyResult<(&K::PrivateKey, &K::PublicKey)>
    where
        K::PrivateKey: 'static,
        K::PublicKey: 'static,
    {
        Ok((
            downcast(&self.private, self.kem, kem)?,
            downcast(&self.public, self.kem, kem)?,
        ))
    }
}

impl PublicKey {
    pub(super) fn get<K: KemTrait>(&self, kem: Kem) -> PyResult<&K::PublicKey>
    where
        K::PublicKey: 'static,
    {
        downcast(&self.key, self.kem, kem)
    }
}

#[pymethods]
impl Kem {
    /// Generate a key pair from the operating system CSPRNG.
    fn generate(&self) -> PrivateKey {
        with_kem!(*self, K => PrivateKey::new::<K>(*self, K::gen_keypair()))
    }

    /// Derive a key pair deterministically from input keying material (DeriveKeyPair).
    #[pyo3(signature = (ikm, /))]
    fn derive_key_pair(&self, ikm: &[u8]) -> PrivateKey {
        with_kem!(*self, K => PrivateKey::new::<K>(*self, K::derive_keypair(ikm)))
    }

    /// Load a private key in its RFC 9180 SerializePrivateKey encoding.
    #[pyo3(signature = (data, /))]
    fn load_private_bytes(&self, data: &[u8]) -> PyResult<PrivateKey> {
        with_kem!(*self, K => {
            let private = <K as KemTrait>::PrivateKey::from_bytes(data).map_err(hpke_error)?;
            let public = K::sk_to_pk(&private);
            Ok(PrivateKey::new::<K>(*self, (private, public)))
        })
    }

    /// Load a public key in its RFC 9180 SerializePublicKey encoding.
    #[pyo3(signature = (data, /))]
    fn load_public_bytes(&self, data: &[u8]) -> PyResult<PublicKey> {
        with_kem!(*self, K => {
            let key = <K as KemTrait>::PublicKey::from_bytes(data).map_err(hpke_error)?;
            Ok(PublicKey { kem: *self, key: Box::new(key) })
        })
    }
}

#[pymethods]
impl PrivateKey {
    #[getter]
    fn kem(&self) -> Kem {
        self.kem
    }

    /// Return the matching public key.
    fn public_key(&self) -> PublicKey {
        with_kem!(self.kem, K => {
            let (_, public) = self.keypair::<K>(self.kem).expect("own KEM");
            PublicKey { kem: self.kem, key: Box::new(public.clone()) }
        })
    }

    /// Return the RFC 9180 SerializePrivateKey encoding.
    fn to_bytes<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        with_kem!(self.kem, K => to_bytes(py, self.keypair::<K>(self.kem)?.0))
    }
}

#[pymethods]
impl PublicKey {
    #[getter]
    fn kem(&self) -> Kem {
        self.kem
    }

    /// Return the RFC 9180 SerializePublicKey encoding.
    fn to_bytes<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        with_kem!(self.kem, K => to_bytes(py, self.get::<K>(self.kem)?))
    }
}
