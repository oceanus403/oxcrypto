use const_oid::db::fips203;
use ml_kem::{DecapsulationKey, MlKem512, MlKem768, MlKem1024};
use pkcs8::ObjectIdentifier;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::template::{Seeded, kem};
use crate::signature::pkcs8 as encoding;
use crate::signature::template::{decode_private, decode_public, encode_private, encode_public};

kem! {
    /// ML-KEM (FIPS 203). Private keys serialize as the 64-byte `d || z` seed.
    MlKem, "ML_KEM", MlKemPrivateKey, "MLKEMPrivateKey", MlKemPublicKey, "MLKEMPublicKey",
    "oxcrypto.kem.ml_kem" {
        MlKem512 = "ML_KEM_512" => &Seeded::<DecapsulationKey<MlKem512>>::BACKEND,
        MlKem768 = "ML_KEM_768" => &Seeded::<DecapsulationKey<MlKem768>>::BACKEND,
        MlKem1024 = "ML_KEM_1024" => &Seeded::<DecapsulationKey<MlKem1024>>::BACKEND,
    } {
        /// Load a PKCS#8 DER private key, optionally PBES2-encrypted.
        #[pyo3(signature = (data, /, *, password = None))]
        fn load_private_der(
            &self,
            py: Python<'_>,
            data: &[u8],
            password: Option<&[u8]>,
        ) -> PyResult<MlKemPrivateKey> {
            self.load_pkcs8(py, data, password, false)
        }

        /// Load a PKCS#8 PEM private key, optionally PBES2-encrypted.
        #[pyo3(signature = (data, /, *, password = None))]
        fn load_private_pem(
            &self,
            py: Python<'_>,
            data: &[u8],
            password: Option<&[u8]>,
        ) -> PyResult<MlKemPrivateKey> {
            self.load_pkcs8(py, data, password, true)
        }

        /// Load an SPKI DER public key.
        #[pyo3(signature = (data, /))]
        fn load_public_der(&self, py: Python<'_>, data: &[u8]) -> PyResult<MlKemPublicKey> {
            self.load_spki(py, data, false)
        }

        /// Load an SPKI PEM public key.
        #[pyo3(signature = (data, /))]
        fn load_public_pem(&self, py: Python<'_>, data: &[u8]) -> PyResult<MlKemPublicKey> {
            self.load_spki(py, data, true)
        }
    } {
        #[pyo3(signature = (*, format = "pkcs8", password = None))]
        fn to_der<'py>(
            &self,
            py: Python<'py>,
            format: &str,
            password: Option<&[u8]>,
        ) -> PyResult<Bound<'py, PyBytes>> {
            self.to_pkcs8(py, format, password, false)
        }

        #[pyo3(signature = (*, format = "pkcs8", password = None))]
        fn to_pem<'py>(
            &self,
            py: Python<'py>,
            format: &str,
            password: Option<&[u8]>,
        ) -> PyResult<Bound<'py, PyBytes>> {
            self.to_pkcs8(py, format, password, true)
        }
    } {
        #[pyo3(signature = (*, format = "spki"))]
        fn to_der<'py>(&self, py: Python<'py>, format: &str) -> PyResult<Bound<'py, PyBytes>> {
            self.to_spki(py, format, false)
        }

        #[pyo3(signature = (*, format = "spki"))]
        fn to_pem<'py>(&self, py: Python<'py>, format: &str) -> PyResult<Bound<'py, PyBytes>> {
            self.to_spki(py, format, true)
        }
    }
}

#[allow(
    deprecated,
    reason = "the stored expanded key is only compared, never loaded"
)]
fn expanded<K: kem::KeyInit + ml_kem::ExpandedKeyEncoding>(
    seed: &[u8],
) -> Option<Zeroizing<Vec<u8>>> {
    let key = K::new_from_slice(seed).ok()?;
    Some(Zeroizing::new(
        Zeroizing::new(key.to_expanded_bytes()).to_vec(),
    ))
}

impl MlKem {
    fn oid(&self) -> ObjectIdentifier {
        match self {
            Self::MlKem512 => fips203::ID_ALG_ML_KEM_512,
            Self::MlKem768 => fips203::ID_ALG_ML_KEM_768,
            Self::MlKem1024 => fips203::ID_ALG_ML_KEM_1024,
        }
    }

    fn expanded(&self, seed: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        match self {
            Self::MlKem512 => expanded::<DecapsulationKey<MlKem512>>(seed),
            Self::MlKem768 => expanded::<DecapsulationKey<MlKem768>>(seed),
            Self::MlKem1024 => expanded::<DecapsulationKey<MlKem1024>>(seed),
        }
    }

    fn load_pkcs8(
        &self,
        py: Python<'_>,
        data: &[u8],
        password: Option<&[u8]>,
        pem: bool,
    ) -> PyResult<MlKemPrivateKey> {
        let seed = py.detach(|| {
            let document = decode_private(data, password, pem)?;
            let (seed, stored) = encoding::seed_from_der(self.oid(), document.as_bytes())?;
            if let Some(stored) = stored {
                let matches = self
                    .expanded(&seed)
                    .is_some_and(|derived| bool::from(derived.ct_eq(&stored)));
                if !matches {
                    return Err(PyValueError::new_err(
                        "expanded private key does not match its seed",
                    ));
                }
            }
            Ok(seed)
        })?;
        self.load_private_bytes(py, &seed)
    }

    fn load_spki(&self, py: Python<'_>, data: &[u8], pem: bool) -> PyResult<MlKemPublicKey> {
        let document = decode_public(data, pem)?;
        let public = encoding::public_from_der(self.oid(), document.as_bytes())?;
        self.load_public_bytes(py, &public)
    }
}

impl MlKemPrivateKey {
    fn to_pkcs8<'py>(
        &self,
        py: Python<'py>,
        format: &str,
        password: Option<&[u8]>,
        pem: bool,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let encoded = py.detach(|| {
            let document = encoding::seed_document(self.algorithm.oid(), &self.key.to_bytes())?;
            encode_private(document, format, password, pem)
        })?;
        Ok(PyBytes::new(py, &encoded))
    }
}

impl MlKemPublicKey {
    fn to_spki<'py>(
        &self,
        py: Python<'py>,
        format: &str,
        pem: bool,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let document = encoding::spki_document(self.algorithm.oid(), &self.key.to_bytes())?;
        Ok(PyBytes::new(py, &encode_public(document, format, pem)?))
    }
}
