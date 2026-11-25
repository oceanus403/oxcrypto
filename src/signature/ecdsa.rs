use ecdsa::{RecoveryId, Signature, SigningKey, VerifyingKey, hazmat};
use elliptic_curve::{FieldBytes, Generate, SecretKey};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyInt};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::template::{
    HashKind, der_signature, invalid, message_digest, os_error, pem, private_der, private_from_der,
    private_from_pem, public_der, public_from_der, public_from_pem, with_digest,
};

macro_rules! ecdsa_curves {
    ($($variant:ident => $curve:ty),+ $(,)?) => {
        /// ECDSA (FIPS 186-5, SEC 1) over RustCrypto elliptic curves.
        #[pyclass(
            name = "ECDSA",
            module = "oxcrypto.signature.ecdsa",
            frozen,
            eq,
            rename_all = "SCREAMING_SNAKE_CASE"
        )]
        #[derive(Clone, Copy, PartialEq)]
        pub(crate) enum Ecdsa {
            $($variant),+
        }

        pub(crate) enum Secret {
            $($variant(SigningKey<$curve>)),+
        }

        #[derive(PartialEq)]
        pub(crate) enum Public {
            $($variant(VerifyingKey<$curve>)),+
        }

        impl Secret {
            pub(crate) fn curve(&self) -> Ecdsa {
                match self {
                    $(Self::$variant(_) => Ecdsa::$variant),+
                }
            }

            pub(crate) fn secret_bytes(&self) -> Zeroizing<Vec<u8>> {
                match self {
                    $(Self::$variant(key) => Zeroizing::new(Zeroizing::new(key.to_bytes()).to_vec())),+
                }
            }

            pub(crate) fn public(&self) -> Public {
                match self {
                    $(Self::$variant(key) => Public::$variant(*key.verifying_key())),+
                }
            }

            fn to_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
                match self {
                    $(Self::$variant(key) => PyBytes::new(py, &Zeroizing::new(key.to_bytes()))),+
                }
            }

            fn to_der(
                &self,
                format: &str,
                password: Option<&[u8]>,
            ) -> PyResult<(&'static str, Zeroizing<Vec<u8>>)> {
                match self {
                    $(Self::$variant(key) => private_der(&SecretKey::from(key), format, password)),+
                }
            }

            fn ct_eq(&self, other: &Self) -> bool {
                match (self, other) {
                    $((Self::$variant(a), Self::$variant(b)) => a.ct_eq(b).into(),)+
                    #[allow(unreachable_patterns)]
                    _ => false,
                }
            }

            pub(crate) fn sign(
                &self,
                hash: HashKind,
                data: &[u8],
                prehashed: bool,
                deterministic: bool,
                der: bool,
            ) -> PyResult<(Vec<u8>, u8)> {
                match self {
                    $(Self::$variant(key) => with_digest!(hash, D => {
                        let z = message_digest::<D>(data, prehashed)?;
                        // RFC 6979 section 3.6: hedged signing mixes fresh entropy into k.
                        let mut entropy = Zeroizing::new(FieldBytes::<$curve>::default());
                        if !deterministic {
                            getrandom::fill(&mut entropy).map_err(os_error)?;
                        }
                        let ad: &[u8] = if deterministic { &[] } else { &entropy };
                        let (signature, recovery_id) = hazmat::sign_prehashed_rfc6979::<$curve, D>(
                            key.as_nonzero_scalar(),
                            &z,
                            ad,
                        );
                        let encoded = if der {
                            signature.to_der().as_bytes().to_vec()
                        } else {
                            signature.to_bytes().to_vec()
                        };
                        Ok((encoded, recovery_id.to_byte()))
                    })),+
                }
            }
        }

        impl Public {
            pub(crate) fn curve(&self) -> Ecdsa {
                match self {
                    $(Self::$variant(_) => Ecdsa::$variant),+
                }
            }

            pub(crate) fn to_bytes(&self, compressed: bool) -> Vec<u8> {
                match self {
                    $(Self::$variant(key) => key.to_sec1_point(compressed).as_bytes().to_vec()),+
                }
            }

            fn to_der(&self, format: &str, compressed: bool) -> PyResult<Vec<u8>> {
                match self {
                    $(Self::$variant(key) => public_der(key, format, &self.to_bytes(compressed))),+
                }
            }

            pub(crate) fn verify(
                &self,
                hash: HashKind,
                signature: &[u8],
                data: &[u8],
                prehashed: bool,
                der: bool,
            ) -> PyResult<bool> {
                match self {
                    $(Self::$variant(key) => with_digest!(hash, D => {
                        let z = message_digest::<D>(data, prehashed)?;
                        let signature = if der {
                            Signature::<$curve>::from_der(signature)
                        } else {
                            Signature::<$curve>::from_slice(signature)
                        };
                        Ok(signature.is_ok_and(|signature| {
                            hazmat::verify_prehashed::<$curve>(&(*key.as_affine()).into(), &z, &signature)
                                .is_ok()
                        }))
                    })),+
                }
            }
        }

        #[pymethods]
        impl Ecdsa {
            /// Generate a private key from the operating system CSPRNG.
            pub(crate) fn generate(&self) -> EcdsaPrivateKey {
                EcdsaPrivateKey(match self {
                    $(Self::$variant => Secret::$variant(SigningKey::<$curve>::generate())),+
                })
            }

            /// Load a private key from its big-endian scalar bytes.
            #[pyo3(signature = (data, /))]
            fn load_private_bytes(&self, data: &[u8]) -> PyResult<EcdsaPrivateKey> {
                self.private_key_from_bytes(data)
            }

            pub(crate) fn private_key_from_bytes(&self, data: &[u8]) -> PyResult<EcdsaPrivateKey> {
                Ok(EcdsaPrivateKey(match self {
                    $(Self::$variant => {
                        if data.len() != FieldBytes::<$curve>::default().len() {
                            return Err(PyValueError::new_err("invalid private key length"));
                        }
                        Secret::$variant(
                            SigningKey::<$curve>::from_slice(data).map_err(invalid("invalid private key"))?,
                        )
                    }),+
                }))
            }

            /// Load a public key from a compressed or uncompressed SEC1 point.
            #[pyo3(signature = (data, /))]
            fn load_public_bytes(&self, data: &[u8]) -> PyResult<EcdsaPublicKey> {
                self.public_key_from_bytes(data)
            }

            pub(crate) fn public_key_from_bytes(&self, data: &[u8]) -> PyResult<EcdsaPublicKey> {
                Ok(EcdsaPublicKey(match self {
                    $(Self::$variant => Public::$variant(
                        VerifyingKey::<$curve>::from_sec1_bytes(data).map_err(invalid("invalid public key"))?,
                    )),+
                }))
            }

            /// Load a DER private key (`format` is `"pkcs8"` or `"sec1"`).
            #[pyo3(signature = (data, /, *, format = "pkcs8", password = None))]
            fn load_private_key_der(
                &self,
                py: Python<'_>,
                data: &[u8],
                format: &str,
                password: Option<&[u8]>,
            ) -> PyResult<EcdsaPrivateKey> {
                Ok(EcdsaPrivateKey(match self {
                    $(Self::$variant => Secret::$variant(SigningKey::from(
                        py.detach(|| private_from_der::<SecretKey<$curve>>(data, format, password))?,
                    ))),+
                }))
            }

            /// Load a PEM private key; the label selects PKCS#8, encrypted PKCS#8 or SEC1.
            #[pyo3(signature = (data, /, *, password = None))]
            fn load_private_key_pem(&self, py: Python<'_>, data: &[u8], password: Option<&[u8]>) -> PyResult<EcdsaPrivateKey> {
                Ok(EcdsaPrivateKey(match self {
                    $(Self::$variant => Secret::$variant(SigningKey::from(
                        py.detach(|| private_from_pem::<SecretKey<$curve>>(data, password))?,
                    ))),+
                }))
            }

            /// Load a DER SubjectPublicKeyInfo public key.
            #[pyo3(signature = (data, /, *, format = "spki"))]
            fn load_public_key_der(&self, data: &[u8], format: &str) -> PyResult<EcdsaPublicKey> {
                Ok(EcdsaPublicKey(match self {
                    $(Self::$variant => Public::$variant(public_from_der::<VerifyingKey<$curve>>(data, format)?)),+
                }))
            }

            /// Load a PEM SubjectPublicKeyInfo public key.
            #[pyo3(signature = (data, /))]
            fn load_public_key_pem(&self, data: &[u8]) -> PyResult<EcdsaPublicKey> {
                Ok(EcdsaPublicKey(match self {
                    $(Self::$variant => Public::$variant(public_from_pem::<VerifyingKey<$curve>>(data)?)),+
                }))
            }

            /// Return the low-S form of a signature.
            #[pyo3(signature = (signature, /, *, encoding = "der"))]
            fn normalize_s<'py>(
                &self,
                py: Python<'py>,
                signature: &[u8],
                encoding: &str,
            ) -> PyResult<Bound<'py, PyBytes>> {
                let der = der_signature(encoding)?;
                match self {
                    $(Self::$variant => {
                        let signature = if der {
                            Signature::<$curve>::from_der(signature)
                        } else {
                            Signature::<$curve>::from_slice(signature)
                        }
                        .map_err(invalid("invalid signature"))?
                        .normalize_s();
                        Ok(if der {
                            PyBytes::new(py, signature.to_der().as_bytes())
                        } else {
                            PyBytes::new(py, &signature.to_bytes())
                        })
                    }),+
                }
            }

            /// Recover the public key from a signature and its recovery ID.
            #[pyo3(signature = (signature, data, /, *, recovery_id, hash, prehashed = false, encoding = "der"))]
            fn recover_public_key(
                &self,
                signature: &[u8],
                data: &[u8],
                recovery_id: &Bound<'_, PyInt>,
                hash: &Bound<'_, PyAny>,
                prehashed: bool,
                encoding: &str,
            ) -> PyResult<EcdsaPublicKey> {
                let py = hash.py();
                let hash = HashKind::extract(hash)?;
                let der = der_signature(encoding)?;
                let recovery_id = recovery_id
                    .extract::<u8>()
                    .ok()
                    .and_then(RecoveryId::from_byte)
                    .ok_or_else(|| PyValueError::new_err("recovery_id must be 0, 1, 2 or 3"))?;
                Ok(EcdsaPublicKey(py.detach(|| -> PyResult<Public> { Ok(match self {
                    $(Self::$variant => with_digest!(hash, D => {
                        let z = message_digest::<D>(data, prehashed)?;
                        let signature = if der {
                            Signature::<$curve>::from_der(signature)
                        } else {
                            Signature::<$curve>::from_slice(signature)
                        }
                        .map_err(invalid("invalid signature"))?;
                        Public::$variant(
                            VerifyingKey::<$curve>::recover_from_prehash(&z, &signature, recovery_id)
                                .map_err(invalid("public key recovery failed"))?,
                        )
                    })),+
                }) })?))
            }
        }
    };
}

ecdsa_curves! {
    P224 => p224::NistP224,
    P256 => p256::NistP256,
    P384 => p384::NistP384,
    P521 => p521::NistP521,
    Secp256k1 => k256::Secp256k1,
    BrainpoolP256r1 => bp256::BrainpoolP256r1,
    BrainpoolP384r1 => bp384::BrainpoolP384r1,
    BrainpoolP256t1 => bp256::BrainpoolP256t1,
    BrainpoolP384t1 => bp384::BrainpoolP384t1,
}

/// An ECDSA private key. Its scalar is zeroized on drop by the `ecdsa` crate.
#[pyclass(name = "ECDSAPrivateKey", module = "oxcrypto.signature.ecdsa", frozen)]
pub(crate) struct EcdsaPrivateKey(pub(crate) Secret);

impl EcdsaPrivateKey {
    pub(crate) fn secp256k1(key: SigningKey<k256::Secp256k1>) -> Self {
        Self(Secret::Secp256k1(key))
    }
}

#[pymethods]
impl EcdsaPrivateKey {
    #[getter]
    fn curve(&self) -> Ecdsa {
        self.0.curve()
    }

    fn public_key(&self) -> EcdsaPublicKey {
        EcdsaPublicKey(self.0.public())
    }

    /// Sign data, hashing it with `hash` unless `prehashed` is set.
    #[pyo3(signature = (data, /, *, hash, prehashed = false, encoding = "der", deterministic = true))]
    fn sign<'py>(
        &self,
        py: Python<'py>,
        data: &[u8],
        hash: &Bound<'py, PyAny>,
        prehashed: bool,
        encoding: &str,
        deterministic: bool,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let (signature, _) =
            self.sign_recoverable(py, data, hash, prehashed, encoding, deterministic)?;
        Ok(PyBytes::new(py, &signature))
    }

    /// Sign data and also return the public key recovery ID.
    #[pyo3(signature = (data, /, *, hash, prehashed = false, encoding = "der", deterministic = true))]
    fn sign_recoverable(
        &self,
        py: Python<'_>,
        data: &[u8],
        hash: &Bound<'_, PyAny>,
        prehashed: bool,
        encoding: &str,
        deterministic: bool,
    ) -> PyResult<(Vec<u8>, u8)> {
        let hash = HashKind::extract(hash)?;
        let der = der_signature(encoding)?;
        py.detach(|| self.0.sign(hash, data, prehashed, deterministic, der))
    }

    /// Return the big-endian private scalar.
    fn to_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        self.0.to_bytes(py)
    }

    #[pyo3(signature = (*, format = "pkcs8", password = None))]
    fn to_der<'py>(
        &self,
        py: Python<'py>,
        format: &str,
        password: Option<&[u8]>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let (_, der) = py.detach(|| self.0.to_der(format, password))?;
        Ok(PyBytes::new(py, &der))
    }

    #[pyo3(signature = (*, format = "pkcs8", password = None))]
    fn to_pem<'py>(
        &self,
        py: Python<'py>,
        format: &str,
        password: Option<&[u8]>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let (label, der) = py.detach(|| self.0.to_der(format, password))?;
        pem(py, label, &der)
    }

    fn __eq__(&self, other: &Bound<'_, PyAny>) -> bool {
        other
            .cast::<Self>()
            .is_ok_and(|other| self.0.ct_eq(&other.get().0))
    }

    fn __repr__(&self) -> String {
        format!("ECDSAPrivateKey(curve={})", curve_name(self.0.curve()))
    }
}

/// An ECDSA public key.
#[pyclass(
    name = "ECDSAPublicKey",
    module = "oxcrypto.signature.ecdsa",
    frozen,
    eq
)]
#[derive(PartialEq)]
pub(crate) struct EcdsaPublicKey(pub(crate) Public);

impl EcdsaPublicKey {
    pub(crate) fn secp256k1(key: VerifyingKey<k256::Secp256k1>) -> Self {
        Self(Public::Secp256k1(key))
    }
}

#[pymethods]
impl EcdsaPublicKey {
    #[getter]
    fn curve(&self) -> Ecdsa {
        self.0.curve()
    }

    /// Verify a signature over data, hashing it with `hash` unless `prehashed` is set.
    #[pyo3(signature = (signature, data, /, *, hash, prehashed = false, encoding = "der"))]
    fn verify(
        &self,
        py: Python<'_>,
        signature: &[u8],
        data: &[u8],
        hash: &Bound<'_, PyAny>,
        prehashed: bool,
        encoding: &str,
    ) -> PyResult<bool> {
        let hash = HashKind::extract(hash)?;
        let der = der_signature(encoding)?;
        py.detach(|| self.0.verify(hash, signature, data, prehashed, der))
    }

    /// Return the SEC1 point encoding.
    #[pyo3(signature = (*, compressed = false))]
    fn to_bytes(&self, compressed: bool) -> Vec<u8> {
        self.0.to_bytes(compressed)
    }

    #[pyo3(signature = (*, format = "spki", compressed = false))]
    fn to_der(&self, format: &str, compressed: bool) -> PyResult<Vec<u8>> {
        self.0.to_der(format, compressed)
    }

    #[pyo3(signature = (*, format = "spki", compressed = false))]
    fn to_pem<'py>(
        &self,
        py: Python<'py>,
        format: &str,
        compressed: bool,
    ) -> PyResult<Bound<'py, PyBytes>> {
        pem(py, "PUBLIC KEY", &self.0.to_der(format, compressed)?)
    }

    fn __repr__(&self) -> String {
        format!("ECDSAPublicKey(curve={})", curve_name(self.0.curve()))
    }
}

fn curve_name(curve: Ecdsa) -> &'static str {
    match curve {
        Ecdsa::P224 => "ECDSA.P224",
        Ecdsa::P256 => "ECDSA.P256",
        Ecdsa::P384 => "ECDSA.P384",
        Ecdsa::P521 => "ECDSA.P521",
        Ecdsa::Secp256k1 => "ECDSA.SECP256K1",
        Ecdsa::BrainpoolP256r1 => "ECDSA.BRAINPOOL_P256R1",
        Ecdsa::BrainpoolP384r1 => "ECDSA.BRAINPOOL_P384R1",
        Ecdsa::BrainpoolP256t1 => "ECDSA.BRAINPOOL_P256T1",
        Ecdsa::BrainpoolP384t1 => "ECDSA.BRAINPOOL_P384T1",
    }
}
