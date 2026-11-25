use elliptic_curve::sec1::ToSec1Point;
use elliptic_curve::{FieldBytes, Generate, PublicKey, SecretKey};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::signature::template::{
    invalid, pem, private_der, private_from_der, private_from_pem, public_der, public_from_der,
    public_from_pem,
};

macro_rules! ecdh_curves {
    ($($variant:ident => $curve:ty),+ $(,)?) => {
        /// Elliptic-curve Diffie-Hellman (SEC 1, NIST SP 800-56A) over RustCrypto curves.
        #[pyclass(
            name = "ECDH",
            module = "oxcrypto.exchange.ecdh",
            frozen,
            eq,
            rename_all = "SCREAMING_SNAKE_CASE"
        )]
        #[derive(Clone, Copy, PartialEq)]
        pub(crate) enum Ecdh {
            $($variant),+
        }

        pub(crate) enum Secret {
            $($variant(SecretKey<$curve>)),+
        }

        #[derive(PartialEq)]
        pub(crate) enum Public {
            $($variant(PublicKey<$curve>)),+
        }

        impl Secret {
            pub(crate) fn curve(&self) -> Ecdh {
                match self {
                    $(Self::$variant(_) => Ecdh::$variant),+
                }
            }

            pub(crate) fn secret_bytes(&self) -> Zeroizing<Vec<u8>> {
                match self {
                    $(Self::$variant(key) => Zeroizing::new(Zeroizing::new(key.to_bytes()).to_vec())),+
                }
            }

            pub(crate) fn public(&self) -> Public {
                match self {
                    $(Self::$variant(key) => Public::$variant(key.public_key())),+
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
                    $(Self::$variant(key) => private_der(key, format, password)),+
                }
            }

            fn ct_eq(&self, other: &Self) -> bool {
                match (self, other) {
                    $((Self::$variant(a), Self::$variant(b)) => a.ct_eq(b).into(),)+
                    #[allow(unreachable_patterns)]
                    _ => false,
                }
            }

            pub(crate) fn exchange(&self, peer: &Public) -> PyResult<Zeroizing<Vec<u8>>> {
                match (self, peer) {
                    $((Self::$variant(key), Public::$variant(peer)) => {
                        let scalar = Zeroizing::new(key.to_nonzero_scalar());
                        let shared = elliptic_curve::ecdh::diffie_hellman(&*scalar, peer.as_affine());
                        Ok(Zeroizing::new(shared.raw_secret_bytes().to_vec()))
                    })+
                    #[allow(unreachable_patterns)]
                    _ => Err(PyValueError::new_err("peer public key is on a different curve")),
                }
            }
        }

        impl Public {
            pub(crate) fn curve(&self) -> Ecdh {
                match self {
                    $(Self::$variant(_) => Ecdh::$variant),+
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
        }

        #[pymethods]
        impl Ecdh {
            /// Generate a private key from the operating system CSPRNG.
            pub(crate) fn generate(&self) -> EcdhPrivateKey {
                EcdhPrivateKey(match self {
                    $(Self::$variant => Secret::$variant(SecretKey::<$curve>::generate())),+
                })
            }

            /// Load a private key from its big-endian scalar bytes.
            #[pyo3(signature = (data, /))]
            fn load_private_bytes(&self, data: &[u8]) -> PyResult<EcdhPrivateKey> {
                self.private_key_from_bytes(data)
            }

            pub(crate) fn private_key_from_bytes(&self, data: &[u8]) -> PyResult<EcdhPrivateKey> {
                Ok(EcdhPrivateKey(match self {
                    $(Self::$variant => {
                        if data.len() != FieldBytes::<$curve>::default().len() {
                            return Err(PyValueError::new_err("invalid private key length"));
                        }
                        Secret::$variant(
                            SecretKey::<$curve>::from_slice(data).map_err(invalid("invalid private key"))?,
                        )
                    }),+
                }))
            }

            /// Load a public key from a compressed or uncompressed SEC1 point.
            #[pyo3(signature = (data, /))]
            fn load_public_bytes(&self, data: &[u8]) -> PyResult<EcdhPublicKey> {
                self.public_key_from_bytes(data)
            }

            pub(crate) fn public_key_from_bytes(&self, data: &[u8]) -> PyResult<EcdhPublicKey> {
                Ok(EcdhPublicKey(match self {
                    $(Self::$variant => Public::$variant(
                        PublicKey::<$curve>::from_sec1_bytes(data).map_err(invalid("invalid public key"))?,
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
            ) -> PyResult<EcdhPrivateKey> {
                Ok(EcdhPrivateKey(match self {
                    $(Self::$variant => Secret::$variant(py.detach(|| private_from_der(data, format, password))?)),+
                }))
            }

            /// Load a PEM private key; the label selects PKCS#8, encrypted PKCS#8 or SEC1.
            #[pyo3(signature = (data, /, *, password = None))]
            fn load_private_key_pem(&self, py: Python<'_>, data: &[u8], password: Option<&[u8]>) -> PyResult<EcdhPrivateKey> {
                Ok(EcdhPrivateKey(match self {
                    $(Self::$variant => Secret::$variant(py.detach(|| private_from_pem(data, password))?)),+
                }))
            }

            /// Load a DER SubjectPublicKeyInfo public key.
            #[pyo3(signature = (data, /, *, format = "spki"))]
            fn load_public_key_der(&self, data: &[u8], format: &str) -> PyResult<EcdhPublicKey> {
                Ok(EcdhPublicKey(match self {
                    $(Self::$variant => Public::$variant(public_from_der(data, format)?)),+
                }))
            }

            /// Load a PEM SubjectPublicKeyInfo public key.
            #[pyo3(signature = (data, /))]
            fn load_public_key_pem(&self, data: &[u8]) -> PyResult<EcdhPublicKey> {
                Ok(EcdhPublicKey(match self {
                    $(Self::$variant => Public::$variant(public_from_pem(data)?)),+
                }))
            }
        }
    };
}

ecdh_curves! {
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

/// An ECDH private key. Its scalar is zeroized on drop by the `elliptic-curve` crate.
#[pyclass(name = "ECDHPrivateKey", module = "oxcrypto.exchange.ecdh", frozen)]
pub(crate) struct EcdhPrivateKey(pub(crate) Secret);

#[pymethods]
impl EcdhPrivateKey {
    #[getter]
    fn curve(&self) -> Ecdh {
        self.0.curve()
    }

    fn public_key(&self) -> EcdhPublicKey {
        EcdhPublicKey(self.0.public())
    }

    /// Return the shared secret: the x-coordinate of the shared point (SEC 1 section 3.3.1).
    #[pyo3(signature = (peer, /))]
    fn exchange<'py>(
        &self,
        py: Python<'py>,
        peer: &Bound<'py, EcdhPublicKey>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        Ok(PyBytes::new(py, &self.exchange_secret(py, peer)?.0))
    }

    /// Compute the shared secret into a Rust-owned buffer.
    #[pyo3(signature = (peer, /))]
    fn exchange_secret(
        &self,
        py: Python<'_>,
        peer: &Bound<'_, EcdhPublicKey>,
    ) -> PyResult<crate::secret::SecretBytes> {
        let peer = &peer.get().0;
        py.detach(|| self.0.exchange(peer))
            .map(crate::secret::SecretBytes)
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
        format!("ECDHPrivateKey(curve={})", curve_name(self.0.curve()))
    }
}

/// An ECDH public key.
#[pyclass(name = "ECDHPublicKey", module = "oxcrypto.exchange.ecdh", frozen, eq)]
#[derive(PartialEq)]
pub(crate) struct EcdhPublicKey(pub(crate) Public);

#[pymethods]
impl EcdhPublicKey {
    #[getter]
    fn curve(&self) -> Ecdh {
        self.0.curve()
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
        format!("ECDHPublicKey(curve={})", curve_name(self.0.curve()))
    }
}

fn curve_name(curve: Ecdh) -> &'static str {
    match curve {
        Ecdh::P224 => "ECDH.P224",
        Ecdh::P256 => "ECDH.P256",
        Ecdh::P384 => "ECDH.P384",
        Ecdh::P521 => "ECDH.P521",
        Ecdh::Secp256k1 => "ECDH.SECP256K1",
        Ecdh::BrainpoolP256r1 => "ECDH.BRAINPOOL_P256R1",
        Ecdh::BrainpoolP384r1 => "ECDH.BRAINPOOL_P384R1",
        Ecdh::BrainpoolP256t1 => "ECDH.BRAINPOOL_P256T1",
        Ecdh::BrainpoolP384t1 => "ECDH.BRAINPOOL_P384T1",
    }
}
