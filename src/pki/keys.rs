//! Signing and verification through the existing `oxcrypto.signature` key classes.

use const_oid::ObjectIdentifier;
use const_oid::db::{fips204, rfc5912, rfc8410};
use pkcs1::{RsaPssParams, RsaPssParamsRef};
use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{IntoPyDict, PyBytes};
use x509_cert::der::{Any, Decode, Encode};
use x509_cert::spki::{
    self, AlgorithmIdentifierOwned, DynSignatureAlgorithmIdentifier, EncodePublicKey,
    SubjectPublicKeyInfoRef,
};

const PRIVATE_KEYS: &str =
    "private_key must be an RSA, ECDSA, Ed25519, Ed448 or ML-DSA private key";
const PUBLIC_KEYS: &str = "public_key must be an RSA, ECDSA, Ed25519, Ed448 or ML-DSA public key";

pub(super) fn value_error(error: impl ToString) -> PyErr {
    PyValueError::new_err(error.to_string())
}

#[derive(Clone, Copy, PartialEq)]
enum Hash {
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    const ALL: [Self; 3] = [Self::Sha256, Self::Sha384, Self::Sha512];

    fn name(self) -> &'static str {
        match self {
            Self::Sha256 => "SHA256",
            Self::Sha384 => "SHA384",
            Self::Sha512 => "SHA512",
        }
    }

    fn len(self) -> u8 {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    fn oid(self) -> ObjectIdentifier {
        match self {
            Self::Sha256 => rfc5912::ID_SHA_256,
            Self::Sha384 => rfc5912::ID_SHA_384,
            Self::Sha512 => rfc5912::ID_SHA_512,
        }
    }

    fn rsa_oid(self) -> ObjectIdentifier {
        match self {
            Self::Sha256 => rfc5912::SHA_256_WITH_RSA_ENCRYPTION,
            Self::Sha384 => rfc5912::SHA_384_WITH_RSA_ENCRYPTION,
            Self::Sha512 => rfc5912::SHA_512_WITH_RSA_ENCRYPTION,
        }
    }

    fn ecdsa_oid(self) -> ObjectIdentifier {
        match self {
            Self::Sha256 => rfc5912::ECDSA_WITH_SHA_256,
            Self::Sha384 => rfc5912::ECDSA_WITH_SHA_384,
            Self::Sha512 => rfc5912::ECDSA_WITH_SHA_512,
        }
    }

    fn from_oid(oid: ObjectIdentifier) -> Option<Self> {
        Self::ALL.into_iter().find(|hash| hash.oid() == oid)
    }

    fn selector<'py>(self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        class(py, "oxcrypto.hash.sha2", "SHA2")?.getattr(self.name())
    }
}

/// A supported X.509 signature algorithm.
#[derive(Clone, Copy, PartialEq)]
enum Scheme {
    RsaPkcs1(Hash),
    RsaPss(Hash, u8),
    Ecdsa(Hash),
    Ed25519,
    Ed448,
    MlDsa(ObjectIdentifier),
}

impl Scheme {
    fn from_algorithm(algorithm: &AlgorithmIdentifierOwned) -> Option<Self> {
        let oid = algorithm.oid;
        let params = algorithm.parameters.as_ref();
        let absent = params.is_none();
        let null_or_absent = params.is_none_or(|params| params.is_null());
        if oid == rfc5912::ID_RSASSA_PSS {
            let der = params?.to_der().ok()?;
            let params = RsaPssParams::<Any>::from_der(&der).ok()?;
            let hash = Hash::ALL
                .into_iter()
                .find(|hash| hash.oid() == params.hash.oid)?;
            let mgf_hash = params.mask_gen.parameters.as_ref()?;
            let matching = params.mask_gen.oid == rfc5912::ID_MGF_1
                && mgf_hash.oid == hash.oid()
                && params.hash.parameters.as_ref().is_none_or(|p| p.is_null())
                && mgf_hash.parameters.as_ref().is_none_or(|p| p.is_null())
                && params.trailer_field == Default::default();
            return matching.then_some(Self::RsaPss(hash, params.salt_len));
        }
        if let Some(hash) = Hash::ALL.into_iter().find(|hash| hash.rsa_oid() == oid) {
            return null_or_absent.then_some(Self::RsaPkcs1(hash));
        }
        if let Some(hash) = Hash::ALL.into_iter().find(|hash| hash.ecdsa_oid() == oid) {
            return absent.then_some(Self::Ecdsa(hash));
        }
        let scheme = match oid {
            rfc8410::ID_ED_25519 => Self::Ed25519,
            rfc8410::ID_ED_448 => Self::Ed448,
            fips204::ID_ML_DSA_44 | fips204::ID_ML_DSA_65 | fips204::ID_ML_DSA_87 => {
                Self::MlDsa(oid)
            }
            _ => return None,
        };
        absent.then_some(scheme)
    }

    fn algorithm(self) -> PyResult<AlgorithmIdentifierOwned> {
        let (oid, parameters) = match self {
            Self::RsaPkcs1(hash) => (hash.rsa_oid(), Some(Any::null())),
            Self::RsaPss(hash, salt) => {
                let params = match hash {
                    Hash::Sha256 => RsaPssParamsRef::new::<sha2::Sha256>(salt),
                    Hash::Sha384 => RsaPssParamsRef::new::<sha2::Sha384>(salt),
                    Hash::Sha512 => RsaPssParamsRef::new::<sha2::Sha512>(salt),
                };
                let der = params.to_der().map_err(value_error)?;
                (
                    rfc5912::ID_RSASSA_PSS,
                    Some(Any::from_der(&der).map_err(value_error)?),
                )
            }
            Self::Ecdsa(hash) => (hash.ecdsa_oid(), None),
            Self::Ed25519 => (rfc8410::ID_ED_25519, None),
            Self::Ed448 => (rfc8410::ID_ED_448, None),
            Self::MlDsa(oid) => (oid, None),
        };
        Ok(AlgorithmIdentifierOwned { oid, parameters })
    }

    /// Whether this signature algorithm can be produced by a key of the `spki` algorithm.
    fn matches_key(self, spki: &SubjectPublicKeyInfoRef<'_>) -> bool {
        match self {
            Self::RsaPkcs1(_) | Self::RsaPss(..) => spki.algorithm.oid == rfc5912::RSA_ENCRYPTION,
            Self::Ecdsa(_) => spki.algorithm.oid == rfc5912::ID_EC_PUBLIC_KEY,
            Self::Ed25519 => spki.algorithm.oid == rfc8410::ID_ED_25519,
            Self::Ed448 => spki.algorithm.oid == rfc8410::ID_ED_448,
            Self::MlDsa(oid) => spki.algorithm.oid == oid,
        }
    }
}

fn class<'py>(py: Python<'py>, module: &str, name: &str) -> PyResult<Bound<'py, PyAny>> {
    py.import(module)?.getattr(name)
}

fn rsa<'py>(py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
    class(py, "oxcrypto.signature.rsa", "RSA")
}

const ECDSA_CURVES: [(ObjectIdentifier, &str, Hash); 4] = [
    (rfc5912::SECP_224_R_1, "P224", Hash::Sha256),
    (rfc5912::SECP_256_R_1, "P256", Hash::Sha256),
    (rfc5912::SECP_384_R_1, "P384", Hash::Sha384),
    (rfc5912::SECP_521_R_1, "P521", Hash::Sha512),
];

const ML_DSA: [(ObjectIdentifier, &str); 3] = [
    (fips204::ID_ML_DSA_44, "ML_DSA_44"),
    (fips204::ID_ML_DSA_65, "ML_DSA_65"),
    (fips204::ID_ML_DSA_87, "ML_DSA_87"),
];

/// Load a DER SubjectPublicKeyInfo into the matching `oxcrypto.signature` public key class.
pub(super) fn load_public<'py>(py: Python<'py>, spki_der: &[u8]) -> PyResult<Bound<'py, PyAny>> {
    let spki = SubjectPublicKeyInfoRef::from_der(spki_der).map_err(value_error)?;
    let oid = spki.algorithm.oid;
    let data = PyBytes::new(py, spki_der);
    let unsupported = || PyValueError::new_err(format!("unsupported public key algorithm {oid}"));
    match oid {
        rfc5912::RSA_ENCRYPTION => rsa(py)?.call_method1("load_public_der", (data,)),
        rfc5912::ID_EC_PUBLIC_KEY => {
            let curve = spki
                .algorithm
                .parameters
                .and_then(|params| params.decode_as::<ObjectIdentifier>().ok())
                .and_then(|curve| ECDSA_CURVES.iter().find(|(oid, ..)| *oid == curve))
                .ok_or_else(unsupported)?;
            class(py, "oxcrypto.signature.ecdsa", "ECDSA")?
                .getattr(curve.1)?
                .call_method1("load_public_der", (data,))
        }
        rfc8410::ID_ED_25519 => class(py, "oxcrypto.signature.ed25519", "ED25519")?
            .getattr("ED25519")?
            .call_method1("load_public_der", (data,)),
        rfc8410::ID_ED_448 => class(py, "oxcrypto.signature.ed448", "ED448")?
            .getattr("ED448")?
            .call_method1("load_public_der", (data,)),
        _ => {
            let name = ML_DSA
                .iter()
                .find(|(id, _)| *id == oid)
                .ok_or_else(unsupported)?
                .1;
            class(py, "oxcrypto.signature.ml_dsa", "ML_DSA")?
                .getattr(name)?
                .call_method1("load_public_der", (data,))
        }
    }
}

fn is_instance(key: &Bound<'_, PyAny>, names: [(&str, &str); 5]) -> PyResult<bool> {
    for (module, name) in names {
        if key.is_instance(&class(key.py(), module, name)?)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Return the DER SubjectPublicKeyInfo of an `oxcrypto.signature` public key.
pub(super) fn public_spki(key: &Bound<'_, PyAny>) -> PyResult<Vec<u8>> {
    let names = [
        ("oxcrypto.signature.rsa", "RSAPublicKey"),
        ("oxcrypto.signature.ecdsa", "ECDSAPublicKey"),
        ("oxcrypto.signature.ed25519", "Ed25519PublicKey"),
        ("oxcrypto.signature.ed448", "Ed448PublicKey"),
        ("oxcrypto.signature.ml_dsa", "MLDSAPublicKey"),
    ];
    if !is_instance(key, names)? {
        return Err(PyTypeError::new_err(PUBLIC_KEYS));
    }
    key.call_method0("to_der")?.extract()
}

/// Return whether `signature` over `message` verifies under `algorithm` and the DER `spki`.
pub(super) fn verify(
    py: Python<'_>,
    algorithm: &AlgorithmIdentifierOwned,
    spki_der: &[u8],
    message: &[u8],
    signature: &[u8],
) -> PyResult<bool> {
    let Some(scheme) = Scheme::from_algorithm(algorithm) else {
        return Ok(false);
    };
    let Ok(spki) = SubjectPublicKeyInfoRef::from_der(spki_der) else {
        return Ok(false);
    };
    if !scheme.matches_key(&spki) {
        return Ok(false);
    }
    let Ok(key) = load_public(py, spki_der) else {
        return Ok(false);
    };
    let message = PyBytes::new(py, message);
    let signature = PyBytes::new(py, signature);
    let result = match scheme {
        Scheme::RsaPkcs1(hash) => {
            let selector = rsa(py)?.getattr(format!("PKCS1V15_{}", hash.name()))?;
            let kwargs = [("scheme", selector)].into_py_dict(py)?;
            key.call_method("verify", (signature, message), Some(&kwargs))?
        }
        Scheme::RsaPss(hash, salt) => {
            let selector = rsa(py)?.getattr(format!("PSS_{}", hash.name()))?;
            let kwargs = [("scheme", selector)].into_py_dict(py)?;
            kwargs.set_item("salt_length", salt)?;
            key.call_method("verify", (signature, message), Some(&kwargs))?
        }
        Scheme::Ecdsa(hash) => {
            let kwargs = [("hash", hash.selector(py)?)].into_py_dict(py)?;
            key.call_method("verify", (signature, message), Some(&kwargs))?
        }
        Scheme::Ed25519 | Scheme::Ed448 | Scheme::MlDsa(_) => {
            key.call_method1("verify", (signature, message))?
        }
    };
    result.extract()
}

/// Hashes `data` with the SHA-2 digest algorithm `oid`.
pub(super) fn digest(oid: ObjectIdentifier, data: &[u8]) -> Option<Vec<u8>> {
    use sha2::Digest;
    Some(match Hash::from_oid(oid)? {
        Hash::Sha256 => sha2::Sha256::digest(data).to_vec(),
        Hash::Sha384 => sha2::Sha384::digest(data).to_vec(),
        Hash::Sha512 => sha2::Sha512::digest(data).to_vec(),
    })
}

/// Resolves a CMS `rsaEncryption` signature algorithm (RFC 3370) to the PKCS #1 v1.5 algorithm of
/// the SignerInfo digest algorithm.
pub(super) fn cms_signature_algorithm(
    signature: &AlgorithmIdentifierOwned,
    digest: ObjectIdentifier,
) -> AlgorithmIdentifierOwned {
    match Hash::from_oid(digest) {
        Some(hash) if signature.oid == rfc5912::RSA_ENCRYPTION => AlgorithmIdentifierOwned {
            oid: hash.rsa_oid(),
            parameters: Some(Any::null()),
        },
        _ => signature.clone(),
    }
}

/// Wraps an `oxcrypto.signature` private key as an X.509 and CMS signer.
pub(super) struct Signer<'py> {
    key: Bound<'py, PyAny>,
    scheme: Scheme,
    spki: spki::Document,
}

/// The signer's DER SubjectPublicKeyInfo.
#[derive(Clone)]
pub(super) struct PublicKeyDer(spki::Document);

impl EncodePublicKey for PublicKeyDer {
    fn to_public_key_der(&self) -> spki::Result<spki::Document> {
        Ok(self.0.clone())
    }
}

impl signature::Keypair for Signer<'_> {
    type VerifyingKey = PublicKeyDer;

    fn verifying_key(&self) -> PublicKeyDer {
        PublicKeyDer(self.spki.clone())
    }
}

impl DynSignatureAlgorithmIdentifier for Signer<'_> {
    fn signature_algorithm_identifier(&self) -> spki::Result<AlgorithmIdentifierOwned> {
        self.scheme
            .algorithm()
            .map_err(|_| spki::Error::AlgorithmParametersMissing)
    }
}

impl<'py> Signer<'py> {
    /// Accepts `algorithm` as an `RSA` selector for RSA keys, a `SHA2` selector for ECDSA keys,
    /// and `None` otherwise.
    pub(super) fn new(
        key: &Bound<'py, PyAny>,
        algorithm: Option<&Bound<'py, PyAny>>,
    ) -> PyResult<Self> {
        let py = key.py();
        let names = [
            ("oxcrypto.signature.rsa", "RSAPrivateKey"),
            ("oxcrypto.signature.ecdsa", "ECDSAPrivateKey"),
            ("oxcrypto.signature.ed25519", "Ed25519PrivateKey"),
            ("oxcrypto.signature.ed448", "Ed448PrivateKey"),
            ("oxcrypto.signature.ml_dsa", "MLDSAPrivateKey"),
        ];
        if !is_instance(key, names)? {
            return Err(PyTypeError::new_err(PRIVATE_KEYS));
        }
        let der: Vec<u8> = key
            .call_method0("public_key")?
            .call_method0("to_der")?
            .extract()?;
        let spki_ref = SubjectPublicKeyInfoRef::from_der(&der).map_err(value_error)?;
        let oid = spki_ref.algorithm.oid;
        let scheme = match oid {
            rfc5912::RSA_ENCRYPTION => {
                let rsa = rsa(py)?;
                let selector = match algorithm {
                    None => rsa.getattr("PKCS1V15_SHA256")?,
                    Some(selector) if selector.is_instance(&rsa)? => selector.clone(),
                    Some(_) => {
                        return Err(PyTypeError::new_err("algorithm must be an RSA selector"));
                    }
                };
                let mut found = None;
                for hash in Hash::ALL {
                    if selector.eq(rsa.getattr(format!("PKCS1V15_{}", hash.name()))?)? {
                        found = Some(Scheme::RsaPkcs1(hash));
                    } else if selector.eq(rsa.getattr(format!("PSS_{}", hash.name()))?)? {
                        found = Some(Scheme::RsaPss(hash, hash.len()));
                    }
                }
                found.ok_or_else(|| {
                    PyValueError::new_err(
                        "algorithm must be RSA PKCS1V15 or PSS with SHA-256, SHA-384 or SHA-512",
                    )
                })?
            }
            rfc5912::ID_EC_PUBLIC_KEY => {
                let curve = spki_ref
                    .algorithm
                    .parameters
                    .and_then(|params| params.decode_as::<ObjectIdentifier>().ok())
                    .and_then(|curve| ECDSA_CURVES.iter().find(|(oid, ..)| *oid == curve))
                    .ok_or_else(|| PyValueError::new_err("unsupported ECDSA curve"))?;
                let Some(selector) = algorithm else {
                    return Ok(Self::with(key, Scheme::Ecdsa(curve.2), der));
                };
                if !selector.is_instance(&class(py, "oxcrypto.hash.sha2", "SHA2")?)? {
                    return Err(PyTypeError::new_err("algorithm must be a SHA2 selector"));
                }
                let mut found = None;
                for hash in Hash::ALL {
                    if selector.eq(hash.selector(py)?)? {
                        found = Some(Scheme::Ecdsa(hash));
                    }
                }
                found.ok_or_else(|| {
                    PyValueError::new_err(
                        "algorithm must be SHA2.SHA256, SHA2.SHA384 or SHA2.SHA512",
                    )
                })?
            }
            _ => {
                if algorithm.is_some() {
                    return Err(PyValueError::new_err(
                        "algorithm is only accepted for RSA and ECDSA keys",
                    ));
                }
                let (selector, pure) = match oid {
                    rfc8410::ID_ED_25519 => (Scheme::Ed25519, "ED25519"),
                    rfc8410::ID_ED_448 => (Scheme::Ed448, "ED448"),
                    _ => (Scheme::MlDsa(oid), ""),
                };
                if !pure.is_empty()
                    && !key
                        .getattr("algorithm")?
                        .eq(key.getattr("algorithm")?.get_type().getattr(pure)?)?
                {
                    return Err(PyValueError::new_err(format!(
                        "X.509 uses pure {pure}; prehash keys are not accepted"
                    )));
                }
                selector
            }
        };
        Ok(Self::with(key, scheme, der))
    }

    fn with(key: &Bound<'py, PyAny>, scheme: Scheme, der: Vec<u8>) -> Self {
        Self {
            key: key.clone(),
            scheme,
            spki: spki::Document::try_from(der).expect("SubjectPublicKeyInfo was decoded above"),
        }
    }

    /// The CMS digest algorithm for this signer: the signature hash, SHA-512 for Ed25519
    /// (RFC 8419) and ML-DSA (RFC 9882).
    pub(super) fn digest_algorithm(&self) -> PyResult<ObjectIdentifier> {
        match self.scheme {
            Scheme::RsaPkcs1(hash) | Scheme::RsaPss(hash, _) | Scheme::Ecdsa(hash) => {
                Ok(hash.oid())
            }
            Scheme::Ed25519 | Scheme::MlDsa(_) => Ok(rfc5912::ID_SHA_512),
            Scheme::Ed448 => Err(PyValueError::new_err(
                "CMS Ed448 requires the id-shake256-len digest (RFC 8419), which is not supported",
            )),
        }
    }

    pub(super) fn sign(&self, message: &[u8]) -> PyResult<Vec<u8>> {
        let py = self.key.py();
        let message = PyBytes::new(py, message);
        let signature = match self.scheme {
            Scheme::RsaPkcs1(hash) => {
                let selector = rsa(py)?.getattr(format!("PKCS1V15_{}", hash.name()))?;
                let kwargs = [("scheme", selector)].into_py_dict(py)?;
                self.key.call_method("sign", (message,), Some(&kwargs))?
            }
            Scheme::RsaPss(hash, salt) => {
                let selector = rsa(py)?.getattr(format!("PSS_{}", hash.name()))?;
                let kwargs = [("scheme", selector)].into_py_dict(py)?;
                kwargs.set_item("salt_length", salt)?;
                self.key.call_method("sign", (message,), Some(&kwargs))?
            }
            Scheme::Ecdsa(hash) => {
                let kwargs = [("hash", hash.selector(py)?)].into_py_dict(py)?;
                self.key.call_method("sign", (message,), Some(&kwargs))?
            }
            Scheme::Ed25519 | Scheme::Ed448 | Scheme::MlDsa(_) => {
                self.key.call_method1("sign", (message,))?
            }
        };
        signature.extract()
    }
}

pub(super) fn pss_identifiers() -> Vec<Vec<u8>> {
    Hash::ALL
        .into_iter()
        .flat_map(|hash| {
            (u8::MIN..=u8::MAX).map(move |salt| {
                let der = Scheme::RsaPss(hash, salt)
                    .algorithm()
                    .expect("fixed PSS parameters")
                    .to_der()
                    .expect("PSS algorithm DER");
                x509_cert::der::asn1::AnyRef::from_der(&der)
                    .expect("PSS algorithm sequence")
                    .value()
                    .to_vec()
            })
        })
        .collect()
}
