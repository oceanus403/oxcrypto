use digest::Digest;
use dsa::signature::SignatureEncoding;
use dsa::signature::hazmat::PrehashVerifier;
use dsa::{BoxedUint, Components, KeySize, Signature, SigningKey, VerifyingKey};
use getrandom::SysRng;
use pkcs8::der::asn1::UintRef;
use pkcs8::der::{Decode, Document};
use pkcs8::spki::SubjectPublicKeyInfoRef;
use pkcs8::{EncodePublicKey, LineEnding};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyInt};

use super::support::{self, Hash, value_error, with_digest};

const PKCS8: &str = r#""pkcs8""#;
const SPKI: &str = r#""spki""#;

/// A DSA private key. The private component `x` is zeroized when it is freed.
#[pyclass(name = "DSAPrivateKey", module = "oxcrypto.signature.dsa", frozen)]
pub(crate) struct DsaPrivateKey(pub(crate) SigningKey);

/// A DSA public key with its domain parameters.
#[pyclass(name = "DSAPublicKey", module = "oxcrypto.signature.dsa", frozen, eq)]
#[derive(PartialEq)]
pub(crate) struct DsaPublicKey(pub(crate) VerifyingKey);

fn check_format(format: &str, expected: &str) -> PyResult<()> {
    if format == expected.trim_matches('"') {
        Ok(())
    } else {
        Err(support::unsupported_format(format, expected))
    }
}

#[pymethods]
impl DsaPrivateKey {
    /// The matching public key.
    fn public_key(&self) -> DsaPublicKey {
        DsaPublicKey(self.0.verifying_key().clone())
    }

    /// Encode as DER PKCS#8, optionally encrypted with PBES2.
    #[pyo3(signature = (*, format = "pkcs8", password = None))]
    fn to_der<'py>(
        &self,
        py: Python<'py>,
        format: &str,
        password: Option<&[u8]>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        check_format(format, PKCS8)?;
        support::pkcs8_der(py, &self.0, password)
    }

    /// Encode as PEM PKCS#8, optionally encrypted with PBES2.
    #[pyo3(signature = (*, format = "pkcs8", password = None))]
    fn to_pem<'py>(
        &self,
        py: Python<'py>,
        format: &str,
        password: Option<&[u8]>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        check_format(format, PKCS8)?;
        support::pkcs8_pem(py, &self.0, password)
    }

    fn __eq__(&self, other: &Self) -> bool {
        support::private_eq(&self.0, &other.0)
    }
}

#[pymethods]
impl DsaPublicKey {
    /// Encode as DER SubjectPublicKeyInfo.
    #[pyo3(signature = (*, format = "spki"))]
    fn to_der<'py>(&self, py: Python<'py>, format: &str) -> PyResult<Bound<'py, PyBytes>> {
        check_format(format, SPKI)?;
        let document = self.0.to_public_key_der().map_err(value_error)?;
        Ok(PyBytes::new(py, document.as_bytes()))
    }

    /// Encode as PEM SubjectPublicKeyInfo.
    #[pyo3(signature = (*, format = "spki"))]
    fn to_pem<'py>(&self, py: Python<'py>, format: &str) -> PyResult<Bound<'py, PyBytes>> {
        check_format(format, SPKI)?;
        let document = self
            .0
            .to_public_key_pem(LineEnding::LF)
            .map_err(value_error)?;
        Ok(PyBytes::new(py, document.as_bytes()))
    }
}

/// DSA (FIPS 186-4) with deterministic RFC 6979 signing. Legacy: FIPS 186-5 allows
/// DSA only to verify existing signatures.
#[pyclass(
    name = "DSA",
    module = "oxcrypto.signature.dsa",
    frozen,
    eq,
    rename_all = "SCREAMING_SNAKE_CASE"
)]
#[derive(PartialEq)]
pub(super) enum Dsa {
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
    Sha512_224,
    Sha512_256,
    Sha3_224,
    Sha3_256,
    Sha3_384,
    Sha3_512,
}

impl Dsa {
    fn hash(&self) -> Hash {
        match self {
            Self::Sha1 => Hash::Sha1,
            Self::Sha224 => Hash::Sha224,
            Self::Sha256 => Hash::Sha256,
            Self::Sha384 => Hash::Sha384,
            Self::Sha512 => Hash::Sha512,
            Self::Sha512_224 => Hash::Sha512_224,
            Self::Sha512_256 => Hash::Sha512_256,
            Self::Sha3_224 => Hash::Sha3_224,
            Self::Sha3_256 => Hash::Sha3_256,
            Self::Sha3_384 => Hash::Sha3_384,
            Self::Sha3_512 => Hash::Sha3_512,
        }
    }
}

fn signed<'py>(
    py: Python<'py>,
    signature: Result<Signature, dsa::signature::Error>,
) -> PyResult<Bound<'py, PyBytes>> {
    Ok(PyBytes::new(
        py,
        &signature.map_err(value_error)?.to_bytes(),
    ))
}

/// `dsa` 0.7 panics when `g` or `y` is narrower than `p`, so widen both before use.
pub(crate) fn widen(components: &Components, y: &BoxedUint) -> PyResult<VerifyingKey> {
    let bits = components.p().bits_precision();
    let widen = |value: &BoxedUint| {
        BoxedUint::from_be_slice(&value.to_be_bytes(), bits)
            .map_err(|_| PyValueError::new_err("DSA parameters malformed"))
    };
    let components = Components::from_components(
        (**components.p()).clone(),
        (**components.q()).clone(),
        widen(components.g())?,
    )
    .map_err(value_error)?;
    VerifyingKey::from_components(components, widen(y)?).map_err(value_error)
}

/// Pairwise consistency test: `dsa` accepts a PKCS#8 public value that does not match `x`.
pub(crate) fn consistent(key: SigningKey) -> PyResult<DsaPrivateKey> {
    let public = widen(key.verifying_key().components(), key.verifying_key().y())?;
    let key = SigningKey::from_components(public, (**key.x()).clone()).map_err(value_error)?;
    let prehash = [0; 32];
    let matches = key
        .sign_prehashed_rfc6979::<sha2::Sha256>(&prehash)
        .is_ok_and(|signature| {
            key.verifying_key()
                .verify_prehash(&prehash, &signature)
                .is_ok()
        });
    if matches {
        Ok(DsaPrivateKey(key))
    } else {
        Err(PyValueError::new_err(
            "public key does not match the private key",
        ))
    }
}

fn decode_public(der: &[u8]) -> PyResult<VerifyingKey> {
    let malformed = || PyValueError::new_err("SPKI cryptographic key data malformed");
    let spki = SubjectPublicKeyInfoRef::from_der(der).map_err(value_error)?;
    spki.algorithm
        .assert_algorithm_oid(dsa::OID)
        .map_err(value_error)?;
    let components: Components = spki
        .algorithm
        .parameters_any()
        .and_then(|parameters| Ok(parameters.decode_as()?))
        .map_err(value_error)?;
    let y = spki.subject_public_key.as_bytes().ok_or_else(malformed)?;
    let y = UintRef::from_der(y).map_err(value_error)?;
    let y = BoxedUint::from_be_slice(y.as_bytes(), components.p().bits_precision())
        .map_err(|_| malformed())?;
    widen(&components, &y).map_err(|_| malformed())
}

fn verify_prehash(key: &VerifyingKey, signature: &[u8], prehash: &[u8]) -> bool {
    Signature::try_from(signature)
        .is_ok_and(|signature| key.verify_prehash(prehash, &signature).is_ok())
}

#[pymethods]
impl Dsa {
    /// Generate domain parameters and a key pair. Supported sizes are (2048, 224),
    /// (2048, 256) and (3072, 256).
    #[staticmethod]
    #[pyo3(signature = (*, l = None, n = None))]
    fn generate(
        py: Python<'_>,
        l: Option<&Bound<'_, PyInt>>,
        n: Option<&Bound<'_, PyInt>>,
    ) -> PyResult<DsaPrivateKey> {
        let size = |value: Option<&Bound<'_, PyInt>>, default| {
            value.map_or(Ok(default), |value| value.extract::<u32>().map_err(|_| ()))
        };
        let key_size = match (size(l, 2048), size(n, 256)) {
            (Ok(2048), Ok(224)) => KeySize::DSA_2048_224,
            (Ok(2048), Ok(256)) => KeySize::DSA_2048_256,
            (Ok(3072), Ok(256)) => KeySize::DSA_3072_256,
            _ => {
                return Err(PyValueError::new_err(
                    "(l, n) must be (2048, 224), (2048, 256) or (3072, 256)",
                ));
            }
        };
        py.detach(|| {
            let components =
                Components::try_generate_from_rng_with_key_size(&mut SysRng, key_size)?;
            SigningKey::try_generate_from_rng_with_components(&mut SysRng, components)
        })
        .map(DsaPrivateKey)
        .map_err(support::os_error)
    }

    /// Load a DER PKCS#8 private key, decrypting it when `password` is given.
    #[staticmethod]
    #[pyo3(signature = (data, /, *, format = "pkcs8", password = None))]
    fn load_private_der(
        py: Python<'_>,
        data: &[u8],
        format: &str,
        password: Option<&[u8]>,
    ) -> PyResult<DsaPrivateKey> {
        check_format(format, PKCS8)?;
        py.detach(|| support::from_pkcs8_der(data, password).and_then(consistent))
    }

    /// Load a PEM PKCS#8 private key, decrypting it when `password` is given.
    #[staticmethod]
    #[pyo3(signature = (data, /, *, format = "pkcs8", password = None))]
    fn load_private_pem(
        py: Python<'_>,
        data: &[u8],
        format: &str,
        password: Option<&[u8]>,
    ) -> PyResult<DsaPrivateKey> {
        check_format(format, PKCS8)?;
        py.detach(|| support::from_pkcs8_pem(data, password).and_then(consistent))
    }

    /// Load a DER SubjectPublicKeyInfo public key.
    #[staticmethod]
    #[pyo3(signature = (data, /, *, format = "spki"))]
    fn load_public_der(data: &[u8], format: &str) -> PyResult<DsaPublicKey> {
        check_format(format, SPKI)?;
        decode_public(data).map(DsaPublicKey)
    }

    /// Load a PEM SubjectPublicKeyInfo public key.
    #[staticmethod]
    #[pyo3(signature = (data, /, *, format = "spki"))]
    fn load_public_pem(data: &[u8], format: &str) -> PyResult<DsaPublicKey> {
        check_format(format, SPKI)?;
        let (label, document) =
            Document::from_pem(support::pem_text(data)?).map_err(value_error)?;
        if label != "PUBLIC KEY" {
            return Err(PyValueError::new_err(r#"PEM label must be "PUBLIC KEY""#));
        }
        decode_public(document.as_bytes()).map(DsaPublicKey)
    }

    /// Hash `message` and sign it deterministically (RFC 6979). Returns a DER signature.
    #[pyo3(signature = (private_key, message, /))]
    fn sign<'py>(
        &self,
        py: Python<'py>,
        private_key: &Bound<'py, DsaPrivateKey>,
        message: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        let key = &private_key.get().0;
        with_digest!(self.hash(), D => {
            signed(py, py.detach(|| key.sign_prehashed_rfc6979::<D>(&D::digest(message))))
        })
    }

    /// Sign a digest computed with this variant's hash (RFC 6979).
    #[pyo3(signature = (private_key, digest, /))]
    fn sign_prehash<'py>(
        &self,
        py: Python<'py>,
        private_key: &Bound<'py, DsaPrivateKey>,
        digest: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        with_digest!(self.hash(), D => {
            support::check_digest::<D>(digest)?;
            let key = &private_key.get().0;
            signed(py, py.detach(|| key.sign_prehashed_rfc6979::<D>(digest)))
        })
    }

    /// Hash `message` and verify a DER `signature` over it.
    #[pyo3(signature = (public_key, signature, message, /))]
    fn verify(
        &self,
        py: Python<'_>,
        public_key: &Bound<'_, DsaPublicKey>,
        signature: &[u8],
        message: &[u8],
    ) -> bool {
        let key = &public_key.get().0;
        with_digest!(self.hash(), D => {
            py.detach(|| verify_prehash(key, signature, &D::digest(message)))
        })
    }

    /// Verify a DER `signature` over a digest computed with this variant's hash.
    #[pyo3(signature = (public_key, signature, digest, /))]
    fn verify_prehash(
        &self,
        py: Python<'_>,
        public_key: &Bound<'_, DsaPublicKey>,
        signature: &[u8],
        digest: &[u8],
    ) -> PyResult<bool> {
        let key = &public_key.get().0;
        with_digest!(self.hash(), D => support::check_digest::<D>(digest))?;
        Ok(py.detach(|| verify_prehash(key, signature, digest)))
    }
}
