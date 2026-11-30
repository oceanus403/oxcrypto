//! RFC 8410 PKCS#8 and SPKI encodings shared by the curve key families.

use pkcs8::der::asn1::{BitStringRef, ContextSpecific, OctetStringRef};
use pkcs8::der::pem::{LineEnding, PemLabel};
use pkcs8::der::{
    Decode, Document, Encode, Reader, SecretDocument, SliceReader, TagMode, TagNumber,
};
use pkcs8::{
    AlgorithmIdentifierRef, EncryptedPrivateKeyInfoRef, ObjectIdentifier, PrivateKeyInfoRef,
    SubjectPublicKeyInfoRef,
};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use zeroize::Zeroizing;

pub(crate) const X25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.110");
pub(crate) const X448: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.111");
pub(crate) const ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");
pub(crate) const ED448: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.113");

const SEED_TAG: TagNumber = TagNumber(0);

fn value_error(error: impl std::fmt::Display) -> PyErr {
    PyValueError::new_err(error.to_string())
}

fn algorithm(oid: ObjectIdentifier) -> AlgorithmIdentifierRef<'static> {
    AlgorithmIdentifierRef {
        oid,
        parameters: None,
    }
}

fn check_algorithm(oid: ObjectIdentifier, found: &AlgorithmIdentifierRef<'_>) -> PyResult<()> {
    if found.oid != oid || found.parameters.is_some() {
        return Err(PyValueError::new_err("unexpected key algorithm"));
    }
    Ok(())
}

fn check_format(format: &str, expected: &str) -> PyResult<()> {
    if format != expected {
        return Err(PyValueError::new_err(format!(
            "format must be {expected:?}"
        )));
    }
    Ok(())
}

fn private_document(
    py: Python<'_>,
    oid: ObjectIdentifier,
    secret: &[u8],
    format: &str,
    password: Option<&[u8]>,
) -> PyResult<(SecretDocument, &'static str)> {
    check_format(format, "pkcs8")?;
    let inner = Zeroizing::new(
        OctetStringRef::new(secret)
            .and_then(|key| key.to_der())
            .map_err(value_error)?,
    );
    let info = PrivateKeyInfoRef::new(
        algorithm(oid),
        OctetStringRef::new(&inner).map_err(value_error)?,
    );
    match password {
        None => Ok((
            SecretDocument::encode_msg(&info).map_err(value_error)?,
            PrivateKeyInfoRef::PEM_LABEL,
        )),
        Some([]) => Err(PyValueError::new_err("password must not be empty")),
        Some(password) => Ok((
            py.detach(|| info.encrypt(password)).map_err(value_error)?,
            EncryptedPrivateKeyInfoRef::PEM_LABEL,
        )),
    }
}

/// Encode a raw private key as (optionally encrypted) PKCS#8 DER.
pub(crate) fn private_to_der(
    py: Python<'_>,
    oid: ObjectIdentifier,
    secret: &[u8],
    format: &str,
    password: Option<&[u8]>,
) -> PyResult<Zeroizing<Vec<u8>>> {
    Ok(private_document(py, oid, secret, format, password)?
        .0
        .to_bytes())
}

/// Encode a raw private key as (optionally encrypted) PKCS#8 PEM.
pub(crate) fn private_to_pem(
    py: Python<'_>,
    oid: ObjectIdentifier,
    secret: &[u8],
    format: &str,
    password: Option<&[u8]>,
) -> PyResult<Zeroizing<String>> {
    let (document, label) = private_document(py, oid, secret, format, password)?;
    document.to_pem(label, LineEnding::LF).map_err(value_error)
}

/// Raw private key and, for PKCS#8 v2 documents, the embedded public key.
type PrivateParts = (Zeroizing<Vec<u8>>, Option<Vec<u8>>);

/// Decode (optionally encrypted) PKCS#8 DER into the raw private key and optional public key.
pub(crate) fn private_from_der(
    py: Python<'_>,
    oid: ObjectIdentifier,
    der: &[u8],
    password: Option<&[u8]>,
) -> PyResult<PrivateParts> {
    match password {
        None => private_from_info(oid, der),
        Some(password) => {
            super::template::check_pbes2(der)?;
            let info = EncryptedPrivateKeyInfoRef::from_der(der).map_err(value_error)?;
            let document = py.detach(|| info.decrypt(password)).map_err(value_error)?;
            private_from_info(oid, document.as_bytes())
        }
    }
}

/// Decode (optionally encrypted) PKCS#8 PEM into the raw private key and optional public key.
pub(crate) fn private_from_pem(
    py: Python<'_>,
    oid: ObjectIdentifier,
    pem: &[u8],
    password: Option<&[u8]>,
) -> PyResult<PrivateParts> {
    let pem = std::str::from_utf8(pem).map_err(value_error)?;
    let (label, document) = SecretDocument::from_pem(pem).map_err(value_error)?;
    let expected = match password {
        None => PrivateKeyInfoRef::PEM_LABEL,
        Some(_) => EncryptedPrivateKeyInfoRef::PEM_LABEL,
    };
    if label != expected {
        return Err(PyValueError::new_err(format!(
            "expected a {expected:?} PEM block"
        )));
    }
    private_from_der(py, oid, document.as_bytes(), password)
}

fn private_from_info(oid: ObjectIdentifier, der: &[u8]) -> PyResult<PrivateParts> {
    let info = PrivateKeyInfoRef::from_der(der).map_err(value_error)?;
    check_algorithm(oid, &info.algorithm)?;
    let secret = <&OctetStringRef>::from_der(info.private_key.as_bytes()).map_err(value_error)?;
    let public = match info.public_key {
        None => None,
        Some(public) => Some(
            public
                .as_bytes()
                .ok_or_else(|| PyValueError::new_err("invalid public key"))?
                .to_vec(),
        ),
    };
    Ok((Zeroizing::new(secret.as_bytes().to_vec()), public))
}

/// Encode an ML-DSA or ML-KEM seed as PKCS#8 (RFC 9881 §6, RFC 9935 §6 `seed` choice).
pub(crate) fn seed_document(oid: ObjectIdentifier, seed: &[u8]) -> PyResult<SecretDocument> {
    let seed = ContextSpecific {
        tag_number: SEED_TAG,
        tag_mode: TagMode::Implicit,
        value: OctetStringRef::new(seed).map_err(value_error)?,
    };
    let inner = Zeroizing::new(seed.to_der().map_err(value_error)?);
    let info = PrivateKeyInfoRef::new(
        algorithm(oid),
        OctetStringRef::new(&inner).map_err(value_error)?,
    );
    SecretDocument::encode_msg(&info).map_err(value_error)
}

/// Seed and, for the `both` choice, the expanded private key.
type SeedParts = (Zeroizing<Vec<u8>>, Option<Zeroizing<Vec<u8>>>);

/// Read the `seed` or `both` choice of an ML-DSA or ML-KEM PKCS#8 document.
///
/// Returns the seed and, for `both`, the expanded key, which the caller must compare with the
/// key derived from the seed.
pub(crate) fn seed_from_der(oid: ObjectIdentifier, der: &[u8]) -> PyResult<SeedParts> {
    let owned = |value: &OctetStringRef| Zeroizing::new(value.as_bytes().to_vec());
    let info = PrivateKeyInfoRef::from_der(der).map_err(value_error)?;
    check_algorithm(oid, &info.algorithm)?;
    let choice = info.private_key.as_bytes();
    match choice.first() {
        Some(0x80) => {
            let mut reader = SliceReader::new(choice).map_err(value_error)?;
            let seed = ContextSpecific::<&OctetStringRef>::decode_implicit(&mut reader, SEED_TAG)
                .map_err(value_error)?
                .ok_or_else(|| PyValueError::new_err("invalid private key"))?;
            reader.finish().map_err(value_error)?;
            Ok((owned(seed.value), None))
        }
        Some(0x30) => {
            let mut reader = SliceReader::new(choice).map_err(value_error)?;
            let both = reader
                .sequence(|reader| {
                    Ok::<_, pkcs8::der::Error>((
                        <&OctetStringRef>::decode(reader)?,
                        <&OctetStringRef>::decode(reader)?,
                    ))
                })
                .map_err(value_error)?;
            reader.finish().map_err(value_error)?;
            Ok((owned(both.0), Some(owned(both.1))))
        }
        Some(0x04) => Err(PyValueError::new_err(
            "private keys without a seed are not supported",
        )),
        _ => Err(PyValueError::new_err("invalid private key")),
    }
}

/// Encode a raw public key as an SPKI document.
pub(crate) fn spki_document(oid: ObjectIdentifier, public: &[u8]) -> PyResult<Document> {
    public_document(oid, public, "spki")
}

fn public_document(oid: ObjectIdentifier, public: &[u8], format: &str) -> PyResult<Document> {
    check_format(format, "spki")?;
    let info = SubjectPublicKeyInfoRef {
        algorithm: algorithm(oid),
        subject_public_key: BitStringRef::from_bytes(public).map_err(value_error)?,
    };
    Document::encode_msg(&info).map_err(value_error)
}

/// Encode a raw public key as SPKI DER.
pub(crate) fn public_to_der(
    oid: ObjectIdentifier,
    public: &[u8],
    format: &str,
) -> PyResult<Vec<u8>> {
    Ok(public_document(oid, public, format)?.into_vec())
}

/// Encode a raw public key as SPKI PEM.
pub(crate) fn public_to_pem(
    oid: ObjectIdentifier,
    public: &[u8],
    format: &str,
) -> PyResult<String> {
    public_document(oid, public, format)?
        .to_pem(SubjectPublicKeyInfoRef::PEM_LABEL, LineEnding::LF)
        .map_err(value_error)
}

/// Decode SPKI DER into the raw public key.
pub(crate) fn public_from_der(oid: ObjectIdentifier, der: &[u8]) -> PyResult<Vec<u8>> {
    let info = SubjectPublicKeyInfoRef::from_der(der).map_err(value_error)?;
    check_algorithm(oid, &info.algorithm)?;
    info.subject_public_key
        .as_bytes()
        .map(<[u8]>::to_vec)
        .ok_or_else(|| PyValueError::new_err("invalid public key"))
}

/// Decode SPKI PEM into the raw public key.
pub(crate) fn public_from_pem(oid: ObjectIdentifier, pem: &[u8]) -> PyResult<Vec<u8>> {
    let pem = std::str::from_utf8(pem).map_err(value_error)?;
    let (label, document) = Document::from_pem(pem).map_err(value_error)?;
    if label != SubjectPublicKeyInfoRef::PEM_LABEL {
        return Err(PyValueError::new_err("expected a \"PUBLIC KEY\" PEM block"));
    }
    public_from_der(oid, document.as_bytes())
}
