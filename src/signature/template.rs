use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use zeroize::Zeroizing;

use crate::hash::sha2::Sha2;
use crate::hash::sha3::Sha3;

/// Hash selectors accepted for ECDSA message digests.
#[derive(Clone, Copy)]
pub(crate) enum HashKind {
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

impl HashKind {
    pub(crate) fn extract(hash: &Bound<'_, PyAny>) -> PyResult<Self> {
        if let Ok(hash) = hash.cast::<Sha2>() {
            return Ok(match *hash.get() {
                Sha2::Sha224 => Self::Sha224,
                Sha2::Sha256 => Self::Sha256,
                Sha2::Sha384 => Self::Sha384,
                Sha2::Sha512 => Self::Sha512,
                Sha2::Sha512_224 => Self::Sha512_224,
                Sha2::Sha512_256 => Self::Sha512_256,
            });
        }
        if let Ok(hash) = hash.cast::<Sha3>() {
            return Ok(match *hash.get() {
                Sha3::Sha3_224 => Self::Sha3_224,
                Sha3::Sha3_256 => Self::Sha3_256,
                Sha3::Sha3_384 => Self::Sha3_384,
                Sha3::Sha3_512 => Self::Sha3_512,
            });
        }
        Err(PyTypeError::new_err(
            "hash must be an oxcrypto.hash SHA2 or SHA3 selector",
        ))
    }
}

/// Run `$body` with `$digest` bound to the RustCrypto type selected by `$kind`.
macro_rules! with_digest {
    ($kind:expr, $digest:ident => $body:expr) => {{
        use $crate::signature::template::HashKind;
        match $kind {
            HashKind::Sha224 => {
                type $digest = ::sha2::Sha224;
                $body
            }
            HashKind::Sha256 => {
                type $digest = ::sha2::Sha256;
                $body
            }
            HashKind::Sha384 => {
                type $digest = ::sha2::Sha384;
                $body
            }
            HashKind::Sha512 => {
                type $digest = ::sha2::Sha512;
                $body
            }
            HashKind::Sha512_224 => {
                type $digest = ::sha2::Sha512_224;
                $body
            }
            HashKind::Sha512_256 => {
                type $digest = ::sha2::Sha512_256;
                $body
            }
            HashKind::Sha3_224 => {
                type $digest = ::sha3::Sha3_224;
                $body
            }
            HashKind::Sha3_256 => {
                type $digest = ::sha3::Sha3_256;
                $body
            }
            HashKind::Sha3_384 => {
                type $digest = ::sha3::Sha3_384;
                $body
            }
            HashKind::Sha3_512 => {
                type $digest = ::sha3::Sha3_512;
                $body
            }
        }
    }};
}

pub(crate) use with_digest;

/// Hash `data`, or check that it already has the digest length when `prehashed`.
pub(crate) fn message_digest<D: ::digest::Digest>(
    data: &[u8],
    prehashed: bool,
) -> PyResult<Vec<u8>> {
    if !prehashed {
        return Ok(D::digest(data).to_vec());
    }
    if data.len() != <D as ::digest::Digest>::output_size() {
        return Err(PyValueError::new_err(format!(
            "prehashed data must be {} bytes",
            <D as ::digest::Digest>::output_size()
        )));
    }
    Ok(data.to_vec())
}

pub(crate) fn invalid<E>(message: &'static str) -> impl FnOnce(E) -> PyErr {
    move |_| PyValueError::new_err(message)
}

pub(crate) fn der_signature(encoding: &str) -> PyResult<bool> {
    match encoding {
        "der" => Ok(true),
        "raw" => Ok(false),
        _ => Err(PyValueError::new_err("encoding must be 'der' or 'raw'")),
    }
}

pub(crate) fn pem<'py>(py: Python<'py>, label: &str, der: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
    let pem = Zeroizing::new(
        pem_rfc7468::encode_string(label, pem_rfc7468::LineEnding::LF, der)
            .map_err(|error| PyValueError::new_err(error.to_string()))?,
    );
    Ok(PyBytes::new(py, pem.as_bytes()))
}

/// Decode PEM and return its label and DER contents.
pub(crate) fn unpem(data: &[u8]) -> PyResult<(String, Zeroizing<Vec<u8>>)> {
    let (label, der) =
        pem_rfc7468::decode_vec(data).map_err(|error| PyValueError::new_err(error.to_string()))?;
    Ok((label.to_owned(), Zeroizing::new(der)))
}

/// Replace the subject public key of a DER SPKI document with `point`.
pub(crate) fn spki_with_point(spki: &[u8], point: &[u8]) -> PyResult<Vec<u8>> {
    use spki::der::Encode;

    let mut info = spki::SubjectPublicKeyInfoRef::try_from(spki)
        .map_err(invalid("invalid SubjectPublicKeyInfo"))?;
    info.subject_public_key = spki::der::asn1::BitStringRef::from_bytes(point)
        .map_err(invalid("invalid SubjectPublicKeyInfo"))?;
    info.to_der()
        .map_err(invalid("invalid SubjectPublicKeyInfo"))
}

pub(crate) fn os_error(error: getrandom::Error) -> PyErr {
    pyo3::exceptions::PyOSError::new_err(error.to_string())
}

/// Encode a private key as DER and return it with its PEM label.
pub(crate) fn private_der<K>(
    key: &K,
    format: &str,
    password: Option<&[u8]>,
) -> PyResult<(&'static str, Zeroizing<Vec<u8>>)>
where
    K: pkcs8::EncodePrivateKey + sec1::EncodeEcPrivateKey,
{
    let (label, document) = match (format, password) {
        ("pkcs8", None) => (
            "PRIVATE KEY",
            key.to_pkcs8_der()
                .map_err(invalid("private key encoding failed"))?,
        ),
        ("pkcs8", Some(password)) => (
            "ENCRYPTED PRIVATE KEY",
            key.to_pkcs8_encrypted_der(password)
                .map_err(invalid("private key encoding failed"))?,
        ),
        ("sec1", None) => (
            "EC PRIVATE KEY",
            key.to_sec1_der()
                .map_err(invalid("private key encoding failed"))?,
        ),
        ("sec1", Some(_)) => {
            return Err(PyValueError::new_err("password requires format='pkcs8'"));
        }
        _ => return Err(PyValueError::new_err("format must be 'pkcs8' or 'sec1'")),
    };
    Ok((label, Zeroizing::new(document.as_bytes().to_vec())))
}

/// Reject PBES2 parameters that would panic or exhaust memory or time before key derivation.
pub(crate) fn check_pbes2(der: &[u8]) -> PyResult<()> {
    use pkcs8::der::Decode;
    use pkcs8::pkcs5::{EncryptionScheme, pbes2::Kdf};

    let Ok(info) = pkcs8::EncryptedPrivateKeyInfoRef::from_der(der) else {
        return Ok(());
    };
    let EncryptionScheme::Pbes2(params) = info.encryption_algorithm else {
        return Ok(());
    };
    match params.kdf {
        Kdf::Pbkdf2(kdf) if kdf.iteration_count > MAX_PBKDF2_ITERATIONS => Err(
            PyValueError::new_err("PBKDF2 iteration count exceeds 10000000"),
        ),
        Kdf::Scrypt(kdf) => {
            let n = kdf.cost_parameter;
            let rp = u64::from(kdf.block_size) * u64::from(kdf.parallelization);
            if n < 2
                || !n.is_power_of_two()
                || n > MAX_SCRYPT_N
                || rp >= 1 << 30
                || 128 * u64::from(kdf.block_size) * (n + u64::from(kdf.parallelization))
                    > MAX_SCRYPT_MEMORY
            {
                Err(PyValueError::new_err(
                    "scrypt parameters must have N a power of two in [2, 2**20], \
                     r * p < 2**30 and 128 * r * (N + p) <= 2**30",
                ))
            } else {
                Ok(())
            }
        }
        _ => Ok(()),
    }
}

const MAX_PBKDF2_ITERATIONS: u32 = 10_000_000;
const MAX_SCRYPT_N: u64 = 1 << 20;
const MAX_SCRYPT_MEMORY: u64 = 1 << 30;

/// Decode a DER private key in `format`, decrypting PKCS#8 when `password` is given.
pub(crate) fn private_from_der<K>(der: &[u8], format: &str, password: Option<&[u8]>) -> PyResult<K>
where
    K: pkcs8::DecodePrivateKey + sec1::DecodeEcPrivateKey,
{
    match (format, password) {
        ("pkcs8", None) => {
            K::from_pkcs8_der(der).map_err(invalid("invalid or wrong-curve private key"))
        }
        ("pkcs8", Some(password)) => {
            check_pbes2(der)?;
            K::from_pkcs8_encrypted_der(der, password)
                .map_err(invalid("invalid or wrong-curve private key"))
        }
        ("sec1", None) => {
            K::from_sec1_der(der).map_err(invalid("invalid or wrong-curve private key"))
        }
        ("sec1", Some(_)) => Err(PyValueError::new_err("password requires format='pkcs8'")),
        _ => Err(PyValueError::new_err("format must be 'pkcs8' or 'sec1'")),
    }
}

/// Decode a PEM private key, choosing the format from its label.
pub(crate) fn private_from_pem<K>(data: &[u8], password: Option<&[u8]>) -> PyResult<K>
where
    K: pkcs8::DecodePrivateKey + sec1::DecodeEcPrivateKey,
{
    let (label, der) = unpem(data)?;
    match (label.as_str(), password) {
        ("PRIVATE KEY", None) | ("ENCRYPTED PRIVATE KEY", Some(_)) => {
            private_from_der(&der, "pkcs8", password)
        }
        ("EC PRIVATE KEY", None) => private_from_der(&der, "sec1", None),
        ("ENCRYPTED PRIVATE KEY", None) => Err(PyValueError::new_err("password is required")),
        ("PRIVATE KEY" | "EC PRIVATE KEY", Some(_)) => {
            Err(PyValueError::new_err("private key is not encrypted"))
        }
        _ => Err(PyValueError::new_err(format!(
            "unexpected PEM label {label:?}"
        ))),
    }
}

/// Encode a public key as DER SPKI with the given SEC1 point encoding.
pub(crate) fn public_der<K: spki::EncodePublicKey>(
    key: &K,
    format: &str,
    point: &[u8],
) -> PyResult<Vec<u8>> {
    if format != "spki" {
        return Err(PyValueError::new_err("format must be 'spki'"));
    }
    let document = key
        .to_public_key_der()
        .map_err(|_| PyValueError::new_err("public key encoding failed"))?;
    spki_with_point(document.as_bytes(), point)
}

pub(crate) fn public_from_der<K: spki::DecodePublicKey>(der: &[u8], format: &str) -> PyResult<K> {
    if format != "spki" {
        return Err(PyValueError::new_err("format must be 'spki'"));
    }
    K::from_public_key_der(der)
        .map_err(|_| PyValueError::new_err("invalid or wrong-curve public key"))
}

pub(crate) fn public_from_pem<K: spki::DecodePublicKey>(data: &[u8]) -> PyResult<K> {
    let (label, der) = unpem(data)?;
    if label != "PUBLIC KEY" {
        return Err(PyValueError::new_err(format!(
            "unexpected PEM label {label:?}"
        )));
    }
    public_from_der(&der, "spki")
}
