use std::fmt::Display;

use pkcs8::der::pem::PemLabel;
use pkcs8::pkcs5::EncryptionScheme;
use pkcs8::pkcs5::pbes2::Kdf;
use pkcs8::{EncodePrivateKey, EncryptedPrivateKeyInfoRef, LineEnding, SecretDocument};
use pyo3::exceptions::{PyOSError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyInt};
use subtle::ConstantTimeEq;

use super::template::HashKind;
use crate::hash::sha1::Sha1;

/// Hash functions accepted by the RSA and DSA selectors.
#[derive(Clone, Copy)]
pub(crate) enum Hash {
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

impl Hash {
    /// Read a SHA1, SHA2 or SHA3 selector.
    pub(crate) fn extract(hash: &Bound<'_, PyAny>) -> PyResult<Self> {
        if hash.cast::<Sha1>().is_ok() {
            return Ok(Self::Sha1);
        }
        let kind = HashKind::extract(hash).map_err(|_| {
            PyTypeError::new_err("hash must be an oxcrypto.hash SHA1, SHA2 or SHA3 selector")
        })?;
        Ok(match kind {
            HashKind::Sha224 => Self::Sha224,
            HashKind::Sha256 => Self::Sha256,
            HashKind::Sha384 => Self::Sha384,
            HashKind::Sha512 => Self::Sha512,
            HashKind::Sha512_224 => Self::Sha512_224,
            HashKind::Sha512_256 => Self::Sha512_256,
            HashKind::Sha3_224 => Self::Sha3_224,
            HashKind::Sha3_256 => Self::Sha3_256,
            HashKind::Sha3_384 => Self::Sha3_384,
            HashKind::Sha3_512 => Self::Sha3_512,
        })
    }
}

/// Run `$body` with `$digest` bound to the RustCrypto type of a [`Hash`].
macro_rules! with_digest {
    ($hash:expr, $digest:ident => $body:expr) => {
        match $hash {
            $crate::signature::support::Hash::Sha1 => {
                type $digest = ::sha1::Sha1;
                $body
            }
            $crate::signature::support::Hash::Sha224 => {
                type $digest = ::sha2::Sha224;
                $body
            }
            $crate::signature::support::Hash::Sha256 => {
                type $digest = ::sha2::Sha256;
                $body
            }
            $crate::signature::support::Hash::Sha384 => {
                type $digest = ::sha2::Sha384;
                $body
            }
            $crate::signature::support::Hash::Sha512 => {
                type $digest = ::sha2::Sha512;
                $body
            }
            $crate::signature::support::Hash::Sha512_224 => {
                type $digest = ::sha2::Sha512_224;
                $body
            }
            $crate::signature::support::Hash::Sha512_256 => {
                type $digest = ::sha2::Sha512_256;
                $body
            }
            $crate::signature::support::Hash::Sha3_224 => {
                type $digest = ::sha3::Sha3_224;
                $body
            }
            $crate::signature::support::Hash::Sha3_256 => {
                type $digest = ::sha3::Sha3_256;
                $body
            }
            $crate::signature::support::Hash::Sha3_384 => {
                type $digest = ::sha3::Sha3_384;
                $body
            }
            $crate::signature::support::Hash::Sha3_512 => {
                type $digest = ::sha3::Sha3_512;
                $body
            }
        }
    };
}

pub(crate) use with_digest;

pub(crate) fn value_error(error: impl Display) -> PyErr {
    PyValueError::new_err(error.to_string())
}

/// Reject a prehashed digest whose length does not match the selected hash.
pub(crate) fn check_digest<D: digest::Digest>(digest: &[u8]) -> PyResult<()> {
    let size = <D as digest::Digest>::output_size();
    if digest.len() == size {
        Ok(())
    } else {
        Err(PyValueError::new_err(format!(
            "digest must be {size} bytes"
        )))
    }
}

pub(crate) fn pem_text(data: &[u8]) -> PyResult<&str> {
    std::str::from_utf8(data).map_err(|_| PyValueError::new_err("PEM data must be ASCII"))
}

pub(crate) fn unsupported_format(format: &str, allowed: &str) -> PyErr {
    PyValueError::new_err(format!("format must be {allowed}, not {format:?}"))
}

fn non_empty(password: &[u8]) -> PyResult<&[u8]> {
    if password.is_empty() {
        Err(PyValueError::new_err("password must not be empty"))
    } else {
        Ok(password)
    }
}

/// Encode a private key as PKCS#8, encrypted with PBES2 (scrypt and AES-256-CBC) under `password`.
pub(crate) fn pkcs8_der<'py>(
    py: Python<'py>,
    key: &(impl EncodePrivateKey + Sync),
    password: Option<&[u8]>,
) -> PyResult<Bound<'py, PyBytes>> {
    let document = py.detach(|| {
        match password {
            Some(password) => key.to_pkcs8_encrypted_der(non_empty(password)?),
            None => key.to_pkcs8_der(),
        }
        .map_err(value_error)
    })?;
    Ok(PyBytes::new(py, document.as_bytes()))
}

pub(crate) fn pkcs8_pem<'py>(
    py: Python<'py>,
    key: &(impl EncodePrivateKey + Sync),
    password: Option<&[u8]>,
) -> PyResult<Bound<'py, PyBytes>> {
    let document = py.detach(|| {
        match password {
            Some(password) => key.to_pkcs8_encrypted_pem(non_empty(password)?, LineEnding::LF),
            None => key.to_pkcs8_pem(LineEnding::LF),
        }
        .map_err(value_error)
    })?;
    Ok(PyBytes::new(py, document.as_bytes()))
}

/// Decode a PKCS#8 private key, decrypting it first when a password is given.
pub(crate) fn from_pkcs8_der<K: pkcs8::DecodePrivateKey>(
    data: &[u8],
    password: Option<&[u8]>,
) -> PyResult<K> {
    match password {
        Some(password) => decrypt(data, non_empty(password)?),
        None => K::from_pkcs8_der(data).map_err(value_error),
    }
}

const MAX_SCRYPT_COST: u64 = 1 << 20;
const MAX_SCRYPT_MEMORY: u64 = 1 << 30;
const MAX_PBKDF2_ITERATIONS: u32 = 10_000_000;

/// Bound the work a crafted key can demand before deriving its key: `scrypt` panics on `N` = 0.
fn check_kdf(scheme: &EncryptionScheme) -> PyResult<()> {
    let EncryptionScheme::Pbes2(parameters) = scheme else {
        return Ok(());
    };
    match &parameters.kdf {
        Kdf::Pbkdf2(kdf) if kdf.iteration_count > MAX_PBKDF2_ITERATIONS => {
            Err(PyValueError::new_err(format!(
                "PBKDF2 iteration count must be at most {MAX_PBKDF2_ITERATIONS}"
            )))
        }
        Kdf::Scrypt(kdf)
            if !(2..=MAX_SCRYPT_COST).contains(&kdf.cost_parameter)
                || !kdf.cost_parameter.is_power_of_two()
                || u32::from(kdf.block_size) * u32::from(kdf.parallelization) >= 1 << 30
                || 128 * u64::from(kdf.block_size) * kdf.cost_parameter > MAX_SCRYPT_MEMORY =>
        {
            Err(PyValueError::new_err(
                "scrypt N must be a power of two from 2 to 2**20, r * p below 2**30 \
                 and 128 * r * N at most 2**30",
            ))
        }
        _ => Ok(()),
    }
}

fn decrypt<K: pkcs8::DecodePrivateKey>(der: &[u8], password: &[u8]) -> PyResult<K> {
    let info = EncryptedPrivateKeyInfoRef::try_from(der).map_err(value_error)?;
    check_kdf(&info.encryption_algorithm)?;
    let document = info.decrypt(password).map_err(value_error)?;
    K::from_pkcs8_der(document.as_bytes()).map_err(value_error)
}

pub(crate) fn from_pkcs8_pem<K: pkcs8::DecodePrivateKey>(
    data: &[u8],
    password: Option<&[u8]>,
) -> PyResult<K> {
    let text = pem_text(data)?;
    match password {
        Some(password) => {
            let password = non_empty(password)?;
            let (label, document) = SecretDocument::from_pem(text).map_err(value_error)?;
            EncryptedPrivateKeyInfoRef::validate_pem_label(label).map_err(value_error)?;
            decrypt(document.as_bytes(), password)
        }
        None => K::from_pkcs8_pem(text).map_err(value_error),
    }
}

/// Compare two private keys in constant time through their PKCS#8 encodings.
pub(crate) fn private_eq(a: &impl EncodePrivateKey, b: &impl EncodePrivateKey) -> bool {
    match (a.to_pkcs8_der(), b.to_pkcs8_der()) {
        (Ok(a), Ok(b)) => a.as_bytes().ct_eq(b.as_bytes()).into(),
        _ => false,
    }
}

/// Extract an integer in `low..=high`, raising `ValueError` otherwise.
pub(crate) fn int_in(value: &Bound<'_, PyInt>, low: u64, high: u64, error: &str) -> PyResult<u64> {
    value
        .extract::<u64>()
        .ok()
        .filter(|value| (low..=high).contains(value))
        .ok_or_else(|| PyValueError::new_err(error.to_owned()))
}

pub(crate) fn os_error(error: impl Display) -> PyErr {
    PyOSError::new_err(error.to_string())
}
