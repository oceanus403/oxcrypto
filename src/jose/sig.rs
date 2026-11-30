//! Signature and MAC dispatch shared by JWS, COSE and PASETO.

use hmac::{Hmac, KeyInit, Mac};
use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::prelude::*;
use rsa::traits::PublicKeyParts;
use sha2::{Digest, Sha256, Sha384, Sha512};

use crate::signature::ecdsa::{Ecdsa, EcdsaPrivateKey, EcdsaPublicKey};
use crate::signature::rsa::{Padding, RsaPrivateKey, RsaPublicKey, sign_hashed, verify_hashed};
use crate::signature::template::HashKind;
use crate::signature::{ed448, ed25519, ml_dsa};

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Hash {
    Sha256,
    Sha384,
    Sha512,
}

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Sig {
    Hmac(Hash),
    Pkcs1v15(Hash),
    Pss(Hash),
    Ecdsa(Hash),
    EdDsa,
    MlDsa(ml_dsa::Variant),
}

fn wrong_key(alg: &str, expected: &str) -> PyErr {
    PyTypeError::new_err(format!("{alg} requires {expected}"))
}

/// RFC 7518 §3.2: an HMAC key must be at least as long as the hash output.
pub(crate) fn hmac_key<'a>(alg: &str, hash: Hash, key: &'a Bound<'_, PyAny>) -> PyResult<&'a [u8]> {
    let key = crate::secret::key_material(key)?;
    if key.len() < hash.size() {
        return Err(PyValueError::new_err(format!(
            "{alg} keys must be at least {} bytes",
            hash.size()
        )));
    }
    Ok(key)
}

impl Hash {
    pub(crate) fn size(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    pub(crate) fn hmac(self, key: &[u8], data: &[u8]) -> Vec<u8> {
        fn tag<M: Mac + KeyInit>(key: &[u8], data: &[u8]) -> Vec<u8> {
            let mut mac = <M as KeyInit>::new_from_slice(key).expect("HMAC accepts any key length");
            mac.update(data);
            mac.finalize().into_bytes().to_vec()
        }
        match self {
            Self::Sha256 => tag::<Hmac<Sha256>>(key, data),
            Self::Sha384 => tag::<Hmac<Sha384>>(key, data),
            Self::Sha512 => tag::<Hmac<Sha512>>(key, data),
        }
    }

    /// Constant-time check of a possibly truncated HMAC tag.
    pub(crate) fn hmac_verify(self, key: &[u8], data: &[u8], tag: &[u8]) -> bool {
        fn check<M: Mac + KeyInit>(key: &[u8], data: &[u8], tag: &[u8]) -> bool {
            let mut mac = <M as KeyInit>::new_from_slice(key).expect("HMAC accepts any key length");
            mac.update(data);
            !tag.is_empty() && mac.verify_truncated_left(tag).is_ok()
        }
        match self {
            Self::Sha256 => check::<Hmac<Sha256>>(key, data, tag),
            Self::Sha384 => check::<Hmac<Sha384>>(key, data, tag),
            Self::Sha512 => check::<Hmac<Sha512>>(key, data, tag),
        }
    }

    fn ecdsa(self) -> (Ecdsa, HashKind, usize) {
        match self {
            Self::Sha256 => (Ecdsa::P256, HashKind::Sha256, 64),
            Self::Sha384 => (Ecdsa::P384, HashKind::Sha384, 96),
            Self::Sha512 => (Ecdsa::P521, HashKind::Sha512, 132),
        }
    }

    fn curve_name(self) -> &'static str {
        match self {
            Self::Sha256 => "P-256",
            Self::Sha384 => "P-384",
            Self::Sha512 => "P-521",
        }
    }
}

fn rsa_size(alg: &str, bits: usize) -> PyResult<()> {
    // RFC 7518 §3.3 and §3.5: RSA keys of at least 2048 bits.
    if bits < 2048 {
        return Err(PyValueError::new_err(format!(
            "{alg} requires an RSA key of at least 2048 bits"
        )));
    }
    Ok(())
}

fn ml_dsa_variant(alg: &str, expected: ml_dsa::Variant, found: ml_dsa::Variant) -> PyResult<()> {
    if expected != found {
        return Err(PyValueError::new_err(format!(
            "{alg} requires an {} key",
            expected.alg()
        )));
    }
    Ok(())
}

fn rsa_padding(sig: Sig) -> Padding {
    match sig {
        Sig::Pss(_) => Padding::Pss,
        _ => Padding::Pkcs1v15,
    }
}

impl Sig {
    /// Sign `data` with `key`, which must be the key type this algorithm requires.
    pub(crate) fn sign(
        self,
        py: Python<'_>,
        alg: &str,
        key: &Bound<'_, PyAny>,
        data: &[u8],
    ) -> PyResult<Vec<u8>> {
        match self {
            Self::Hmac(hash) => Ok(hash.hmac(hmac_key(alg, hash, key)?, data)),
            Self::Pkcs1v15(hash) | Self::Pss(hash) => {
                let key = key
                    .cast::<RsaPrivateKey>()
                    .map_err(|_| wrong_key(alg, "an RSAPrivateKey"))?
                    .get();
                rsa_size(alg, key.0.n().bit_width() as usize)?;
                let padding = rsa_padding(self);
                py.detach(|| match hash {
                    Hash::Sha256 => {
                        sign_hashed::<Sha256>(&key.0, &padding, 32, &Sha256::digest(data))
                    }
                    Hash::Sha384 => {
                        sign_hashed::<Sha384>(&key.0, &padding, 48, &Sha384::digest(data))
                    }
                    Hash::Sha512 => {
                        sign_hashed::<Sha512>(&key.0, &padding, 64, &Sha512::digest(data))
                    }
                })
                .map_err(|error| PyValueError::new_err(error.to_string()))
            }
            Self::Ecdsa(hash) => {
                let key = key
                    .cast::<EcdsaPrivateKey>()
                    .map_err(|_| wrong_key(alg, "an ECDSAPrivateKey"))?
                    .get();
                let (curve, kind, _) = hash.ecdsa();
                if key.0.curve() != curve {
                    return Err(PyValueError::new_err(format!(
                        "{alg} requires a {} key",
                        hash.curve_name()
                    )));
                }
                Ok(py.detach(|| key.0.sign(kind, data, false, true, false))?.0)
            }
            Self::EdDsa => {
                if let Ok(key) = key.cast::<ed25519::PrivateKey>() {
                    let key = key.get();
                    if key.variant != ed25519::Variant::Pure {
                        return Err(PyValueError::new_err(format!(
                            "{alg} requires a pure Ed25519 key"
                        )));
                    }
                    Ok(key.sign(py, data.into(), None)?.as_bytes().to_vec())
                } else if let Ok(key) = key.cast::<ed448::PrivateKey>() {
                    let key = key.get();
                    if key.variant != ed448::Variant::Pure {
                        return Err(PyValueError::new_err(format!(
                            "{alg} requires a pure Ed448 key"
                        )));
                    }
                    Ok(key.sign(py, data.into(), None)?.as_bytes().to_vec())
                } else {
                    Err(wrong_key(alg, "an Ed25519PrivateKey or Ed448PrivateKey"))
                }
            }
            Self::MlDsa(variant) => {
                let key = key
                    .cast::<ml_dsa::PrivateKey>()
                    .map_err(|_| wrong_key(alg, "an MLDSAPrivateKey"))?
                    .get();
                ml_dsa_variant(alg, variant, key.variant())?;
                py.detach(|| key.state().sign(data, b"", false))
            }
        }
    }

    /// Raise unless `key` is a public key this algorithm accepts.
    pub(crate) fn check_key(
        self,
        py: Python<'_>,
        alg: &str,
        key: &Bound<'_, PyAny>,
    ) -> PyResult<()> {
        self.verify(py, alg, key, b"", b"").map(drop)
    }

    /// Check `signature` over `data`; a key of the wrong type raises instead of returning `False`.
    pub(crate) fn verify(
        self,
        py: Python<'_>,
        alg: &str,
        key: &Bound<'_, PyAny>,
        data: &[u8],
        signature: &[u8],
    ) -> PyResult<bool> {
        match self {
            Self::Hmac(hash) => {
                let key = hmac_key(alg, hash, key)?;
                Ok(signature.len() == hash.size() && hash.hmac_verify(key, data, signature))
            }
            Self::Pkcs1v15(hash) | Self::Pss(hash) => {
                let key = key
                    .cast::<RsaPublicKey>()
                    .map_err(|_| wrong_key(alg, "an RSAPublicKey"))?
                    .get();
                rsa_size(alg, key.0.n().bit_width() as usize)?;
                let padding = rsa_padding(self);
                Ok(py.detach(|| match hash {
                    Hash::Sha256 => verify_hashed::<Sha256>(
                        &key.0,
                        &padding,
                        32,
                        &Sha256::digest(data),
                        signature,
                    ),
                    Hash::Sha384 => verify_hashed::<Sha384>(
                        &key.0,
                        &padding,
                        48,
                        &Sha384::digest(data),
                        signature,
                    ),
                    Hash::Sha512 => verify_hashed::<Sha512>(
                        &key.0,
                        &padding,
                        64,
                        &Sha512::digest(data),
                        signature,
                    ),
                }))
            }
            Self::Ecdsa(hash) => {
                let key = key
                    .cast::<EcdsaPublicKey>()
                    .map_err(|_| wrong_key(alg, "an ECDSAPublicKey"))?
                    .get();
                let (curve, kind, size) = hash.ecdsa();
                if key.0.curve() != curve {
                    return Err(PyValueError::new_err(format!(
                        "{alg} requires a {} key",
                        hash.curve_name()
                    )));
                }
                if signature.len() != size {
                    return Ok(false);
                }
                Ok(py
                    .detach(|| key.0.verify(kind, signature, data, false, false))
                    .unwrap_or(false))
            }
            Self::EdDsa => {
                if let Ok(key) = key.cast::<ed25519::PublicKey>() {
                    let key = key.get();
                    if key.variant != ed25519::Variant::Pure {
                        return Err(PyValueError::new_err(format!(
                            "{alg} requires a pure Ed25519 key"
                        )));
                    }
                    Ok(!signature.is_empty() && key.verify(py, signature, data.into(), None)?)
                } else if let Ok(key) = key.cast::<ed448::PublicKey>() {
                    let key = key.get();
                    if key.variant != ed448::Variant::Pure {
                        return Err(PyValueError::new_err(format!(
                            "{alg} requires a pure Ed448 key"
                        )));
                    }
                    Ok(!signature.is_empty() && key.verify(py, signature, data.into(), None)?)
                } else {
                    Err(wrong_key(alg, "an Ed25519PublicKey or Ed448PublicKey"))
                }
            }
            Self::MlDsa(variant) => {
                let key = key
                    .cast::<ml_dsa::PublicKey>()
                    .map_err(|_| wrong_key(alg, "an MLDSAPublicKey"))?
                    .get();
                ml_dsa_variant(alg, variant, key.variant())?;
                Ok(py.detach(|| key.state().verify(signature, data, b"")))
            }
        }
    }
}
