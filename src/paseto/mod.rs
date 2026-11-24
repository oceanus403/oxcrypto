use base64ct::{Base64UrlUnpadded, Encoding};
use blake2::Blake2bMac;
use blake2::digest::Mac;
use blake2::digest::consts::{U32, U56};
use cipher::{KeyIvInit, StreamCipher};
use pyo3::exceptions::{PyOSError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use sha2::Sha384;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::errors::InvalidTag;
use crate::jose::sig::{Hash, Sig};
use crate::signature::ecdsa::{EcdsaPrivateKey, EcdsaPublicKey};
use crate::signature::ed25519;

/// PASETO protocol versions and purposes (v3 and v4 of the PASETO specification).
#[pyclass(name = "PASETO", module = "oxcrypto.paseto", frozen, eq)]
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Paseto {
    #[pyo3(name = "V3_LOCAL")]
    V3Local,
    #[pyo3(name = "V3_PUBLIC")]
    V3Public,
    #[pyo3(name = "V4_LOCAL")]
    V4Local,
    #[pyo3(name = "V4_PUBLIC")]
    V4Public,
}

/// Pre-authentication encoding: little-endian 64-bit counts and lengths with the top bit clear.
fn pae(pieces: &[&[u8]]) -> Vec<u8> {
    let mut output = (pieces.len() as u64).to_le_bytes().to_vec();
    for piece in pieces {
        output.extend((piece.len() as u64 & (u64::MAX >> 1)).to_le_bytes());
        output.extend(*piece);
    }
    output
}

fn failed() -> PyErr {
    InvalidTag::new_err("PASETO token did not authenticate")
}

fn blake2b_mac<M: Mac + blake2::digest::KeyInit>(
    key: &[u8],
    parts: &[&[u8]],
) -> Zeroizing<Vec<u8>> {
    let mut mac =
        <M as blake2::digest::KeyInit>::new_from_slice(key).expect("32-byte keys are valid");
    for part in parts {
        mac.update(part);
    }
    Zeroizing::new(mac.finalize().into_bytes().to_vec())
}

fn hkdf_sha384(key: &[u8], info: &[&[u8]], size: usize) -> Zeroizing<Vec<u8>> {
    let mut output = Zeroizing::new(vec![0; size]);
    hkdf::Hkdf::<Sha384>::new(None, key)
        .expand_multi_info(info, &mut output)
        .expect("output is shorter than 255 hash lengths");
    output
}

impl Paseto {
    fn header(self) -> &'static str {
        match self {
            Self::V3Local => "v3.local.",
            Self::V3Public => "v3.public.",
            Self::V4Local => "v4.local.",
            Self::V4Public => "v4.public.",
        }
    }

    fn local_key<'a>(self, key: &'a Bound<'_, PyAny>) -> PyResult<&'a [u8]> {
        let key = key
            .cast::<PyBytes>()
            .map_err(|_| {
                PyTypeError::new_err(format!(
                    "{} requires a bytes key",
                    self.header().trim_end_matches('.')
                ))
            })?
            .as_bytes();
        if key.len() != 32 {
            return Err(PyValueError::new_err("PASETO local keys are 32 bytes"));
        }
        Ok(key)
    }

    /// Split encryption key, counter/nonce and authentication key per the version's KDF.
    #[allow(clippy::type_complexity)]
    fn local_keys(self, key: &[u8], nonce: &[u8]) -> (Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>) {
        match self {
            Self::V3Local => (
                hkdf_sha384(key, &[b"paseto-encryption-key", nonce], 48),
                hkdf_sha384(key, &[b"paseto-auth-key-for-aead", nonce], 48),
            ),
            _ => (
                blake2b_mac::<Blake2bMac<U56>>(key, &[b"paseto-encryption-key", nonce]),
                blake2b_mac::<Blake2bMac<U32>>(key, &[b"paseto-auth-key-for-aead", nonce]),
            ),
        }
    }

    fn tag(self, auth_key: &[u8], data: &[u8]) -> Vec<u8> {
        match self {
            Self::V3Local => Hash::Sha384.hmac(auth_key, data),
            _ => blake2b_mac::<Blake2bMac<U32>>(auth_key, &[data]).to_vec(),
        }
    }

    fn apply(self, enc_key: &[u8], data: &mut [u8]) {
        let (key, nonce) = enc_key.split_at(32);
        match self {
            Self::V3Local => ctr::Ctr128BE::<aes::Aes256>::new_from_slices(key, nonce)
                .expect("sizes are fixed")
                .apply_keystream(data),
            _ => chacha20::XChaCha20::new_from_slices(key, nonce)
                .expect("sizes are fixed")
                .apply_keystream(data),
        }
    }

    fn sig(self) -> Sig {
        match self {
            Self::V3Public => Sig::Ecdsa(Hash::Sha384),
            _ => Sig::EdDsa,
        }
    }

    /// v3 binds the compressed public key into the signature; v4 accepts Ed25519 only.
    fn public_prefix(self, key: &Bound<'_, PyAny>, private: bool) -> PyResult<Vec<u8>> {
        let wrong = |expected: &str| {
            PyTypeError::new_err(format!(
                "{} requires {expected}",
                self.header().trim_end_matches('.')
            ))
        };
        match (self, private) {
            (Self::V3Public, true) => {
                let key = key
                    .cast::<EcdsaPrivateKey>()
                    .map_err(|_| wrong("an ECDSA P-384 private key"))?;
                Ok(key.get().0.public().to_bytes(true))
            }
            (Self::V3Public, false) => {
                let key = key
                    .cast::<EcdsaPublicKey>()
                    .map_err(|_| wrong("an ECDSA P-384 public key"))?;
                Ok(key.get().0.to_bytes(true))
            }
            (_, true) => key
                .cast::<ed25519::PrivateKey>()
                .map(|_| Vec::new())
                .map_err(|_| wrong("an Ed25519PrivateKey")),
            (_, false) => key
                .cast::<ed25519::PublicKey>()
                .map(|_| Vec::new())
                .map_err(|_| wrong("an Ed25519PublicKey")),
        }
    }

    fn is_local(self) -> bool {
        matches!(self, Self::V3Local | Self::V4Local)
    }

    fn open(
        self,
        py: Python<'_>,
        token: &str,
        key: &Bound<'_, PyAny>,
        footer: Option<&[u8]>,
        implicit: &[u8],
    ) -> PyResult<Zeroizing<Vec<u8>>> {
        let (local_key, prefix) = match self.is_local() {
            true => (Some(self.local_key(key)?), Vec::new()),
            false => (None, self.public_prefix(key, false)?),
        };
        let header = self.header();
        if !token.starts_with(header) {
            return Err(InvalidTag::new_err(format!("token is not {header}")));
        }
        let (body, found) = match token[header.len()..].split_once('.') {
            Some((body, found)) => (
                body,
                Base64UrlUnpadded::decode_vec(found).map_err(|_| failed())?,
            ),
            None => (&token[header.len()..], Vec::new()),
        };
        if let Some(footer) = footer
            && !bool::from(footer.ct_eq(&found))
        {
            return Err(failed());
        }
        let body = Base64UrlUnpadded::decode_vec(body)
            .map_err(|_| PyValueError::new_err("token body is not base64url"))?;
        match local_key {
            Some(key) => {
                let tag_size = if self == Self::V3Local { 48 } else { 32 };
                if body.len() < 32 + tag_size {
                    return Err(failed());
                }
                let (nonce, rest) = body.split_at(32);
                let (ciphertext, tag) = rest.split_at(rest.len() - tag_size);
                py.detach(|| {
                    let (enc_key, auth_key) = self.local_keys(key, nonce);
                    let expected = self.tag(
                        &auth_key,
                        &pae(&[header.as_bytes(), nonce, ciphertext, &found, implicit]),
                    );
                    if !bool::from(expected.ct_eq(tag)) {
                        return Err(failed());
                    }
                    let mut plaintext = Zeroizing::new(ciphertext.to_vec());
                    self.apply(&enc_key, &mut plaintext);
                    Ok(plaintext)
                })
            }
            None => {
                let size = if self == Self::V3Public { 96 } else { 64 };
                if body.len() < size {
                    return Err(failed());
                }
                let (message, signature) = body.split_at(body.len() - size);
                let mut pieces: Vec<&[u8]> = vec![header.as_bytes(), message, &found, implicit];
                if self == Self::V3Public {
                    pieces.insert(0, &prefix);
                }
                match self
                    .sig()
                    .verify(py, header, key, &pae(&pieces), signature)?
                {
                    true => Ok(Zeroizing::new(message.to_vec())),
                    false => Err(failed()),
                }
            }
        }
    }
}

#[pymethods]
impl Paseto {
    /// Encrypt (local) or sign (public) `message` and return a token.
    #[pyo3(signature = (message, key, /, *, footer = b"".as_slice(), implicit_assertion = b"".as_slice()))]
    fn encode(
        &self,
        py: Python<'_>,
        message: &[u8],
        key: &Bound<'_, PyAny>,
        footer: &[u8],
        implicit_assertion: &[u8],
    ) -> PyResult<String> {
        let header = self.header();
        let body = if self.is_local() {
            let key = self.local_key(key)?;
            let mut nonce = [0; 32];
            getrandom::fill(&mut nonce).map_err(|error| PyOSError::new_err(error.to_string()))?;
            py.detach(|| {
                let (enc_key, auth_key) = self.local_keys(key, &nonce);
                let mut ciphertext = message.to_vec();
                self.apply(&enc_key, &mut ciphertext);
                let tag = self.tag(
                    &auth_key,
                    &pae(&[
                        header.as_bytes(),
                        &nonce,
                        &ciphertext,
                        footer,
                        implicit_assertion,
                    ]),
                );
                [&nonce[..], &ciphertext, &tag].concat()
            })
        } else {
            let prefix = self.public_prefix(key, true)?;
            let mut pieces: Vec<&[u8]> =
                vec![header.as_bytes(), message, footer, implicit_assertion];
            if *self == Self::V3Public {
                pieces.insert(0, &prefix);
            }
            let signature = self.sig().sign(py, header, key, &pae(&pieces))?;
            [message, &signature].concat()
        };
        let mut token = format!("{header}{}", Base64UrlUnpadded::encode_string(&body));
        if !footer.is_empty() {
            token.push('.');
            token.push_str(&Base64UrlUnpadded::encode_string(footer));
        }
        Ok(token)
    }

    /// Return the message of a valid token; raises `InvalidTag` if it does not authenticate.
    #[pyo3(signature = (token, key, /, *, footer = None, implicit_assertion = b"".as_slice()))]
    fn decode<'py>(
        &self,
        py: Python<'py>,
        token: &str,
        key: &Bound<'_, PyAny>,
        footer: Option<&[u8]>,
        implicit_assertion: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        Ok(PyBytes::new(
            py,
            &self.open(py, token, key, footer, implicit_assertion)?,
        ))
    }

    /// Return whether `token` has this version and purpose and authenticates under `key`.
    #[pyo3(signature = (token, key, /, *, footer = None, implicit_assertion = b"".as_slice()))]
    fn verify(
        &self,
        py: Python<'_>,
        token: &str,
        key: &Bound<'_, PyAny>,
        footer: Option<&[u8]>,
        implicit_assertion: &[u8],
    ) -> PyResult<bool> {
        match self.open(py, token, key, footer, implicit_assertion) {
            Ok(_) => Ok(true),
            Err(error) if error.is_instance_of::<PyValueError>(py) => Ok(false),
            Err(error) => Err(error),
        }
    }
}

/// Return a token's footer without authenticating it.
#[pyfunction]
#[pyo3(signature = (token, /))]
fn unverified_footer<'py>(py: Python<'py>, token: &str) -> PyResult<Bound<'py, PyBytes>> {
    let footer = match token.splitn(4, '.').nth(3) {
        Some(footer) => Base64UrlUnpadded::decode_vec(footer)
            .map_err(|_| PyValueError::new_err("footer is not base64url"))?,
        None => Vec::new(),
    };
    Ok(PyBytes::new(py, &footer))
}

pub(crate) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    let family = PyModule::new(module.py(), "paseto")?;
    family.add_class::<Paseto>()?;
    family.add_function(wrap_pyfunction!(unverified_footer, &family)?)?;
    module.add_submodule(&family)
}
