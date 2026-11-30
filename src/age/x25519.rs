use std::io::Read;

use age::armor::ArmoredReader;
use age::{DecryptError, Decryptor};
use age_core::format::{FILE_KEY_BYTES, FileKey, Stanza};
use age_core::primitives::{aead_decrypt, hkdf};
use base64ct::{Base64Unpadded, Encoding};
use bech32::primitives::decode::CheckedHrpstring;
use bech32::{Bech32, Hrp};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use x25519_dalek::{PublicKey as Point, StaticSecret};
use zeroize::Zeroizing;

use crate::errors::InvalidTag;
use crate::exchange::x25519::{PrivateKey, PublicKey};

const IDENTITY_HRP: &str = "age-secret-key-";
const RECIPIENT_HRP: &str = "age";
const STANZA_TAG: &str = "X25519";
const STANZA_LABEL: &[u8] = b"age-encryption.org/v1/X25519";

/// age file encryption (age-encryption.org/v1) with X25519 recipients.
#[pyclass(name = "AGE", module = "oxcrypto.age.x25519", frozen, eq, hash)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Variant {
    #[pyo3(name = "X25519")]
    X25519,
}

fn decode(text: &str, hrp: &str) -> PyResult<Zeroizing<[u8; 32]>> {
    let invalid = || PyValueError::new_err(format!("expected a Bech32 string with prefix {hrp}1"));
    let parsed = CheckedHrpstring::new::<Bech32>(text).map_err(|_| invalid())?;
    if parsed.hrp().to_lowercase() != hrp || parsed.validate_segwit_padding().is_err() {
        return Err(invalid());
    }
    let mut bytes = Zeroizing::new([0u8; 32]);
    let mut data = parsed.byte_iter();
    for byte in bytes.iter_mut() {
        *byte = data.next().ok_or_else(invalid)?;
    }
    if data.next().is_some() {
        return Err(invalid());
    }
    Ok(bytes)
}

struct Identity<'a>(&'a StaticSecret);

// Applies the X25519 recipient stanza rules of age-encryption.org/v1, as age's own identity does.
impl age::Identity for Identity<'_> {
    fn unwrap_stanza(&self, stanza: &Stanza) -> Option<Result<FileKey, DecryptError>> {
        if stanza.tag != STANZA_TAG {
            return None;
        }
        let mut share = [0u8; 32];
        let canonical = match stanza.args.as_slice() {
            [arg] => Base64Unpadded::decode(arg, &mut share).is_ok_and(|s| s.len() == 32),
            _ => false,
        };
        if !canonical || stanza.body.len() != FILE_KEY_BYTES + 16 {
            return Some(Err(DecryptError::InvalidHeader));
        }
        let shared = self.0.diffie_hellman(&Point::from(share));
        if !shared.was_contributory() {
            return Some(Err(DecryptError::InvalidHeader));
        }
        let mut salt = [0u8; 64];
        salt[..32].copy_from_slice(&share);
        salt[32..].copy_from_slice(Point::from(self.0).as_bytes());
        let key = Zeroizing::new(hkdf(&salt, STANZA_LABEL, shared.as_bytes()));
        let file_key = Zeroizing::new(aead_decrypt(&key, FILE_KEY_BYTES, &stanza.body).ok()?);
        Some(Ok(FileKey::init_with_mut(|out| {
            out.copy_from_slice(&file_key)
        })))
    }
}

fn header_error(error: DecryptError) -> PyErr {
    match error {
        DecryptError::DecryptionFailed
        | DecryptError::InvalidMac
        | DecryptError::KeyDecryptionFailed
        | DecryptError::NoMatchingKeys => InvalidTag::new_err("age header did not authenticate"),
        error => InvalidTag::new_err(format!("invalid age header: {error}")),
    }
}

#[pymethods]
impl Variant {
    /// Load an `AGE-SECRET-KEY-1...` identity as an X25519 private key.
    #[pyo3(signature = (identity, /))]
    fn load_identity(&self, identity: &str) -> PyResult<PrivateKey> {
        let secret = decode(identity, IDENTITY_HRP)?;
        Ok(PrivateKey {
            key: StaticSecret::from(*secret),
        })
    }

    /// Load an `age1...` recipient as an X25519 public key.
    #[pyo3(signature = (recipient, /))]
    fn load_recipient(&self, recipient: &str) -> PyResult<PublicKey> {
        Ok(PublicKey {
            key: Point::from(*decode(recipient, RECIPIENT_HRP)?),
        })
    }

    /// Return the `age1...` recipient string of an X25519 public key.
    #[pyo3(signature = (key, /))]
    fn recipient(&self, key: &PublicKey) -> String {
        bech32::encode::<Bech32>(Hrp::parse_unchecked(RECIPIENT_HRP), key.key.as_bytes())
            .expect("recipient fits a Bech32 string")
    }

    /// Decrypt a binary or ASCII-armored age file with the given X25519 identities.
    #[pyo3(signature = (ciphertext, identities, /))]
    fn decrypt<'py>(
        &self,
        py: Python<'py>,
        ciphertext: &[u8],
        identities: Vec<PyRef<'py, PrivateKey>>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        if identities.is_empty() {
            return Err(PyValueError::new_err("at least one identity is required"));
        }
        let identities: Vec<Identity<'_>> = identities.iter().map(|k| Identity(&k.key)).collect();
        let plaintext = py.detach(|| {
            let mut file = Vec::new();
            ArmoredReader::new(ciphertext)
                .read_to_end(&mut file)
                .map_err(|error| InvalidTag::new_err(format!("invalid age armor: {error}")))?;
            let decryptor = Decryptor::new(file.as_slice()).map_err(header_error)?;
            if decryptor.is_scrypt() {
                return Err(PyValueError::new_err("scrypt recipients are not supported"));
            }
            let mut reader = decryptor
                .decrypt(identities.iter().map(|k| k as &dyn age::Identity))
                .map_err(header_error)?;
            // The payload is shorter than the file, so this buffer is never reallocated.
            let mut plaintext = Zeroizing::new(vec![0u8; file.len()]);
            let mut length = 0;
            loop {
                match reader.read(&mut plaintext[length..]) {
                    Ok(0) => break,
                    Ok(read) => length += read,
                    Err(_) => return Err(InvalidTag::new_err("age payload did not authenticate")),
                }
            }
            plaintext.truncate(length);
            Ok(plaintext)
        })?;
        Ok(PyBytes::new(py, &plaintext))
    }
}
